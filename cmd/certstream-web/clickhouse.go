package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

// CH runs read-only queries for the web UI.
type CH struct {
	client *chcerts.Client
	cfg    ClickHouseConfig
}

func newCH(cfg ClickHouseConfig) (*CH, error) {
	c := chcerts.NewClient(cfg.URL, cfg.User, cfg.Password)

	tlsCfg, err := clickhouseTLS(cfg)
	if err != nil {
		return nil, err
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsCfg

	// Queries are bounded by max_execution_time and the request's context
	// rather than a client timeout, which would also cut off long exports.
	c.HTTP = &http.Client{Transport: transport}

	c.Settings = url.Values{}
	c.Settings.Set("max_execution_time", strconv.Itoa(int(cfg.Timeout.Seconds())))

	if cfg.MaxMemory > 0 {
		c.Settings.Set("max_memory_usage", strconv.FormatInt(cfg.MaxMemory, 10))
	}

	// A certificate's copies never span partitions, so FINAL need not merge
	// across them, which makes it much cheaper. (Settings must be set here:
	// readonly=1 refuses a SETTINGS clause in the query.)
	c.Settings.Set("do_not_merge_across_partitions_select_final", "1")

	// Stop a query when the browser goes away or a row cap is reached.
	c.Settings.Set("cancel_http_readonly_queries_on_client_close", "1")

	// Larger integers than JavaScript holds exactly come as strings.
	c.Settings.Set("output_format_json_quote_64bit_integers", "1")
	c.Settings.Set("default_format", "JSONCompactEachRowWithNamesAndTypes")

	// readonly=1 comes into force after the other settings here, and then
	// stops a query from changing any setting, including these limits.
	c.Settings.Set("readonly", "1")

	return &CH{client: c, cfg: cfg}, nil
}

// clickhouseTLS returns the TLS settings for an https ClickHouse URL.
func clickhouseTLS(cfg ClickHouseConfig) (*tls.Config, error) {
	t := &tls.Config{MinVersion: tls.VersionTLS12}

	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("clickhouse.ca_file: %w", err)
		}

		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}

		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("clickhouse.ca_file: no PEM certificates in %s", cfg.CAFile)
		}

		t.RootCAs = pool
	}

	if cfg.InsecureSkipVerify {
		t.InsecureSkipVerify = true //nolint:gosec // explicitly requested in the config
	}

	return t, nil
}

type colMeta struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// Table is a query result as sent to the browser.
type Table struct {
	Meta      []colMeta         `json:"meta"`
	Data      []json.RawMessage `json:"data"`
	Truncated bool              `json:"truncated,omitempty"`
	Elapsed   float64           `json:"elapsed"`
}

// rowReader reads ClickHouse's JSONCompactEachRowWithNamesAndTypes output.
type rowReader struct {
	resp  *http.Response
	br    *bufio.Reader
	meta  []colMeta
	start time.Time
}

// chError is an error reported by ClickHouse about the query, as opposed to
// a failure to reach it.
type chError struct{ msg string }

func (e *chError) Error() string { return e.msg }

var versionSuffix = regexp.MustCompile(`\s*\(version .*$`)

// cleanError makes ClickHouse's error text readable.
func cleanError(err error) error {
	msg := err.Error()

	i := strings.Index(msg, "DB::Exception: ")
	if i < 0 {
		return err
	}

	msg = msg[i+len("DB::Exception: "):]
	msg = versionSuffix.ReplaceAllString(msg, "")

	return &chError{msg: strings.TrimSpace(msg)}
}

func (c *CH) open(ctx context.Context, sql string, params url.Values, user string) (*rowReader, error) {
	p := url.Values{}
	for k, v := range params {
		p[k] = v
	}

	// Shows who ran a query in system.query_log.
	p.Set("log_comment", "certstream-web "+user)

	start := time.Now()

	resp, err := c.client.Open(ctx, sql, p)
	if err != nil {
		return nil, cleanError(err)
	}

	r := &rowReader{resp: resp, br: bufio.NewReaderSize(resp.Body, 256<<10), start: start}

	var names, types []string
	if err := r.header(&names); err != nil {
		r.Close()
		return nil, err
	}

	if err := r.header(&types); err != nil {
		r.Close()
		return nil, err
	}

	if len(names) != len(types) {
		r.Close()
		return nil, errors.New("unexpected response from ClickHouse")
	}

	for i := range names {
		r.meta = append(r.meta, colMeta{Name: names[i], Type: types[i]})
	}

	return r, nil
}

var errFormatClause = &chError{msg: "Leave out the FORMAT clause: results are always returned as a table, and Export gives CSV or XLSX."}

func (r *rowReader) header(v *[]string) error {
	line, err := r.br.ReadBytes('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && len(line) == 0 {
			// A statement with no result, such as one ClickHouse refused
			// for being read-only would have; nothing to show.
			return nil
		}

		return err
	}

	if err := json.Unmarshal(line, v); err != nil {
		return errFormatClause
	}

	return nil
}

// next returns the next row as raw JSON, or io.EOF.
func (r *rowReader) next() (json.RawMessage, error) {
	line, err := r.br.ReadBytes('\n')
	if len(line) == 0 && err != nil {
		return nil, err
	}

	line = bytes.TrimRight(line, "\r\n")

	// ClickHouse reports an error found after the rows began in the body.
	if !bytes.HasPrefix(line, []byte("[")) {
		return nil, cleanError(errors.New(string(line)))
	}

	return line, nil
}

func (r *rowReader) Close() { r.resp.Body.Close() }

// readTable reads up to maxRows rows.
func (c *CH) readTable(ctx context.Context, sql string, params url.Values, user string, maxRows int) (*Table, error) {
	r, err := c.open(ctx, sql, params, user)
	if err != nil {
		return nil, err
	}
	defer r.Close()

	t := &Table{Meta: r.meta, Data: []json.RawMessage{}}

	for {
		row, err := r.next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return nil, err
		}

		if len(t.Data) == maxRows {
			// Closing the response cancels the rest of the query.
			t.Truncated = true
			break
		}

		t.Data = append(t.Data, row)
	}

	t.Elapsed = time.Since(r.start).Seconds()

	return t, nil
}

// export streams up to maxRows rows as CSV or XLSX to w.
func (c *CH) export(ctx context.Context, w http.ResponseWriter, format, name, sql string, params url.Values, user string, maxRows int) error {
	r, err := c.open(ctx, sql, params, user)
	if err != nil {
		return err
	}
	defer r.Close()

	names := make([]string, len(r.meta))
	kinds := make([]cellKind, len(r.meta))

	for i, m := range r.meta {
		names[i] = m.Name
		kinds[i] = kindOf(m.Type)
	}

	stamp := time.Now().UTC().Format("20060102-150405")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.%s"`, name, stamp, format))

	var (
		writeRow func([]any) error
		finish   func() error
	)

	switch format {
	case "xlsx":
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

		x, err := newXLSX(w, names, kinds)
		if err != nil {
			return err
		}

		writeRow, finish = x.Row, x.Close
		maxRows = min(maxRows, xlsxMaxRows)
	default:
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")

		cw := csv.NewWriter(w)
		_ = cw.Write(names)
		rec := make([]string, len(names))

		writeRow = func(vals []any) error {
			for i := range rec {
				rec[i] = ""
				if i < len(vals) && vals[i] != nil {
					rec[i] = cellString(vals[i])
				}
			}

			return cw.Write(rec)
		}
		finish = func() error {
			cw.Flush()
			return cw.Error()
		}
	}

	for n := 0; n < maxRows; n++ {
		line, err := r.next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			// The download has begun, so the error goes into the file.
			_ = writeRow([]any{"export stopped: " + err.Error()})
			break
		}

		var vals []any

		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()

		if err := dec.Decode(&vals); err != nil {
			return err
		}

		if err := writeRow(vals); err != nil {
			return err
		}
	}

	return finish()
}

// cellString formats a JSON value from ClickHouse for a CSV or XLSX cell:
// arrays are joined with commas and maps written as JSON.
func cellString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = cellString(e)
		}

		return strings.Join(parts, ", ")
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}
