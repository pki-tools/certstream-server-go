// Package chcerts writes certificate rows to the ctlogs.certs ClickHouse
// table (ct_db_schema.sql). It holds the column list and binary row format
// shared by certstream-clickhouse, certstream-backfill and
// certstream-tiled-backfill, the duplicate filter and ignore rules, and a small
// client for ClickHouse's HTTP interface.
package chcerts

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// MaxDateTime is the latest time a ClickHouse DateTime can hold, in
// February 2106, as Unix seconds. Dates outside 0..MaxDateTime cannot be
// stored.
const MaxDateTime = math.MaxUint32

// Row holds one certificate's values for the columns in columns.
type Row struct {
	Fingerprint   []byte // 32 raw bytes
	SerialNumber  []byte // raw bytes
	CTLogURL      string
	CTLogIndex    uint64
	IssuerKI      []byte // raw bytes, any length
	IssuerCN      string
	CAOwner       string
	NotBefore     int64 // Unix seconds
	NotAfter      int64
	SubjectC      string
	SubjectCN     string
	SubjectO      string
	SubjectST     string
	SubjectExtra  map[string]string
	KeyType       string
	KeySize       int
	SigAlg        string
	SANIdentities []string
	RegDomains    []string
	SANCount      int
	WildcardSANs  int
	Validation    int8 // validation_type's Enum8 value; see ValidationType
	CertType      string
	IsCA          bool
}

// columns lists the columns sent, in the order AppendRow writes them, with
// their types in ct_db_schema.sql. single_sans is computed by ClickHouse
// from san_count and wildcard_sans.
//
// The types are sent in a header with every insert, and ClickHouse refuses
// the insert unless each one matches the table's column type exactly. Plain
// RowBinary has no header: a table with a different type would have the
// data read with the wrong layout, giving "Cannot read all data" or "Too
// large string size" instead of an error that names the column.
var columns = []struct{ name, typ string }{
	{"not_before", "DateTime('UTC')"},
	{"serial_number", "String"},
	{"not_after", "DateTime('UTC')"},
	{"fingerprint_sha256", "FixedString(32)"},
	{"ct_log_url", "LowCardinality(String)"},
	{"ct_log_index", "UInt64"},
	{"issuer_ki", "LowCardinality(String)"},
	{"issuer_cn", "LowCardinality(String)"},
	{"ca_owner", "LowCardinality(String)"},
	{"subject_cn", "String"},
	{"subject_c", "LowCardinality(String)"},
	{"subject_st", "LowCardinality(String)"},
	{"subject_o", "String"},
	{"subject_extra", "Map(LowCardinality(String), String)"},
	{"key_type", "LowCardinality(String)"},
	{"key_size", "UInt16"},
	{"sig_alg", "LowCardinality(String)"},
	{"san_identities", "Array(String)"},
	{"reg_domains", "Array(String)"},
	{"san_count", "UInt16"},
	{"wildcard_sans", "UInt16"},
	{"cert_type", "LowCardinality(String)"},
	{"validation_type", "Enum8('unknown' = 0, 'dv' = 1, 'ov' = 2, 'ev' = 3, 'iv' = 4)"},
	{"is_ca", "Bool"},
}

// InsertQuery returns the INSERT statement for table. The body must start
// with Header() followed by rows written by AppendRow.
func InsertQuery(table string) string {
	names := make([]string, len(columns))
	for i, c := range columns {
		names[i] = c.name
	}

	return "INSERT INTO " + table + " (" + strings.Join(names, ", ") + ") FORMAT RowBinaryWithNamesAndTypes"
}

// Header returns the RowBinaryWithNamesAndTypes header: the number of
// columns, then their names, then their types.
func Header() []byte {
	b := binary.AppendUvarint(nil, uint64(len(columns)))
	for _, c := range columns {
		b = appendString(b, c.name)
	}

	for _, c := range columns {
		b = appendString(b, c.typ)
	}

	return b
}

// validationTypes are the values of the validation_type Enum8 column.
var validationTypes = map[string]int8{"dv": 1, "ov": 2, "ev": 3, "iv": 4}

// ValidationType returns the validation_type value for "dv", "ov", "ev" or
// "iv" in any case, and 0 ('unknown') for anything else.
func ValidationType(s string) int8 {
	return validationTypes[strings.ToLower(strings.TrimSpace(s))]
}

// Clamp16 limits n to the range of a UInt16 column.
func Clamp16(n int) int {
	return max(0, min(n, math.MaxUint16))
}

// AppendRow encodes r in ClickHouse's RowBinary format: integers are little
// endian, strings and arrays are prefixed with their length as a varint, and
// a map is an array of key/value pairs. Unlike JSON, it carries the raw bytes
// that FixedString(32) and the byte columns hold without any conversion.
func AppendRow(b []byte, r *Row) []byte {
	b = binary.LittleEndian.AppendUint32(b, uint32(r.NotBefore)) // DateTime
	b = appendString(b, string(r.SerialNumber))
	b = binary.LittleEndian.AppendUint32(b, uint32(r.NotAfter))

	var fp [32]byte // zeros when the fingerprint is unknown

	copy(fp[:], r.Fingerprint)
	b = append(b, fp[:]...)

	b = appendString(b, r.CTLogURL)
	b = binary.LittleEndian.AppendUint64(b, r.CTLogIndex)
	b = appendString(b, string(r.IssuerKI)) // LowCardinality is sent as its plain type
	b = appendString(b, r.IssuerCN)
	b = appendString(b, r.CAOwner)
	b = appendString(b, r.SubjectCN)
	b = appendString(b, r.SubjectC)
	b = appendString(b, r.SubjectST)
	b = appendString(b, r.SubjectO)

	b = binary.AppendUvarint(b, uint64(len(r.SubjectExtra)))
	for k, v := range r.SubjectExtra {
		b = appendString(b, k)
		b = appendString(b, v)
	}

	b = appendString(b, r.KeyType)
	b = binary.LittleEndian.AppendUint16(b, uint16(Clamp16(r.KeySize)))
	b = appendString(b, r.SigAlg)
	b = appendStrings(b, r.SANIdentities)
	b = appendStrings(b, r.RegDomains)
	b = binary.LittleEndian.AppendUint16(b, uint16(Clamp16(r.SANCount)))
	b = binary.LittleEndian.AppendUint16(b, uint16(Clamp16(r.WildcardSANs)))
	b = appendString(b, r.CertType)
	b = append(b, byte(r.Validation))

	if r.IsCA {
		return append(b, 1)
	}

	return append(b, 0)
}

func appendString(b []byte, s string) []byte {
	b = binary.AppendUvarint(b, uint64(len(s)))
	return append(b, s...)
}

func appendStrings(b []byte, s []string) []byte {
	b = binary.AppendUvarint(b, uint64(len(s)))
	for _, v := range s {
		b = appendString(b, v)
	}

	return b
}

// Client sends queries to ClickHouse's HTTP interface.
type Client struct {
	URL      string // e.g. http://127.0.0.1:8123/
	User     string
	Password string
	HTTP     *http.Client
	Settings url.Values // ClickHouse settings added to every request

	// RetryFor is how long Insert keeps retrying a failed insert.
	RetryFor time.Duration

	// OnError, if set, is called with each failed insert attempt.
	OnError func(error)
}

// NewClient returns a client for the ClickHouse HTTP(S) URL chURL.
func NewClient(chURL, user, password string) *Client {
	return &Client{
		URL:      strings.TrimRight(chURL, "/") + "/",
		User:     user,
		Password: password,
		HTTP:     &http.Client{Timeout: 60 * time.Second},
		RetryFor: 2 * time.Minute,
	}
}

// Insert sends one batch with query, retrying with a growing delay (up to
// 15 seconds) for up to RetryFor, so that a ClickHouse restart or a network
// blip does not lose data. Once ctx is done it makes one attempt only, so
// stopping is not held up. Retrying is safe: the table keeps one row per
// certificate whatever is sent twice.
func (c *Client) Insert(ctx context.Context, query string, body []byte) error {
	start := time.Now()
	wait := time.Second

	for attempt := 1; ; attempt++ {
		_, err := c.Query(context.Background(), query, body)
		if err == nil {
			if attempt > 1 {
				log.Printf("insert succeeded after %d attempts over %s", attempt, time.Since(start).Round(time.Second))
			}

			return nil
		}

		if c.OnError != nil {
			c.OnError(err)
		}

		if ctx.Err() != nil || time.Since(start)+wait > c.RetryFor {
			return err
		}

		log.Printf("insert failed, retrying in %s: %v", wait, err)

		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}

		wait = min(wait*2, 15*time.Second)
	}
}

// Query runs query with body as its data and returns the response. With no
// data (body nil) the query itself is sent as the body, which allows a much
// longer query than the URL does.
func (c *Client) Query(ctx context.Context, query string, body []byte) ([]byte, error) {
	params := url.Values{}
	if body != nil {
		params.Set("query", query)
	} else {
		body = []byte(query)
	}

	resp, err := c.send(ctx, params, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return io.ReadAll(resp.Body)
}

// Open runs query, adding params (settings, and param_ values for query
// parameters) to the client's Settings, and returns the response for the
// caller to read as it arrives and close. Closing it early cancels a
// read-only query when cancel_http_readonly_queries_on_client_close is set.
func (c *Client) Open(ctx context.Context, query string, params url.Values) (*http.Response, error) {
	return c.send(ctx, params, []byte(query))
}

func (c *Client) send(ctx context.Context, extra url.Values, body []byte) (*http.Response, error) {
	params := url.Values{}
	for k, v := range c.Settings {
		params[k] = v
	}

	for k, v := range extra {
		params[k] = v
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"?"+params.Encode(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	// Credentials go in headers rather than the URL so they stay out of
	// ClickHouse's and any proxy's access logs.
	req.Header.Set("X-ClickHouse-User", c.User)
	req.Header.Set("X-ClickHouse-Key", c.Password)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		// Drop the URL, which holds the whole statement, from connection
		// errors.
		if ue := (*url.Error)(nil); errors.As(err, &ue) {
			return nil, fmt.Errorf("%s %s: %w", ue.Op, c.URL, ue.Err)
		}

		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()

		return nil, errors.New(resp.Status + ": " + strings.TrimSpace(string(msg)))
	}

	return resp, nil
}
