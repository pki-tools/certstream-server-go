// certstream-clickhouse reads certificates from a certstream websocket and
// inserts them into the ctlogs.certs ClickHouse table (see ct_db_schema.sql).
//
// It talks to ClickHouse over its HTTP interface in the
// RowBinaryWithNamesAndTypes format, so it needs no client library. Rows are buffered and sent in batches, either when a batch is full
// or when the flush interval passes, whichever comes first.
//
// Example:
//
//	certstream-clickhouse -ws ws://127.0.0.1:8080/ \
//	    -ch http://127.0.0.1:8123 -user loader -password secret
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gorilla/websocket"

	"github.com/d-Rickyy-b/certstream-server-go/internal/models"
)

var version = "dev"

// maxNotAfter mirrors the table's chk_not_after_bounded constraint. A single
// row that breaks a CHECK constraint makes ClickHouse reject the whole
// insert, so such rows are dropped here instead.
var maxNotAfter = time.Date(2061, 1, 1, 0, 0, 0, 0, time.UTC).Unix()

// row holds one certificate's values for the columns in columns.
type row struct {
	Fingerprint   []byte // 32 raw bytes
	SerialNumber  string
	CTLogURL      string
	CTLogIndex    uint64
	IssuerKI      []byte // raw bytes, any length
	IssuerCN      string
	CAOwner       string
	NotBefore     int64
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
	SingleSANs    int
	WildcardSANs  int
	Validation    int8 // validation_type's Enum8 value
	CertType      string
	IsCA          bool

	Seen float64 // when the server saw the entry, unix seconds; not inserted
}

// columns lists the columns the loader sends, in the order appendRow writes
// them, with their types in ct_db_schema.sql. Columns not listed take their
// defaults: crt_sh_id and issuer_ca_id are 0 (certstream has no crt.sh IDs),
// has_real_fingerprint is true, and ingested_at, lifetime_days and cert_key
// are filled in by ClickHouse.
//
// The types are sent in a header with every insert, and ClickHouse refuses
// the insert unless each one matches the table's column type exactly. Plain
// RowBinary has no header: a table with a different type, such as one made
// from an older schema with issuer_ki FixedString(20), would have the data
// read with the wrong layout, giving "Cannot read all data" or "Too large
// string size" instead of an error that names the column.
var columns = []struct{ name, typ string }{
	{"fingerprint_sha256", "FixedString(32)"},
	{"serial_number", "String"},
	{"ct_log_url", "LowCardinality(String)"},
	{"ct_log_index", "UInt64"},
	{"issuer_ki", "String"},
	{"issuer_cn", "LowCardinality(String)"},
	{"ca_owner", "LowCardinality(String)"},
	{"not_before", "DateTime('UTC')"},
	{"not_after", "DateTime('UTC')"},
	{"nb_date", "Date"},
	{"na_date", "Date"},
	{"subject_c", "LowCardinality(String)"},
	{"subject_cn", "String"},
	{"subject_o", "String"},
	{"subject_st", "LowCardinality(String)"},
	{"subject_extra", "Map(String, String)"},
	{"key_type", "LowCardinality(String)"},
	{"key_size", "UInt16"},
	{"sig_alg", "LowCardinality(String)"},
	{"san_identities", "Array(String)"},
	{"reg_domains", "Array(String)"},
	{"san_count", "UInt16"},
	{"single_sans", "UInt16"},
	{"wildcard_sans", "UInt16"},
	{"validation_type", "Enum8('unknown' = 0, 'dv' = 1, 'ov' = 2, 'ev' = 3, 'iv' = 4)"},
	{"cert_type", "LowCardinality(String)"},
	{"is_ca", "Bool"},
}

// insertQuery returns the INSERT statement for table.
func insertQuery(table string) string {
	names := make([]string, len(columns))
	for i, c := range columns {
		names[i] = c.name
	}

	return "INSERT INTO " + table + " (" + strings.Join(names, ", ") + ") FORMAT RowBinaryWithNamesAndTypes"
}

// header returns the RowBinaryWithNamesAndTypes header: the number of
// columns, then their names, then their types.
func header() []byte {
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
var validationTypes = map[string]int8{"dv": 1, "ov": 2, "ev": 3, "iv": 4} // anything else is 'unknown' = 0

// appendRow encodes r in ClickHouse's RowBinary format: integers are little
// endian, strings and arrays are prefixed with their length as a varint, and
// a map is an array of key/value pairs. Unlike JSON, it carries the raw bytes
// that FixedString(32) and issuer_ki hold without any conversion.
func appendRow(b []byte, r *row) []byte {
	b = append(b, r.Fingerprint...)
	b = appendString(b, r.SerialNumber)
	b = appendString(b, r.CTLogURL)
	b = binary.LittleEndian.AppendUint64(b, r.CTLogIndex)
	b = appendString(b, string(r.IssuerKI))
	b = appendString(b, r.IssuerCN)
	b = appendString(b, r.CAOwner)
	b = binary.LittleEndian.AppendUint32(b, uint32(r.NotBefore)) // DateTime
	b = binary.LittleEndian.AppendUint32(b, uint32(r.NotAfter))
	b = binary.LittleEndian.AppendUint16(b, uint16(r.NotBefore/86400)) // Date, days since 1970
	b = binary.LittleEndian.AppendUint16(b, uint16(r.NotAfter/86400))
	b = appendString(b, r.SubjectC)
	b = appendString(b, r.SubjectCN)
	b = appendString(b, r.SubjectO)
	b = appendString(b, r.SubjectST)

	b = binary.AppendUvarint(b, uint64(len(r.SubjectExtra)))
	for k, v := range r.SubjectExtra {
		b = appendString(b, k)
		b = appendString(b, v)
	}

	b = appendString(b, r.KeyType)
	b = binary.LittleEndian.AppendUint16(b, uint16(r.KeySize))
	b = appendString(b, r.SigAlg)
	b = appendStrings(b, r.SANIdentities)
	b = appendStrings(b, r.RegDomains)
	b = binary.LittleEndian.AppendUint16(b, uint16(r.SANCount))
	b = binary.LittleEndian.AppendUint16(b, uint16(r.SingleSANs))
	b = binary.LittleEndian.AppendUint16(b, uint16(r.WildcardSANs))
	b = append(b, byte(r.Validation))
	b = appendString(b, r.CertType)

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

func main() {
	wsURL := flag.String("ws", "ws://127.0.0.1:8080/", "certstream websocket URL (the lite stream is enough)")
	chURL := flag.String("ch", "http://127.0.0.1:8123", "ClickHouse HTTP(S) URL")
	user := flag.String("user", "default", "ClickHouse user")
	password := flag.String("password", "", "ClickHouse password")
	table := flag.String("table", "ctlogs.certs", "table to insert into")
	batchSize := flag.Int("batch", 5000, "rows per insert")
	flushEvery := flag.Duration("flush", 5*time.Second, "insert a partial batch after this long")
	listen := flag.String("listen", "127.0.0.1:9180", "address for the status page and /metrics; empty to disable")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	if *batchSize < 1 {
		log.Fatal("-batch must be at least 1")
	}

	ch := &clickhouse{
		url:      strings.TrimRight(*chURL, "/") + "/",
		user:     *user,
		password: *password,
		query:    insertQuery(*table),
		client:   &http.Client{Timeout: 60 * time.Second},
	}

	// Fail fast on a wrong address, credentials, table name or column type
	// by inserting no rows.
	if err := ch.exec(context.Background(), ch.query, header()); err != nil {
		log.Fatalf("ClickHouse check failed: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rows := make(chan row, *batchSize*4)
	done := make(chan struct{})

	stats.queueLen = func() int { return len(rows) }
	stats.queueCap = func() int { return cap(rows) }

	if *listen != "" {
		go serveStatus(*listen, *wsURL, *table, *batchSize)
	}

	go func() {
		insertLoop(ch, rows, *batchSize, *flushEvery)
		close(done)
	}()

	go monitor(done)

	readLoop(ctx, *wsURL, rows)
	close(rows)
	<-done // the remaining rows are inserted before exiting

	log.Printf("stopped: received %d, inserted %d, skipped %d, failed %d",
		stats.received.Load(), stats.inserted.Load(), stats.skipped.Load(), stats.failed.Load())
}

// readLoop reads from the websocket until ctx is cancelled, reconnecting
// with a growing delay whenever the connection drops.
func readLoop(ctx context.Context, wsURL string, rows chan<- row) {
	backoff := time.Second

	for ctx.Err() == nil {
		start := time.Now()

		err := readConnection(ctx, wsURL, rows)
		stats.connected.Store(false)

		if ctx.Err() != nil {
			return
		}

		recordError(fmt.Errorf("websocket: %w", err))
		stats.reconnects.Add(1)

		if time.Since(start) > time.Minute {
			backoff = time.Second
		}

		log.Printf("websocket: %v; reconnecting in %s", err, backoff)

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}

		backoff = min(backoff*2, 30*time.Second)
	}
}

func readConnection(ctx context.Context, wsURL string, rows chan<- row) error {
	conn, _, err := websocket.DefaultDialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		return err
	}
	defer conn.Close()

	log.Printf("connected to %s", wsURL)
	stats.connectedSince.Store(time.Now().UnixMilli())
	stats.connected.Store(true)

	// Unblock ReadMessage on shutdown.
	stopClose := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopClose()

	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return err
		}

		var entry models.Entry
		if err := json.Unmarshal(msg, &entry); err != nil || entry.MessageType != "certificate_update" {
			continue
		}

		stats.received.Add(1)

		r, ok := toRow(&entry.Data)
		if !ok {
			stats.skipped.Add(1)
			continue
		}

		select {
		case rows <- r:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// toRow maps a certstream entry onto the table's columns. It returns false
// for entries the table would reject.
func toRow(d *models.Data) (row, bool) {
	c := &d.LeafCert

	fingerprint, err := hex.DecodeString(strings.ReplaceAll(c.SHA256, ":", ""))
	if err != nil || len(fingerprint) != 32 {
		return row{}, false // also catches the domains-only stream, which has no certificate fields
	}

	if c.SerialNumber == "" || c.NotBefore < 0 || c.NotAfter >= maxNotAfter || c.NotBefore > c.NotAfter {
		return row{}, false
	}

	var issuerKI []byte
	if aki := c.Extensions.AuthorityKeyIdentifier; aki != nil {
		issuerKI, _ = hex.DecodeString(*aki) // left empty if malformed
	}

	keyType, keySize := splitKeyType(c.KeyType)

	r := row{
		Fingerprint:   fingerprint,
		SerialNumber:  c.SerialNumber,
		CTLogURL:      d.Source.URL,
		CTLogIndex:    d.CertIndex,
		IssuerKI:      issuerKI,
		IssuerCN:      str(c.Issuer.CN),
		CAOwner:       c.CAOwner,
		NotBefore:     c.NotBefore,
		NotAfter:      c.NotAfter,
		SubjectC:      str(c.Subject.C),
		SubjectCN:     str(c.Subject.CN),
		SubjectO:      str(c.Subject.O),
		SubjectST:     str(c.Subject.ST),
		SubjectExtra:  subjectExtra(&c.Subject),
		KeyType:       keyType,
		KeySize:       keySize,
		SigAlg:        c.SignatureAlgorithm,
		SANIdentities: c.AllDomains,
		RegDomains:    c.AllRegDomains,
		SANCount:      clamp16(c.CertTypeExt.SANCount),
		SingleSANs:    clamp16(c.CertTypeExt.SingleSANCount),
		WildcardSANs:  clamp16(c.CertTypeExt.WildcardSANCount),
		Validation:    validationTypes[strings.ToLower(c.ValidationType)],
		CertType:      c.CertType,
		IsCA:          c.IsCA,
		Seen:          d.Seen,
	}

	return r, true
}

// subjectExtra collects the subject attributes that have no column of their
// own. Locality and organizational unit come from the subject fields; street
// address, postal code and serial number are only in "aggregated".
func subjectExtra(s *models.Subject) map[string]string {
	extra := map[string]string{}

	if v := str(s.L); v != "" {
		extra["L"] = v
	}

	if v := str(s.OU); v != "" {
		extra["OU"] = v
	}

	if s.Aggregated != nil {
		var agg struct {
			StreetAddress string `json:"street_address"`
			PostalCode    string `json:"postal_code"`
			SerialNumber  string `json:"serial_number"`
		}

		if json.Unmarshal([]byte(*s.Aggregated), &agg) == nil {
			if agg.StreetAddress != "" {
				extra["street"] = agg.StreetAddress
			}

			if agg.PostalCode != "" {
				extra["postalCode"] = agg.PostalCode
			}

			if agg.SerialNumber != "" {
				extra["serialNumber"] = agg.SerialNumber
			}
		}
	}

	return extra
}

// splitKeyType splits certstream's key type, e.g. "RSA2048" or "ECDSA256",
// into the algorithm and the size. The size is 0 when certstream gives none,
// as for "Unknown".
func splitKeyType(s string) (string, int) {
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}

	size, err := strconv.Atoi(s[i:])
	if err != nil || i == 0 {
		return s, 0
	}

	return s[:i], clamp16(size)
}

// insertLoop batches rows and inserts them until rows is closed.
func insertLoop(ch *clickhouse, rows <-chan row, batchSize int, flushEvery time.Duration) {
	hdr := header()
	buf := append([]byte(nil), hdr...)
	n := 0
	newestSeen := 0.0

	ticker := time.NewTicker(flushEvery)
	defer ticker.Stop()

	flush := func() {
		if n == 0 {
			return
		}

		start := time.Now()
		err := ch.insert(buf)
		took := time.Since(start)

		stats.lastInsertDur.Store(took.Milliseconds())

		if err != nil {
			log.Printf("insert of %d rows failed, dropping them: %v", n, err)
			stats.failed.Add(int64(n))
		} else {
			insertDuration.Update(took.Seconds())
			stats.inserted.Add(int64(n))
			stats.inserts.Add(1)

			now := time.Now().UnixMilli()
			stats.lastInsertAt.Store(now)

			if newestSeen > 0 {
				stats.lastLag.Store(max(0, now-int64(newestSeen*1000)))
			}
		}

		buf = buf[:len(hdr)]
		n = 0
		newestSeen = 0
	}

	for {
		select {
		case r, ok := <-rows:
			if !ok {
				flush()
				return
			}

			buf = appendRow(buf, &r)
			n++
			newestSeen = max(newestSeen, r.Seen)
			if n >= batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

type clickhouse struct {
	url, user, password, query string
	client                     *http.Client
}

// insert sends one batch, retrying a few times so that a short ClickHouse
// restart does not lose data. Retrying is safe: ClickHouse discards a
// repeated identical insert block, and the table deduplicates anyway.
func (ch *clickhouse) insert(body []byte) error {
	var err error

	for attempt, wait := 0, time.Second; attempt < 4; attempt, wait = attempt+1, wait*2 {
		if attempt > 0 {
			log.Printf("insert failed, retrying in %s: %v", wait, err)
			time.Sleep(wait)
		}

		if err = ch.exec(context.Background(), ch.query, body); err == nil {
			return nil
		}

		stats.insertErrors.Add(1)
		recordError(fmt.Errorf("insert: %w", err))
	}

	return err
}

func (ch *clickhouse) exec(ctx context.Context, query string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ch.url+"?query="+url.QueryEscape(query), bytes.NewReader(body))
	if err != nil {
		return err
	}

	// Credentials go in headers rather than the URL so they stay out of
	// ClickHouse's and any proxy's access logs.
	req.Header.Set("X-ClickHouse-User", ch.user)
	req.Header.Set("X-ClickHouse-Key", ch.password)

	resp, err := ch.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return errors.New(resp.Status + ": " + strings.TrimSpace(string(msg)))
	}

	_, _ = io.Copy(io.Discard, resp.Body)

	return nil
}

func str(s *string) string {
	if s == nil {
		return ""
	}

	return *s
}

func clamp16(n int) int {
	return max(0, min(n, 65535))
}
