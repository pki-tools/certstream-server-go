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
	"math"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/VictoriaMetrics/metrics"
	"github.com/gorilla/websocket"

	"github.com/d-Rickyy-b/certstream-server-go/internal/models"
)

var version = "dev"

// idleTimeout is how long the websocket may stay silent, with neither a
// message nor a ping, before the loader reconnects.
var idleTimeout = 2 * time.Minute

// setupLogging leaves out the date and time when the output goes to the
// systemd journal, which records its own timestamps.
func setupLogging() {
	if os.Getenv("JOURNAL_STREAM") != "" {
		log.SetFlags(0)
	}
}

// maxDateTime is the latest time a ClickHouse DateTime can hold, in
// February 2106. Certificates with dates outside 1970 to 2106 are skipped.
const maxDateTime = math.MaxUint32

// row holds one certificate's values for the columns in columns.
type row struct {
	Fingerprint   []byte // 32 raw bytes
	SerialNumber  []byte // raw bytes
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
	WildcardSANs  int
	Validation    int8 // validation_type's Enum8 value
	CertType      string
	IsCA          bool

	Seen float64 // when the server saw the entry, unix seconds; not inserted
	key  uint64  // hash of the serial number, for the duplicate filter; not inserted
}

// columns lists the columns the loader sends, in the order appendRow writes
// them, with their types in ct_db_schema.sql. single_sans is computed by
// ClickHouse from san_count and wildcard_sans.
//
// The types are sent in a header with every insert, and ClickHouse refuses
// the insert unless each one matches the table's column type exactly. Plain
// RowBinary has no header: a table with a different type, such as one made
// from an older schema with issuer_ki FixedString(20), would have the data
// read with the wrong layout, giving "Cannot read all data" or "Too large
// string size" instead of an error that names the column.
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
	b = binary.LittleEndian.AppendUint32(b, uint32(r.NotBefore)) // DateTime
	b = appendString(b, string(r.SerialNumber))
	b = binary.LittleEndian.AppendUint32(b, uint32(r.NotAfter))
	b = append(b, r.Fingerprint...)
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
	b = binary.LittleEndian.AppendUint16(b, uint16(r.KeySize))
	b = appendString(b, r.SigAlg)
	b = appendStrings(b, r.SANIdentities)
	b = appendStrings(b, r.RegDomains)
	b = binary.LittleEndian.AppendUint16(b, uint16(r.SANCount))
	b = binary.LittleEndian.AppendUint16(b, uint16(r.WildcardSANs))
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

func main() {
	wsURL := flag.String("ws", "ws://127.0.0.1:8080/", "certstream websocket URL (the lite stream is enough)")
	chURL := flag.String("ch", "http://127.0.0.1:8123", "ClickHouse HTTP(S) URL")
	user := flag.String("user", "default", "ClickHouse user")
	password := flag.String("password", "", "ClickHouse password (visible to local users in the process list; see -password-file)")
	passwordFile := flag.String("password-file", "", "read the ClickHouse password from this file instead of -password")
	table := flag.String("table", "ctlogs.certs", "table to insert into")
	batchSize := flag.Int("batch", 5000, "rows per insert")
	flushEvery := flag.Duration("flush", 5*time.Second, "insert a partial batch after this long")
	retryFor := flag.Duration("retry-for", 2*time.Minute, "keep retrying a failed insert for this long before dropping the batch")
	ignore := newIgnoreRules()
	flag.Var(ignore, "ignore", "ignore certificates where `field=value`; repeat for more rules, none for no rules (fields: issuer_cn, ca_owner, subject_cn, subject_o, ct_log_url, reg_domain)")
	dedupSize := flag.Int("dedup", 2000000, "remember this many recent serial numbers and drop repeated certificates; 0 to disable")
	listen := flag.String("listen", "127.0.0.1:9180", "address for the status page and /metrics; empty to disable")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	setupLogging()

	if *batchSize < 1 {
		log.Fatal("-batch must be at least 1")
	}

	if *passwordFile != "" {
		b, err := os.ReadFile(*passwordFile)
		if err != nil {
			log.Fatalf("reading -password-file: %v", err)
		}

		*password = strings.TrimRight(string(b), "\r\n")
	}

	ch := &clickhouse{
		url:      strings.TrimRight(*chURL, "/") + "/",
		user:     *user,
		password: *password,
		query:    insertQuery(*table),
		client:   &http.Client{Timeout: 60 * time.Second},
		retryFor: *retryFor,
	}

	// Fail fast on a wrong address, credentials, table name or column type
	// by inserting no rows.
	if err := ch.exec(context.Background(), ch.query, header()); err != nil {
		log.Fatalf("ClickHouse check failed: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	for _, rule := range ignore.rules {
		log.Printf("ignoring certificates where %s", rule)

		count := rule.count
		metrics.NewGauge(`certstream_clickhouse_ignored_total{rule="`+promLabel(rule.String())+`"}`,
			func() float64 { return float64(count.Load()) })
	}

	stats.ignore = ignore

	rows := make(chan row, *batchSize*4)
	done := make(chan struct{})
	dd := newDedup(*dedupSize)

	stats.queueLen = func() int { return len(rows) }
	stats.queueCap = func() int { return cap(rows) }
	stats.dedupSize = dd.size

	if *listen != "" {
		go serveStatus(*listen, *wsURL, *table, *batchSize)
	}

	go func() {
		insertLoop(ctx, ch, rows, *batchSize, *flushEvery, dd)
		close(done)
	}()

	go monitor(done)

	readLoop(ctx, *wsURL, rows, ignore, dd)
	close(rows)
	<-done // the remaining rows are inserted before exiting

	log.Printf("stopped: received %d, inserted %d, ignored %d, duplicates %d, skipped %d, failed %d",
		stats.received.Load(), stats.inserted.Load(), stats.ignored.Load(), stats.duplicates.Load(),
		stats.skipped.Load(), stats.failed.Load())
}

// readLoop reads from the websocket until ctx is cancelled, reconnecting
// with a growing delay whenever the connection drops.
func readLoop(ctx context.Context, wsURL string, rows chan<- row, ignore *ignoreRules, dd *dedup) {
	backoff := time.Second

	for ctx.Err() == nil {
		start := time.Now()

		err := readConnection(ctx, wsURL, rows, ignore, dd)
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

func readConnection(ctx context.Context, wsURL string, rows chan<- row, ignore *ignoreRules, dd *dedup) error {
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

	// A connection that goes quiet without closing (a server that hung, or
	// a network path that dropped) would otherwise block ReadMessage for
	// ever. certstream servers ping every 30 seconds, so give up after
	// idleTimeout with neither a message nor a ping, and reconnect.
	_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
	conn.SetPingHandler(func(data string) error {
		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		return conn.WriteControl(websocket.PongMessage, []byte(data), time.Now().Add(10*time.Second))
	})

	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return err
		}

		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))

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

		// Before the duplicate filter, so ignored certificates do not take
		// up its memory.
		if ignore.match(&r) {
			stats.ignored.Add(1)
			continue
		}

		if dd.seen(&r) {
			stats.duplicates.Add(1)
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

	// Hex of the serial's magnitude; a negative serial (invalid, but it
	// happens) arrives malformed and is skipped.
	serial, err := hex.DecodeString(c.SerialNumber)
	if err != nil || len(serial) == 0 {
		return row{}, false
	}

	if c.NotBefore < 0 || c.NotBefore > maxDateTime || c.NotAfter < 0 || c.NotAfter > maxDateTime {
		return row{}, false
	}

	var issuerKI []byte
	if aki := c.Extensions.AuthorityKeyIdentifier; aki != nil {
		issuerKI, _ = hex.DecodeString(*aki) // left empty if malformed
	}

	keyType, keySize := splitKeyType(c.KeyType)

	r := row{
		Fingerprint:   fingerprint,
		SerialNumber:  serial,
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
func insertLoop(ctx context.Context, ch *clickhouse, rows <-chan row, batchSize int, flushEvery time.Duration, dd *dedup) {
	hdr := header()
	buf := append([]byte(nil), hdr...)
	n := 0
	newestSeen := 0.0
	keys := make([]uint64, 0, batchSize)

	ticker := time.NewTicker(flushEvery)
	defer ticker.Stop()

	flush := func() {
		if n == 0 {
			return
		}

		start := time.Now()
		err := ch.insert(ctx, buf)
		took := time.Since(start)

		stats.lastInsertDur.Store(took.Milliseconds())

		if err != nil {
			log.Printf("insert of %d rows failed, dropping them: %v", n, err)
			stats.failed.Add(int64(n))
			dd.forget(keys) // so another copy of these certificates is not dropped as a repeat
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
		keys = keys[:0]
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
			keys = append(keys, r.key)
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
	retryFor                   time.Duration
}

// insert sends one batch, retrying with a growing delay (up to 15 seconds)
// for up to retryFor, so that a ClickHouse restart or a network blip does
// not lose data. While it retries, rows queue up behind it; once the queue
// is full the loader stops reading, and the server drops messages for it.
// Once shutdown has begun (ctx is done) it makes one attempt only, so
// stopping is not held up. Retrying is safe: the table keeps one row per
// certificate whatever is sent twice.
func (ch *clickhouse) insert(ctx context.Context, body []byte) error {
	start := time.Now()
	wait := time.Second

	for {
		err := ch.exec(context.Background(), ch.query, body)
		if err == nil {
			if time.Since(start) > wait {
				log.Printf("insert succeeded after retrying for %s", time.Since(start).Round(time.Second))
			}

			return nil
		}

		stats.insertErrors.Add(1)
		recordError(fmt.Errorf("insert: %w", err))

		if ctx.Err() != nil || time.Since(start)+wait > ch.retryFor {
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
		// Drop the URL, which holds the whole INSERT statement, from
		// connection errors.
		if ue := (*url.Error)(nil); errors.As(err, &ue) {
			return fmt.Errorf("%s %s: %w", ue.Op, ch.url, ue.Err)
		}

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
