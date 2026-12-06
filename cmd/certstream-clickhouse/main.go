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
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/VictoriaMetrics/metrics"
	"github.com/gorilla/websocket"

	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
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

// row is a certificate to insert, with what the loader needs besides.
type row struct {
	chcerts.Row

	Seen float64 // when the server saw the entry, unix seconds; not inserted
	key  uint64  // hash of the serial number, for the duplicate filter; not inserted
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

	ch := chcerts.NewClient(*chURL, *user, *password)
	ch.RetryFor = *retryFor
	ch.OnError = func(err error) {
		stats.insertErrors.Add(1)
		recordError(fmt.Errorf("insert: %w", err))
	}

	query := chcerts.InsertQuery(*table)

	// Fail fast on a wrong address, credentials, table name or column type
	// by inserting no rows.
	if _, err := ch.Query(context.Background(), query, chcerts.Header()); err != nil {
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
		insertLoop(ctx, ch, query, rows, *batchSize, *flushEvery, dd)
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

	if c.NotBefore < 0 || c.NotBefore > chcerts.MaxDateTime || c.NotAfter < 0 || c.NotAfter > chcerts.MaxDateTime {
		return row{}, false
	}

	var issuerKI []byte
	if aki := c.Extensions.AuthorityKeyIdentifier; aki != nil {
		issuerKI, _ = hex.DecodeString(*aki) // left empty if malformed
	}

	keyType, keySize := splitKeyType(c.KeyType)

	r := row{Row: chcerts.Row{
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
		SANCount:      chcerts.Clamp16(c.CertTypeExt.SANCount),
		WildcardSANs:  chcerts.Clamp16(c.CertTypeExt.WildcardSANCount),
		Validation:    chcerts.ValidationType(c.ValidationType),
		CertType:      c.CertType,
		IsCA:          c.IsCA,
	}, Seen: d.Seen}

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

	return s[:i], chcerts.Clamp16(size)
}

// insertLoop batches rows and inserts them until rows is closed.
func insertLoop(ctx context.Context, ch *chcerts.Client, query string, rows <-chan row, batchSize int, flushEvery time.Duration, dd *dedup) {
	hdr := chcerts.Header()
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
		err := ch.Insert(ctx, query, buf)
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

			buf = chcerts.AppendRow(buf, &r.Row)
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

func str(s *string) string {
	if s == nil {
		return ""
	}

	return *s
}
