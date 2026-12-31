package main

import (
	_ "embed"
	"encoding/json"
	"log"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VictoriaMetrics/metrics"

	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

// stats holds the loader's counters. They are cumulative since start.
//
// A certificate counts as received when it is read from the websocket, and
// as inserted only once ClickHouse has accepted the batch holding it. The
// difference, less duplicates, skipped and failed, is pending: rows waiting
// in the queue, in the batch being built, or in an insert still running.
var stats struct {
	received, inserted, ignored, duplicates, skipped, failed atomic.Int64

	inserts      atomic.Int64 // batches inserted
	insertErrors atomic.Int64 // failed insert attempts, including those retried
	reconnects   atomic.Int64

	connected      atomic.Bool
	connectedSince atomic.Int64 // unix ms

	lastInsertAt  atomic.Int64 // unix ms
	lastInsertDur atomic.Int64 // ms, for the whole batch including retries
	lastLag       atomic.Int64 // ms from the server seeing the newest row to its insert

	lastError atomic.Pointer[errorInfo]

	queueLen, queueCap, dedupSize func() int
	ignore                        *chcerts.IgnoreRules
}

type errorInfo struct {
	At      int64  `json:"at"` // unix ms
	Message string `json:"message"`
}

func recordError(err error) {
	stats.lastError.Store(&errorInfo{At: time.Now().UnixMilli(), Message: err.Error()})
}

func pending() int64 {
	return stats.received.Load() - stats.ignored.Load() - stats.duplicates.Load() - stats.skipped.Load() -
		stats.inserted.Load() - stats.failed.Load()
}

var insertDuration = metrics.NewHistogram("certstream_clickhouse_insert_duration_seconds")

func init() {
	gauge := func(name string, f func() float64) { metrics.NewGauge(name, f) }
	counter := func(v *atomic.Int64) func() float64 { return func() float64 { return float64(v.Load()) } }

	gauge(`certstream_clickhouse_certificates_total{state="received"}`, counter(&stats.received))
	gauge(`certstream_clickhouse_certificates_total{state="inserted"}`, counter(&stats.inserted))
	gauge(`certstream_clickhouse_certificates_total{state="ignored"}`, counter(&stats.ignored))
	gauge(`certstream_clickhouse_certificates_total{state="duplicate"}`, counter(&stats.duplicates))
	gauge(`certstream_clickhouse_certificates_total{state="skipped"}`, counter(&stats.skipped))
	gauge(`certstream_clickhouse_certificates_total{state="failed"}`, counter(&stats.failed))
	gauge(`certstream_clickhouse_certificates_pending`, func() float64 { return float64(pending()) })
	gauge(`certstream_clickhouse_inserts_total`, counter(&stats.inserts))
	gauge(`certstream_clickhouse_insert_errors_total`, counter(&stats.insertErrors))
	gauge(`certstream_clickhouse_websocket_reconnects_total`, counter(&stats.reconnects))
	gauge(`certstream_clickhouse_websocket_connected`, func() float64 {
		if stats.connected.Load() {
			return 1
		}

		return 0
	})
	gauge(`certstream_clickhouse_queue_length`, func() float64 { return float64(stats.queueLen()) })
	gauge(`certstream_clickhouse_queue_capacity`, func() float64 { return float64(stats.queueCap()) })
	gauge(`certstream_clickhouse_dedup_entries`, func() float64 { return float64(stats.dedupSize()) })
	gauge(`certstream_clickhouse_last_insert_timestamp_seconds`, func() float64 {
		return float64(stats.lastInsertAt.Load()) / 1000
	})
	gauge(`certstream_clickhouse_lag_seconds`, func() float64 { return float64(stats.lastLag.Load()) / 1000 })
}

// history keeps a sample of the counters every sampleEvery, for the rates
// in the log and the dashboard's chart.
const (
	sampleEvery = 5 * time.Second
	historyLen  = 360 // 30 minutes
)

type sample struct {
	At       int64 `json:"at"` // unix ms
	Received int64 `json:"received"`
	Inserted int64 `json:"inserted"`
}

var history struct {
	sync.Mutex
	samples []sample
}

func takeSample() {
	s := sample{At: time.Now().UnixMilli(), Received: stats.received.Load(), Inserted: stats.inserted.Load()}

	history.Lock()
	defer history.Unlock()

	history.samples = append(history.samples, s)
	if len(history.samples) > historyLen {
		history.samples = history.samples[len(history.samples)-historyLen:]
	}
}

// rates returns certificates per second received and inserted over roughly
// the last window, from the samples.
func rates(window time.Duration) (received, inserted float64) {
	history.Lock()
	defer history.Unlock()

	n := len(history.samples)
	if n < 2 {
		return 0, 0
	}

	last := history.samples[n-1]
	first := history.samples[max(0, n-1-int(window/sampleEvery))]

	secs := float64(last.At-first.At) / 1000
	if secs <= 0 {
		return 0, 0
	}

	return float64(last.Received-first.Received) / secs, float64(last.Inserted-first.Inserted) / secs
}

// monitor samples the counters and writes a log line every minute.
func monitor(stop <-chan struct{}) {
	ticker := time.NewTicker(sampleEvery)
	defer ticker.Stop()

	takeSample()

	for i := 1; ; i++ {
		select {
		case <-stop:
			return
		case <-ticker.C:
			takeSample()

			if i%int(time.Minute/sampleEvery) == 0 {
				rr, ir := rates(time.Minute)
				log.Printf("received %d (%.0f/s), inserted %d (%.0f/s), ignored %d, duplicates %d, pending %d, skipped %d, failed %d, queue %d/%d, lag %.1fs",
					stats.received.Load(), rr, stats.inserted.Load(), ir, stats.ignored.Load(), stats.duplicates.Load(), pending(),
					stats.skipped.Load(), stats.failed.Load(), stats.queueLen(), stats.queueCap(),
					float64(stats.lastLag.Load())/1000)
			}
		}
	}
}

type status struct {
	Version        string     `json:"version"`
	Started        int64      `json:"started"`
	Now            int64      `json:"now"`
	WebsocketURL   string     `json:"websocket_url"`
	Table          string     `json:"table"`
	Connected      bool       `json:"connected"`
	ConnectedSince int64      `json:"connected_since"`
	Reconnects     int64      `json:"reconnects"`
	Received       int64      `json:"received"`
	Inserted       int64      `json:"inserted"`
	Ignored        int64      `json:"ignored"`
	IgnoreRules    []ruleStat `json:"ignore_rules"`
	Duplicates     int64      `json:"duplicates"`
	DedupEntries   int        `json:"dedup_entries"`
	Skipped        int64      `json:"skipped"`
	Failed         int64      `json:"failed"`
	Pending        int64      `json:"pending"`
	ReceivedRate   float64    `json:"received_per_second"`
	InsertedRate   float64    `json:"inserted_per_second"`
	Inserts        int64      `json:"inserts"`
	InsertErrors   int64      `json:"insert_errors"`
	LastInsertAt   int64      `json:"last_insert_at"`
	LastInsertMs   int64      `json:"last_insert_ms"`
	LagMs          int64      `json:"lag_ms"`
	QueueLen       int        `json:"queue_length"`
	QueueCap       int        `json:"queue_capacity"`
	BatchSize      int        `json:"batch_size"`
	LastError      *errorInfo `json:"last_error"`
	History        []sample   `json:"history"`
}

//go:embed dashboard.html
var dashboardHTML []byte

// serveStatus serves the dashboard at /, its data at /stats.json and
// Prometheus metrics at /metrics.
func serveStatus(addr, wsURL, table string, batchSize int) {
	started := time.Now().UnixMilli()

	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(dashboardHTML)
	})
	mux.HandleFunc("/stats.json", func(w http.ResponseWriter, _ *http.Request) {
		rr, ir := rates(time.Minute)

		history.Lock()
		h := append([]sample(nil), history.samples...)
		history.Unlock()

		s := status{
			Version: version, Started: started, Now: time.Now().UnixMilli(),
			WebsocketURL: wsURL, Table: table,
			Connected: stats.connected.Load(), ConnectedSince: stats.connectedSince.Load(),
			Reconnects: stats.reconnects.Load(),
			Received:   stats.received.Load(), Inserted: stats.inserted.Load(),
			Ignored: stats.ignored.Load(), IgnoreRules: ruleStats(),
			Duplicates: stats.duplicates.Load(), DedupEntries: stats.dedupSize(),
			Skipped: stats.skipped.Load(), Failed: stats.failed.Load(), Pending: pending(),
			ReceivedRate: round1(rr), InsertedRate: round1(ir),
			Inserts: stats.inserts.Load(), InsertErrors: stats.insertErrors.Load(),
			LastInsertAt: stats.lastInsertAt.Load(), LastInsertMs: stats.lastInsertDur.Load(),
			LagMs:    stats.lastLag.Load(),
			QueueLen: stats.queueLen(), QueueCap: stats.queueCap(), BatchSize: batchSize,
			LastError: stats.lastError.Load(), History: h,
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(s)
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		metrics.WritePrometheus(w, true)
	})

	log.Printf("status page on http://%s/ (metrics at /metrics)", addr)

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("status listener: %v", err)
	}
}

type ruleStat struct {
	Rule    string `json:"rule"`
	Ignored int64  `json:"ignored"`
}

func ruleStats() []ruleStat {
	if stats.ignore == nil {
		return []ruleStat{}
	}

	rules := stats.ignore.Rules()
	out := make([]ruleStat, len(rules))
	for i, r := range rules {
		out[i] = ruleStat{Rule: r.String(), Ignored: r.Count()}
	}

	return out
}

func round1(f float64) float64 {
	return math.Round(f*10) / 10
}
