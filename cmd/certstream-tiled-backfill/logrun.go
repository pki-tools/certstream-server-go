package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/sunlight"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/d-Rickyy-b/certstream-server-go/internal/certificatetransparency"
	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

// runConfig is what every log's run shares.
type runConfig struct {
	from, to         time.Time // the period, by log timestamp; zero to use indexes
	slack            time.Duration
	startIdx, endIdx int64 // with no period; endIdx < 0 means the tree size
	rangeKey         string

	ua               string
	fetchConcurrency int
	cacheDir         string
	chunkEntries     int
	parsers          chan struct{} // limits parsing goroutines across logs
	ignore           *chcerts.IgnoreRules
	dd               *chcerts.Dedup
	dryRun           bool

	st   *state
	c    *counters
	pipe *pipeline
}

func (rc *runConfig) period() bool { return !rc.from.IsZero() }

// logRun is one log's load: its range, and how far it has got.
type logRun struct {
	spec       logSpec
	key        string
	start, end int64
	pos        atomic.Int64 // the next index to read
	st         *state

	mu       sync.Mutex
	nextSeq  int           // the next chunk expected to finish, in order
	finished map[int]int64 // chunks finished ahead of nextSeq → their end
	next     int64         // every entry before this is in ClickHouse

	parseErrs atomic.Int64
}

// chunkDone records a chunk as inserted (or entirely filtered out) and
// moves the log's resume point past every chunk finished in order.
func (l *logRun) chunkDone(seq int, end int64) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.finished[seq] = end
	moved := false

	for {
		e, ok := l.finished[l.nextSeq]
		if !ok {
			break
		}

		delete(l.finished, l.nextSeq)
		l.nextSeq++
		l.next = e
		moved = true
	}

	if moved {
		l.st.set(l.key, logState{Log: l.spec.URL, Range: l.key[len(l.spec.URL)+1:], Start: l.start, End: l.end, Next: l.next, Done: l.next >= l.end})
	}
}

// newClient opens a log for verified reading.
func newClient(spec logSpec, rc *runConfig) (*sunlight.Client, error) {
	prefix := spec.Source
	if prefix == "" {
		prefix = spec.URL
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = max(rc.fetchConcurrency, 2)

	return sunlight.NewClient(&sunlight.ClientConfig{
		MonitoringPrefix: prefix,
		PublicKey:        spec.Key,
		UserAgent:        rc.ua,
		ConcurrencyLimit: rc.fetchConcurrency,
		Cache:            rc.cacheDir,
		Timeout:          15 * time.Minute,
		HTTPClient:       &http.Client{Transport: transport, Timeout: 2 * time.Minute},
		Logger:           slog.New(retryLogHandler{log: spec.Name}),
	})
}

// prepare reads the log's checkpoint, works out the range to load, and
// applies any saved progress. It returns the client for reading.
func prepare(ctx context.Context, spec logSpec, rc *runConfig) (*logRun, *sunlight.Client, tlog.Tree, error) {
	if spec.Key == nil {
		return nil, nil, tlog.Tree{}, errors.New("no public key for this log; give -key")
	}

	client, err := newClient(spec, rc)
	if err != nil {
		return nil, nil, tlog.Tree{}, err
	}

	cp, _, err := client.Checkpoint(ctx)
	if err != nil {
		return nil, nil, tlog.Tree{}, fmt.Errorf("checkpoint: %w", err)
	}

	tree := cp.Tree

	var start, end int64

	if rc.period() {
		tr := newTileReader(client.TileReader(), tree.N)

		if start, err = tr.indexAtTime(ctx, rc.from.Add(-rc.slack)); err != nil {
			return nil, nil, tlog.Tree{}, err
		}

		if end, err = tr.indexAtTime(ctx, rc.to.Add(rc.slack)); err != nil {
			return nil, nil, tlog.Tree{}, err
		}
	} else {
		start, end = rc.startIdx, rc.endIdx
		if end < 0 || end > tree.N {
			end = tree.N
		}

		start = min(start, end)
	}

	l := &logRun{spec: spec, key: spec.URL + " " + rc.rangeKey, start: start, end: end, st: rc.st, finished: map[int]int64{}}
	l.next = start

	if saved, ok := rc.st.get(l.key); ok && saved.Next > start && saved.Next <= end {
		log.Printf("%s: resuming at %d (saved progress)", spec.Name, saved.Next)
		l.next = saved.Next
	}

	l.pos.Store(l.next)

	return l, client, tree, nil
}

// load reads the log's range, parses it and hands it to the pipeline.
func (l *logRun) load(ctx context.Context, client *sunlight.Client, tree tlog.Tree, rc *runConfig) error {
	if l.next >= l.end {
		return nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		select {
		case <-rc.pipe.failed:
			cancel()
		case <-ctx.Done():
		}
	}()

	type item struct {
		idx int64
		e   *sunlight.LogEntry
	}

	batch := make([]item, 0, rc.chunkEntries)
	seq := 0

	flushChunk := func(end int64) bool {
		c := &chunk{log: l, seq: seq, end: end}
		seq++

		// Parse in pieces of a tile, in parallel, keeping index order.
		const piece = sunlight.TileWidth

		parts := make([][]chcerts.Row, (len(batch)+piece-1)/piece)
		keys := make([][]uint64, len(parts))

		var wg sync.WaitGroup

		for p := range parts {
			rc.parsers <- struct{}{}

			wg.Add(1)

			go func() {
				defer func() { <-rc.parsers; wg.Done() }()

				for _, it := range batch[p*piece : min((p+1)*piece, len(batch))] {
					if r, k, ok := l.row(it.idx, it.e, rc); ok {
						parts[p] = append(parts[p], r)
						keys[p] = append(keys[p], k)
					}
				}
			}()
		}

		wg.Wait()

		for p := range parts {
			c.rows = append(c.rows, parts[p]...)
			c.keys = append(c.keys, keys[p]...)
		}

		batch = batch[:0]

		return rc.pipe.send(ctx, c)
	}

	var last int64 = l.next - 1

	// One pass stops short of a trailing partial tile, which the client
	// fetches only when asked to start inside it; so read until the range is
	// done or a pass makes no progress.
	for last+1 < l.end {
		before := last

		for idx, e := range client.Entries(ctx, tree, last+1) {
			if idx >= l.end {
				break
			}

			batch = append(batch, item{idx, e})
			last = idx
			l.pos.Store(idx + 1)
			rc.c.read.Add(1)

			if len(batch) >= rc.chunkEntries && !flushChunk(idx+1) {
				return ctx.Err()
			}
		}

		if err := client.Err(); err != nil && ctx.Err() == nil {
			// Send what was read, so its progress is kept.
			if len(batch) > 0 {
				flushChunk(last + 1)
			}

			return fmt.Errorf("reading entries: %w", err)
		}

		if ctx.Err() != nil {
			return ctx.Err()
		}

		if last == before {
			break
		}
	}

	if len(batch) > 0 && !flushChunk(last+1) {
		return ctx.Err()
	}

	if last+1 < l.end {
		return fmt.Errorf("the log ended at %d, before %d", last+1, l.end)
	}

	return nil
}

// row turns an entry into a row, or says why it is skipped.
func (l *logRun) row(idx int64, e *sunlight.LogEntry, rc *runConfig) (chcerts.Row, uint64, bool) {
	if rc.period() {
		if ts := time.UnixMilli(e.Timestamp); ts.Before(rc.from) || !ts.Before(rc.to) {
			rc.c.outOfPeriod.Add(1)
			return chcerts.Row{}, 0, false
		}
	}

	me, err := certificatetransparency.ParseTiledEntry(e, idx, l.spec.Name, l.spec.URL, l.spec.Operator)
	if err != nil {
		rc.c.parseErrors.Add(1)

		if l.parseErrs.Add(1) <= 5 {
			log.Printf("%s: %v", l.spec.Name, err)
		}

		return chcerts.Row{}, 0, false
	}

	r, ok := chcerts.FromData(&me.Data)
	if !ok {
		rc.c.rejected.Add(1)
		return chcerts.Row{}, 0, false
	}

	// Before the duplicate filter, so ignored certificates take none of its
	// memory.
	if rc.ignore.Match(&r) {
		rc.c.ignored.Add(1)
		return chcerts.Row{}, 0, false
	}

	key, dup := rc.dd.Seen(r.SerialNumber)
	if dup {
		rc.c.duplicates.Add(1)
		return chcerts.Row{}, 0, false
	}

	return r, key, true
}

// retryLogHandler logs the tile client's retries (429s, 5xxs, network
// errors) briefly, so slow progress is explained.
type retryLogHandler struct{ log string }

func (h retryLogHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelInfo }

func (h retryLogHandler) Handle(_ context.Context, r slog.Record) error {
	// Every tile fetch is logged at the same level; only retries matter.
	if !strings.Contains(r.Message, "retr") && r.Level < slog.LevelWarn {
		return nil
	}

	var b strings.Builder

	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "path" || a.Key == "pause" || a.Key == "retry" || a.Key == "errs" {
			fmt.Fprintf(&b, " %s=%v", a.Key, a.Value)
		}

		return true
	})

	log.Printf("%s: %s%s", h.log, r.Message, b.String())

	return nil
}

func (h retryLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h retryLogHandler) WithGroup(string) slog.Handler      { return h }
