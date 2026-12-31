// Command certstream-tiled-backfill loads certificates from static CT
// (tiled) logs straight into the ClickHouse schema in ct_db_schema.sql, for a
// chosen period or range of entries.
//
// It reads the logs' data tiles itself (verified against each log's signed
// checkpoint), parses entries exactly as certstream-server-go does for the
// stream, and inserts large batches. There is no websocket in between, so
// nothing is dropped: when ClickHouse falls behind, reading waits. Progress
// is saved after every insert, and running the same command again resumes.
//
//	certstream-tiled-backfill -list
//	certstream-tiled-backfill -log sycamore2026h1 -from 2026-03-01 -to 2026-03-08
//	certstream-tiled-backfill -all-logs -from 2026-03-01 -to 2026-03-02 -dry-run
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/d-Rickyy-b/certstream-server-go/internal/certificatetransparency"
	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

var version = "dev"

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ", ") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func main() {
	if os.Getenv("JOURNAL_STREAM") != "" {
		log.SetFlags(0) // systemd's journal adds its own timestamps
	}

	var logs stringList

	flag.Var(&logs, "log", "a tiled log to load: its monitoring URL, or a unique part of its name or URL from -list; repeat for more")
	allLogs := flag.Bool("all-logs", false, "load every active tiled log in Google's log list")
	list := flag.Bool("list", false, "list the tiled logs in Google's log list and exit")
	keyB64 := flag.String("key", "", "the log's public key (base64 DER), for a log not in Google's log list")
	source := flag.String("source", "", "read tiles from here instead of the log's URL, e.g. a local mirror (file:///…) or ct-archive zips (archive+file:///…); with a single -log")

	from := flag.String("from", "", "load entries logged at or after this time (UTC unless a zone is given): 2006-01-02, 2006-01-02T15:04 or RFC 3339")
	to := flag.String("to", "", "load entries logged before this time (default: now)")
	slack := flag.Duration("slack", time.Hour, "extra margin read either side of the period, which entries are then checked against exactly")
	startIdx := flag.Int64("start", -1, "instead of a period: the first entry index to load")
	endIdx := flag.Int64("end", -1, "with -start: the index to stop before (default: the log's size)")

	chURL := flag.String("ch", "http://127.0.0.1:8123", "ClickHouse HTTP(S) URL")
	user := flag.String("user", "default", "ClickHouse user")
	password := flag.String("password", "", "ClickHouse password")
	passwordFile := flag.String("password-file", "", "read the ClickHouse password from this file")
	table := flag.String("table", "ctlogs.certs", "table to insert into")
	batchRows := flag.Int("batch", 100000, "rows per insert")
	flushEvery := flag.Duration("flush", 10*time.Second, "insert a smaller batch after this long")
	inserters := flag.Int("inserters", 2, "inserts to run at once")
	retryFor := flag.Duration("retry-for", 10*time.Minute, "keep retrying a failed insert for this long before stopping")

	parallelLogs := flag.Int("parallel-logs", 4, "logs to load at once")
	fetchConcurrency := flag.Int("fetch-concurrency", 8, "tile requests to make at once to each log")
	parsers := flag.Int("parsers", runtime.NumCPU(), "entries parsed at once")
	chunkTiles := flag.Int("chunk-tiles", 50, "tiles of entries handed to ClickHouse together, and how often progress is saved")
	dedupSize := flag.Int("dedup", 4000000, "remember this many serial numbers and drop repeats (precertificates and final certificates, and copies in other logs); 0 to disable")
	ignore := chcerts.NewIgnoreRules()
	flag.Var(ignore, "ignore", chcerts.IgnoreFlagUsage)

	statePath := flag.String("state", "tiled-backfill-state.json", "file recording progress, for resuming; empty to keep none")
	cacheDir := flag.String("cache", "", "keep verified tiles in this directory (it only grows), so a rerun reads no tile twice")
	noCCADB := flag.Bool("no-ccadb", false, "do not download CCADB; ca_owner is then 'unknown'")
	dryRun := flag.Bool("dry-run", false, "find each log's range for the period and report it, without loading")
	ua := flag.String("ua", "", "User-Agent for log requests; log operators ask for contact details (an email address or +https:// URL)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("certstream-tiled-backfill", version)
		return
	}

	if *ua == "" {
		*ua = "certstream-tiled-backfill/" + version + " (+https://github.com/pki-tools/certstream-server-go)"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ll, llErr := fetchLogList(ctx, *ua)

	var known []logSpec
	if llErr == nil {
		known = tiledLogs(ll)
	}

	if *list {
		if llErr != nil {
			log.Fatalf("fetching Google's log list: %v", llErr)
		}

		printLogs(known)

		return
	}

	if llErr != nil {
		log.Printf("could not fetch Google's log list (%v); only logs given with -key can be loaded", llErr)
	}

	specs, err := resolveLogs(logs, *allLogs, *keyB64, *source, known)
	if err != nil {
		log.Fatal(err)
	}

	rc := &runConfig{
		slack:            *slack,
		ua:               *ua,
		fetchConcurrency: *fetchConcurrency,
		cacheDir:         *cacheDir,
		chunkEntries:     max(1, *chunkTiles) * 256,
		parsers:          make(chan struct{}, max(1, *parsers)),
		ignore:           ignore,
		dd:               chcerts.NewDedup(*dedupSize),
		dryRun:           *dryRun,
		c:                &counters{},
	}

	if err := rc.setRange(*from, *to, *startIdx, *endIdx); err != nil {
		log.Fatal(err)
	}

	if rc.st, err = loadState(*statePath); err != nil {
		log.Fatalf("reading %s: %v", *statePath, err)
	}

	if !*dryRun {
		if *noCCADB {
			log.Printf("not downloading CCADB: ca_owner will be 'unknown'")
		} else {
			n, err := certificatetransparency.LoadCAOwners()
			if err != nil {
				log.Fatalf("downloading CCADB for ca_owner: %v (use -no-ccadb to load without it)", err)
			}

			log.Printf("loaded %d CA owners from CCADB", n)
		}

		if *passwordFile != "" {
			b, err := os.ReadFile(*passwordFile)
			if err != nil {
				log.Fatal(err)
			}

			*password = strings.TrimRight(string(b), "\r\n")
		}

		ch := chcerts.NewClient(*chURL, *user, *password)
		ch.RetryFor = *retryFor
		ch.HTTP.Timeout = 5 * time.Minute

		// Reachable, and the table exists, before reading anything.
		if _, err := ch.Query(ctx, "SELECT 1 FROM "+*table+" LIMIT 0", nil); err != nil {
			log.Fatalf("ClickHouse: %v", err)
		}

		query := chcerts.InsertQuery(*table)
		rc.pipe = newPipeline(func(ctx context.Context, body []byte, _ int) error { return ch.Insert(ctx, query, body) },
			*batchRows, *flushEvery, max(1, *inserters), rc.dd, rc.c)
	}

	runAll(ctx, specs, rc, max(1, *parallelLogs))
}

// setRange reads the period or index range flags.
func (rc *runConfig) setRange(from, to string, start, end int64) error {
	if from != "" || to != "" {
		if start >= 0 || end >= 0 {
			return errors.New("give a period (-from, -to) or an index range (-start, -end), not both")
		}

		if from == "" {
			return errors.New("-to needs -from")
		}

		var err error
		if rc.from, err = parseTime(from); err != nil {
			return fmt.Errorf("-from: %w", err)
		}

		rc.to = time.Now().UTC()
		if to != "" {
			if rc.to, err = parseTime(to); err != nil {
				return fmt.Errorf("-to: %w", err)
			}
		}

		if !rc.to.After(rc.from) {
			return errors.New("-to must be after -from")
		}

		rc.rangeKey = fmt.Sprintf("from=%s to=%s slack=%s", rc.from.Format(time.RFC3339), rc.to.Format(time.RFC3339), rc.slack)

		return nil
	}

	if start < 0 {
		return errors.New("give a period with -from and -to, or an index range with -start (and -end)")
	}

	if end >= 0 && end <= start {
		return errors.New("-end must be after -start")
	}

	rc.startIdx, rc.endIdx = start, end
	rc.rangeKey = fmt.Sprintf("start=%d end=%d", start, end)

	return nil
}

func parseTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t.UTC(), nil
		}
	}

	return time.Time{}, fmt.Errorf("%q is not a date or time (use 2006-01-02, 2006-01-02T15:04 or RFC 3339)", s)
}

func printLogs(known []logSpec) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATE\tEXPIRY RANGE\tMONITORING URL")

	for _, s := range known {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.Name, s.State, s.Interval, s.URL)
	}

	_ = tw.Flush()
}

// runAll loads every log, a few at a time, then reports.
func runAll(ctx context.Context, specs []logSpec, rc *runConfig, parallel int) {
	start := time.Now()

	var (
		mu      sync.Mutex
		running []*logRun
		failed  []string
		wg      sync.WaitGroup
	)

	sem := make(chan struct{}, parallel)

	stopProgress := make(chan struct{})
	progressDone := make(chan struct{})

	go func() {
		defer close(progressDone)

		t := time.NewTicker(15 * time.Second)
		defer t.Stop()

		for {
			select {
			case <-t.C:
				mu.Lock()
				progress(rc, running, time.Since(start))
				mu.Unlock()

				_ = rc.st.save()
			case <-stopProgress:
				return
			}
		}
	}()

	for _, spec := range specs {
		wg.Add(1)

		go func() {
			defer wg.Done()

			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			l, client, tree, err := prepare(ctx, spec, rc)
			if err != nil {
				log.Printf("%s: %v", spec.Name, err)

				mu.Lock()
				failed = append(failed, spec.Name)
				mu.Unlock()

				return
			}

			n := l.end - l.next
			log.Printf("%s: entries %d to %d (%d to load) of %d", spec.Name, l.start, l.end, n, tree.N)

			if rc.dryRun || n == 0 {
				return
			}

			mu.Lock()
			running = append(running, l)
			mu.Unlock()

			if err := l.load(ctx, client, tree, rc); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("%s: stopped at %d: %v", spec.Name, l.pos.Load(), err)

				mu.Lock()
				failed = append(failed, spec.Name)
				mu.Unlock()

				return
			}
		}()
	}

	wg.Wait()

	var pipeErr error
	if rc.pipe != nil {
		pipeErr = rc.pipe.close() // inserts what was read, then records it
	}

	close(stopProgress)
	<-progressDone

	if err := rc.st.save(); err != nil {
		log.Printf("saving progress: %v", err)
	}

	if rc.dryRun {
		return
	}

	progress(rc, running, time.Since(start))

	switch {
	case pipeErr != nil:
		log.Fatalf("stopped: %v. Progress up to the last successful insert is saved; run the same command again to resume.", pipeErr)
	case ctx.Err() != nil:
		log.Printf("interrupted; progress is saved. Run the same command again to resume.")
		os.Exit(130)
	case len(failed) > 0:
		log.Fatalf("finished with errors in %d log(s): %s. Run the same command again to retry them.", len(failed), strings.Join(failed, "; "))
	default:
		log.Printf("done in %s", time.Since(start).Round(time.Second))
	}
}

// progress logs totals and each running log's position.
func progress(rc *runConfig, running []*logRun, elapsed time.Duration) {
	c := rc.c
	secs := max(elapsed.Seconds(), 1)

	log.Printf("read %d entries (%.0f/s), inserted %d rows (%.0f/s) in %d inserts; skipped: %d duplicates, %d outside the period, %d ignored, %d unparsable, %d rejected",
		c.read.Load(), float64(c.read.Load())/secs, c.inserted.Load(), float64(c.inserted.Load())/secs, c.inserts.Load(),
		c.duplicates.Load(), c.outOfPeriod.Load(), c.ignored.Load(), c.parseErrors.Load(), c.rejected.Load())

	for _, l := range running {
		pos := l.pos.Load()
		total := max(l.end-l.start, 1)
		log.Printf("  %s: %d/%d (%.1f%%)", l.spec.Name, pos-l.start, l.end-l.start, 100*float64(pos-l.start)/float64(total))
	}
}
