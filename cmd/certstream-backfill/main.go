// certstream-backfill imports certificate data from Parquet files, in Google
// Cloud Storage or on local disk, into the ctlogs.certs ClickHouse table
// (ct_db_schema.sql), alongside what certstream-clickhouse loads live.
//
// It reads the columns of the BigQuery export described in the README,
// converts them to the table's types, and inserts them in batches in the
// same binary format as certstream-clickhouse. Certificates the table
// already holds from another source are skipped, so the backfill never
// replaces complete rows. Files finished are recorded in -done-file, so an
// interrupted run can be restarted where it stopped.
//
// Example:
//
//	certstream-backfill -ch http://127.0.0.1:8123 -user backfill -password-file pw \
//	    -done-file backfill.done gs://my-bucket/certs-export/
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

var version = "dev"

var stats struct {
	read, inserted, invalid, existing, subjectUnparsed atomic.Int64
	filesDone, filesFailed                             atomic.Int64
}

// source is one Parquet file to import.
type source struct {
	name   string // as shown in logs and -done-file
	path   string // local file, or
	bucket string // the object in Google Cloud Storage
	object string
	size   int64
}

func main() {
	chURL := flag.String("ch", "http://127.0.0.1:8123", "ClickHouse HTTP(S) URL")
	user := flag.String("user", "default", "ClickHouse user")
	password := flag.String("password", "", "ClickHouse password (visible to local users in the process list; see -password-file)")
	passwordFile := flag.String("password-file", "", "read the ClickHouse password from this file instead of -password")
	table := flag.String("table", "ctlogs.certs", "table to insert into")
	batchSize := flag.Int("batch", 100000, "rows per insert")
	parallel := flag.Int("parallel", 2, "files to import at the same time")
	retryFor := flag.Duration("retry-for", 5*time.Minute, "keep retrying a failed insert for this long before giving up on the file")
	doneFile := flag.String("done-file", "", "record finished files here, and skip files already recorded in it")
	tmpDir := flag.String("tmp-dir", os.TempDir(), "directory for files downloaded from Google Cloud Storage (one per -parallel)")
	skipExisting := flag.Bool("skip-existing", true, "skip certificates the table already holds from a source other than -backfill-url")
	backfillURL := flag.String("backfill-url", "crt.sh", "the ct_log_url value that marks backfill rows, for -skip-existing")
	dryRun := flag.Int("dry-run", 0, "print this many converted rows from the first file, with its column mapping, and exit without touching ClickHouse")
	showVersion := flag.Bool("version", false, "print the version and exit")

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [flags] SOURCE...\n\n"+
			"SOURCE is a gs://bucket/prefix/ (every .parquet object under it), a gs:// pattern\n"+
			"such as gs://bucket/dir/part-*.parquet, a single object, or a local file,\n"+
			"directory or pattern.\n\nFlags:\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	if os.Getenv("JOURNAL_STREAM") != "" {
		log.SetFlags(0)
	}

	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	if *batchSize < 1 || *parallel < 1 {
		log.Fatal("-batch and -parallel must be at least 1")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var g *gcs

	sources, err := listSources(ctx, flag.Args(), &g)
	if err != nil {
		log.Fatal(err)
	}

	if len(sources) == 0 {
		log.Fatal("no Parquet files found")
	}

	if *dryRun > 0 {
		if err := dryRunFile(ctx, g, sources[0], *tmpDir, *dryRun); err != nil {
			log.Fatal(err)
		}

		return
	}

	done, err := readDone(*doneFile)
	if err != nil {
		log.Fatal(err)
	}

	var todo []source

	for _, s := range sources {
		if !done[s.name] {
			todo = append(todo, s)
		}
	}

	log.Printf("%d files found, %d already done, %d to import", len(sources), len(sources)-len(todo), len(todo))

	if *passwordFile != "" {
		b, err := os.ReadFile(*passwordFile)
		if err != nil {
			log.Fatalf("reading -password-file: %v", err)
		}

		*password = strings.TrimRight(string(b), "\r\n")
	}

	ch := chcerts.NewClient(*chURL, *user, *password)
	ch.RetryFor = *retryFor
	ch.HTTP.Timeout = 10 * time.Minute
	// Large batches go straight into parts rather than through the async
	// insert buffer, if the server enables it.
	ch.Settings = url.Values{"async_insert": {"0"}}
	query := chcerts.InsertQuery(*table)

	if _, err := ch.Query(ctx, query, chcerts.Header()); err != nil {
		log.Fatalf("ClickHouse check failed: %v", err)
	}

	var ex *existing

	if *skipExisting {
		check := chcerts.NewClient(*chURL, *user, *password)
		check.HTTP.Timeout = 10 * time.Minute
		check.Settings = url.Values{"max_query_size": {"16777216"}}

		if ex, err = newExisting(ctx, check, *table, *backfillURL); err != nil {
			log.Fatal(err)
		}
	}

	rec, err := newDoneRecorder(*doneFile)
	if err != nil {
		log.Fatal(err)
	}
	defer rec.close()

	imp := &importer{ch: ch, query: query, batch: *batchSize, existing: ex, gcs: g, tmpDir: *tmpDir}

	start := time.Now()
	progressDone := make(chan struct{})

	go progress(progressDone, start, len(todo))

	jobs := make(chan source)

	var wg sync.WaitGroup

	for i := 0; i < *parallel; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for s := range jobs {
				if err := imp.file(ctx, s); err != nil {
					if ctx.Err() == nil {
						stats.filesFailed.Add(1)
						log.Printf("%s: FAILED: %v", s.name, err)
					}

					continue
				}

				stats.filesDone.Add(1)

				if err := rec.add(s.name); err != nil {
					log.Printf("recording %s in -done-file: %v", s.name, err)
				}
			}
		}()
	}

	for _, s := range todo {
		select {
		case jobs <- s:
		case <-ctx.Done():
		}

		if ctx.Err() != nil {
			break
		}
	}

	close(jobs)
	wg.Wait()
	close(progressDone)

	summary(start)

	switch {
	case ctx.Err() != nil:
		log.Printf("interrupted; run again with the same -done-file to continue")
		os.Exit(1)
	case stats.filesFailed.Load() > 0:
		log.Printf("%d files failed; run again with the same -done-file to retry them", stats.filesFailed.Load())
		os.Exit(1)
	}
}

// importer imports files.
type importer struct {
	ch       *chcerts.Client
	query    string
	batch    int
	existing *existing
	gcs      *gcs
	tmpDir   string
}

// file imports one file. It returns an error, leaving the file to be
// imported again, if any batch could not be inserted; rows already inserted
// from it are then sent again, which the table absorbs.
func (imp *importer) file(ctx context.Context, s source) error {
	start := time.Now()

	f, size, cleanup, err := open(ctx, imp.gcs, s, imp.tmpDir)
	if err != nil {
		return err
	}
	defer cleanup()

	fr, err := newFileReader(f, size)
	if err != nil {
		return err
	}

	log.Printf("%s: importing %d rows", s.name, fr.file.NumRows())

	var (
		rows                       = make([]chcerts.Row, 0, imp.batch)
		buf                        = chcerts.Header()
		read, inserted, bad, dupes int64
	)

	hdr := len(buf)

	flush := func() error {
		if len(rows) == 0 {
			return nil
		}

		kept, skipped, err := imp.existing.filter(ctx, rows)
		if err != nil {
			return err
		}

		dupes += int64(skipped)
		stats.existing.Add(int64(skipped))

		buf = buf[:hdr]
		for i := range kept {
			buf = chcerts.AppendRow(buf, &kept[i])
		}

		if len(kept) > 0 {
			if err := imp.ch.Insert(ctx, imp.query, buf); err != nil {
				return err
			}
		}

		inserted += int64(len(kept))
		stats.inserted.Add(int64(len(kept)))
		rows = rows[:0]

		return nil
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		rows = rows[:len(rows)+1]

		err := fr.next(&rows[len(rows)-1])
		if errors.Is(err, io.EOF) {
			rows = rows[:len(rows)-1]
			break
		}

		read++
		stats.read.Add(1)

		if errors.Is(err, errSkip) {
			rows = rows[:len(rows)-1]
			bad++
			stats.invalid.Add(1)

			if bad <= 5 {
				log.Printf("%s: row %d %v", s.name, read, err)
			}

			continue
		} else if err != nil {
			return fmt.Errorf("reading row %d: %w", read, err)
		}

		if len(rows) == imp.batch {
			if err := flush(); err != nil {
				return err
			}
		}
	}

	if err := flush(); err != nil {
		return err
	}

	log.Printf("%s: done in %s: %d rows read, %d inserted, %d already held from another source, %d skipped as invalid",
		s.name, time.Since(start).Round(time.Second), read, inserted, dupes, bad)

	return nil
}

// open returns a file to read s from: the local file, or a temporary copy
// of the object, which cleanup removes.
func open(ctx context.Context, g *gcs, s source, tmpDir string) (io.ReaderAt, int64, func(), error) {
	if s.path != "" {
		f, err := os.Open(s.path)
		if err != nil {
			return nil, 0, nil, err
		}

		st, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, 0, nil, err
		}

		return f, st.Size(), func() { f.Close() }, nil
	}

	f, err := os.CreateTemp(tmpDir, "certstream-backfill-*.parquet")
	if err != nil {
		return nil, 0, nil, err
	}

	cleanup := func() {
		f.Close()
		os.Remove(f.Name())
	}

	if err := g.download(ctx, s, f); err != nil {
		cleanup()
		return nil, 0, nil, fmt.Errorf("downloading: %w", err)
	}

	st, err := f.Stat()
	if err != nil {
		cleanup()
		return nil, 0, nil, err
	}

	return f, st.Size(), cleanup, nil
}

// listSources expands the command-line sources into files, connecting to
// Google Cloud Storage (and setting *g) if any are gs:// URLs.
func listSources(ctx context.Context, args []string, g **gcs) ([]source, error) {
	var out []source

	for _, a := range args {
		if strings.HasPrefix(a, "gs://") {
			if *g == nil {
				var err error
				if *g, err = newGCS(ctx); err != nil {
					return nil, err
				}
			}

			l, err := (*g).list(ctx, a)
			if err != nil {
				return nil, err
			}

			if len(l) == 0 {
				log.Printf("%s: no Parquet files", a)
			}

			out = append(out, l...)

			continue
		}

		var paths []string

		if st, err := os.Stat(a); err == nil && st.IsDir() {
			err := filepath.WalkDir(a, func(p string, d fs.DirEntry, err error) error {
				if err == nil && !d.IsDir() && strings.HasSuffix(p, ".parquet") {
					paths = append(paths, p)
				}

				return err
			})
			if err != nil {
				return nil, err
			}
		} else if err == nil {
			paths = []string{a}
		} else if paths, _ = filepath.Glob(a); len(paths) == 0 {
			return nil, fmt.Errorf("%s: no such file", a)
		}

		for _, p := range paths {
			out = append(out, source{name: p, path: p})
		}
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].name < out[j].name })

	return out, nil
}

// readDone returns the files recorded in the done file.
func readDone(path string) (map[string]bool, error) {
	done := map[string]bool{}
	if path == "" {
		return done, nil
	}

	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return done, nil
	} else if err != nil {
		return nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			done[line] = true
		}
	}

	return done, sc.Err()
}

// doneRecorder appends finished files to the done file, syncing each one so
// a crash loses none.
type doneRecorder struct {
	mu sync.Mutex
	f  *os.File
}

func newDoneRecorder(path string) (*doneRecorder, error) {
	if path == "" {
		return &doneRecorder{}, nil
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}

	return &doneRecorder{f: f}, nil
}

func (d *doneRecorder) add(name string) error {
	if d.f == nil {
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if _, err := d.f.WriteString(name + "\n"); err != nil {
		return err
	}

	return d.f.Sync()
}

func (d *doneRecorder) close() {
	if d.f != nil {
		d.f.Close()
	}
}

func progress(done <-chan struct{}, start time.Time, files int) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()

	for {
		select {
		case <-done:
			return
		case <-t.C:
			secs := time.Since(start).Seconds()
			log.Printf("progress: %d/%d files (%d failed), %d rows read (%.0f/s), %d inserted, %d already held, %d invalid",
				stats.filesDone.Load(), files, stats.filesFailed.Load(), stats.read.Load(), float64(stats.read.Load())/secs,
				stats.inserted.Load(), stats.existing.Load(), stats.invalid.Load())
		}
	}
}

func summary(start time.Time) {
	log.Printf("finished in %s: %d files done, %d failed; %d rows read, %d inserted, %d already held from another source, %d skipped as invalid",
		time.Since(start).Round(time.Second), stats.filesDone.Load(), stats.filesFailed.Load(),
		stats.read.Load(), stats.inserted.Load(), stats.existing.Load(), stats.invalid.Load())

	if n := stats.subjectUnparsed.Load(); n > 0 {
		log.Printf("%d subject_extra values were not JSON objects and were kept whole under \"raw\"", n)
	}
}

// dryRunFile prints the column mapping of a file and its first n rows as
// they would be inserted.
func dryRunFile(ctx context.Context, g *gcs, s source, tmpDir string, n int) error {
	f, size, cleanup, err := open(ctx, g, s, tmpDir)
	if err != nil {
		return err
	}
	defer cleanup()

	fr, err := newFileReader(f, size)
	if err != nil {
		return err
	}

	fr.logColumns(s.name)

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)

	var r chcerts.Row

	for i := 1; i <= n; i++ {
		err := fr.next(&r)
		if errors.Is(err, io.EOF) {
			break
		} else if errors.Is(err, errSkip) {
			fmt.Printf("row %d would be skipped: %v\n", i, err)
			continue
		} else if err != nil {
			return err
		}

		if err := enc.Encode(showRow(&r)); err != nil {
			return err
		}
	}

	return nil
}

// showRow presents a row readably, with the byte columns in hex and dates
// as text.
func showRow(r *chcerts.Row) map[string]any {
	ts := func(t int64) string { return time.Unix(t, 0).UTC().Format(time.DateTime) }

	return map[string]any{
		"not_before":         ts(r.NotBefore),
		"not_after":          ts(r.NotAfter),
		"serial_number":      hex.EncodeToString(r.SerialNumber),
		"fingerprint_sha256": hex.EncodeToString(append(r.Fingerprint, make([]byte, 32-len(r.Fingerprint))...)),
		"ct_log_url":         r.CTLogURL,
		"ct_log_index":       r.CTLogIndex,
		"issuer_ki":          hex.EncodeToString(r.IssuerKI),
		"issuer_cn":          r.IssuerCN,
		"ca_owner":           r.CAOwner,
		"subject_cn":         r.SubjectCN,
		"subject_c":          r.SubjectC,
		"subject_st":         r.SubjectST,
		"subject_o":          r.SubjectO,
		"subject_extra":      r.SubjectExtra,
		"key_type":           r.KeyType,
		"key_size":           r.KeySize,
		"sig_alg":            r.SigAlg,
		"san_identities":     r.SANIdentities,
		"reg_domains":        r.RegDomains,
		"san_count":          r.SANCount,
		"wildcard_sans":      r.WildcardSANs,
		"cert_type":          r.CertType,
		"validation_type":    []string{"unknown", "dv", "ov", "ev", "iv"}[r.Validation],
		"is_ca":              r.IsCA,
	}
}
