package certificatetransparency

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/d-Rickyy-b/certstream-server-go/internal/config"
	"github.com/d-Rickyy-b/certstream-server-go/internal/models"
	"github.com/d-Rickyy-b/certstream-server-go/internal/web"

	"filippo.io/sunlight"
	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/client"
	"github.com/google/certificate-transparency-go/jsonclient"
	"github.com/google/certificate-transparency-go/loglist3"
	"github.com/google/certificate-transparency-go/scanner"
	"github.com/google/certificate-transparency-go/x509"
)

var (
	errCreatingClient    = errors.New("failed to create JSON client")
	errFetchingSTHFailed = errors.New("failed to fetch STH")
	errScannerRestart    = errors.New("scanner restart for catch-up")
	userAgent            = getDefaultUserAgent()
)

// getDefaultUserAgent returns the default user agent string.
//
// The "+https://" form is required, not just conventional: the static CT
// client (filippo.io/sunlight) refuses a User-Agent without an email address
// or "+https://" URL, so with the previous "(github.com/...)" default no
// tiled log could be read unless a certstream-ua file supplied one.
func getDefaultUserAgent() string {
	return fmt.Sprintf("Certstream Server v%s (+https://github.com/pki-tools/certstream-server-go)", config.Version)
}

// userAgentContactOK reports whether ua has the contact details the static
// CT client requires: an email address or a "+https://" URL.
func userAgentContactOK(ua string) bool {
	return strings.Contains(ua, "@") || strings.Contains(ua, "+https://")
}

// loadCustomUserAgent checks for a 'certstream-ua' file in the executable's directory
// and loads a custom user agent if present. Returns true if a custom UA was loaded.
func loadCustomUserAgent() bool {
	// Get the executable path
	exePath, err := os.Executable()
	if err != nil {
		log.Printf("Could not determine executable path: %s\n", err)
		return false
	}

	// Get the directory containing the executable
	exeDir := filepath.Dir(exePath)
	uaFilePath := filepath.Join(exeDir, "certstream-ua")

	// Check if the file exists
	if _, err := os.Stat(uaFilePath); os.IsNotExist(err) {
		// File doesn't exist, use default
		return false
	}

	// Read the file
	content, err := os.ReadFile(uaFilePath)
	if err != nil {
		log.Printf("Error reading certstream-ua file: %s\n", err)
		return false
	}

	// Trim whitespace and check if non-empty
	customUA := strings.TrimSpace(string(content))
	if customUA == "" {
		log.Println("certstream-ua file is empty, using default user agent")
		return false
	}

	// Update the global userAgent variable
	userAgent = customUA
	log.Printf("Loaded custom user agent from certstream-ua: %s\n", customUA)

	if !userAgentContactOK(customUA) {
		log.Printf("WARNING: the user agent in certstream-ua has no email address or \"+https://\" URL, so tiled (static CT) logs cannot be read; add one, e.g. \"%s (+https://example.com/contact)\"\n", customUA)
	}

	return true
}

// Watcher describes a component that watches for new certificates in a CT log.
type Watcher struct {
	workers      []*worker
	tiledWorkers []*tiledWorker
	workersMu    sync.RWMutex
	wg           sync.WaitGroup
	context      context.Context
	certChan     chan models.Entry
	cancelFunc   context.CancelFunc
}

// NewWatcher creates a new Watcher.
func NewWatcher(certChan chan models.Entry) *Watcher {
	return &Watcher{
		certChan: certChan,
	}
}

// Start starts the watcher. This method is blocking.
func (w *Watcher) Start() {
	w.context, w.cancelFunc = context.WithCancel(context.Background())

	// Load custom user agent from file if present
	loadCustomUserAgent()

	// Create new certChan if it doesn't exist yet
	if w.certChan == nil {
		w.certChan = make(chan models.Entry, config.AppConfig.General.BufferSizes.CertChan)
	}

	if config.AppConfig.General.Recovery.Enabled {
		ctIndexFilePath, err := filepath.Abs(config.AppConfig.General.Recovery.CTIndexFile)
		if err != nil {
			log.Printf("Error getting absolute path for CT index file: '%s', %s\n", config.AppConfig.General.Recovery.CTIndexFile, err)
			return
		}
		// Load Saved CT Indexes
		fileLoaded := metrics.LoadCTIndex(ctIndexFilePath)
		if !fileLoaded && config.AppConfig.General.Recovery.StartAtHead {
			log.Println("No ct_index.json found with start_at_head enabled; workers will start from current STH")
		} else if !fileLoaded {
			log.Println("No ct_index.json found; workers will start from index 0")
		}
		// Save CTIndexes at regular intervals
		go metrics.SaveCertIndexesAtInterval(time.Second*30, ctIndexFilePath) // save indexes every X seconds
	}

	// Restore operator-stopped logs before any worker starts, so a stopped log
	// never makes a request.
	if err := LoadLogControls(config.AppConfig.General.LogControls.StateFile); err != nil {
		log.Printf("Could not load log control state from '%s': %s\n", config.AppConfig.General.LogControls.StateFile, err)
	}

	// initialize the watcher with currently available logs
	w.updateLogs()

	log.Println("Started CT watcher")
	go certHandler(w.certChan)
	go w.watchNewLogs()
	StartTreeSizePoller(w.context, 3*time.Minute)

	// Wait for all workers to finish
	w.wg.Wait()
	close(w.certChan)
}

// watchNewLogs monitors the ct log list for new logs and starts a worker for each new log found.
// This method is blocking. It can be stopped by cancelling the context.
func (w *Watcher) watchNewLogs() {
	// Check for new logs and CCADB once every 6 hours
	ticker := time.NewTicker(6 * time.Hour)
	for {
		select {
		case <-ticker.C:
			w.updateLogs()
		case <-w.context.Done():
			ticker.Stop()
			return
		}
	}
}

// updateLogs checks the transparency log list for new logs and adds new workers for those to the watcher.
func (w *Watcher) updateLogs() {
	// Download and parse CCADB data for CA ownership
	ccadbURL := "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv4"
	log.Println("Downloading CCADB data for CA ownership...")
	caOwners, err := DownloadAndParseCSV(ccadbURL, 18, 0, true)
	if err != nil {
		log.Printf("Failed to download CCADB data: %v (keeping existing CA owner data)\n", err)
		RecordError("ccadb", "CCADB", ErrCatCCADB, err.Error())
	} else if len(caOwners) == 0 {
		log.Printf("CCADB data is empty or invalid (keeping existing CA owner data)\n")
		RecordError("ccadb", "CCADB", ErrCatCCADB, "downloaded data was empty or invalid")
	} else {
		// Only update if we got valid data with at least some entries
		oldCount := len(CAOwners)
		CAOwners = caOwners
		UpdateCAOwners(caOwners)
		log.Printf("Successfully loaded %d CA owner mappings from CCADB (previous: %d)\n", len(CAOwners), oldCount)
	}

	// Get a list of urls of all CT logs
	logList, err := getAllLogs()
	if err != nil {
		log.Println(err)
		return
	}

	log.Println("Checking for new ct logs...")

	// Track all URLs that should be monitored after reconciliation
	monitoredURLs := make(map[string]struct{})
	newCTs := 0

	w.workersMu.Lock()
	defer w.workersMu.Unlock()

	for _, operator := range logList.Operators {
		// Iterate over each log of the operator
		for _, transparencyLog := range operator.Logs {
			url := transparencyLog.URL
			desc := transparencyLog.Description
			normURL := normalizeCtlogURL(url)

			if transparencyLog.State.LogStatus() == loglist3.RetiredLogStatus {
				log.Printf("Skipping retired CT log: %s\n", normURL)
				continue
			}

			monitoredURLs[normURL] = struct{}{}
			if w.addLogIfNew(operator.Name, desc, url) {
				newCTs++
			}
		}
	}

	log.Printf("New ct logs found: %d\n", newCTs)

	// Process tiled logs
	newTiledCTs := 0
	for _, operator := range logList.Operators {
		// Iterate over each tiled log of the operator
		for _, tiledLog := range operator.TiledLogs {
			monitoringURL := tiledLog.MonitoringURL
			desc := tiledLog.Description
			normURL := normalizeCtlogURL(monitoringURL)

			if tiledLog.State.LogStatus() == loglist3.RetiredLogStatus {
				log.Printf("Skipping retired tiled CT log: %s\n", normURL)
				continue
			}

			monitoredURLs[normURL] = struct{}{}
			if w.addTiledLogIfNew(operator.Name, desc, tiledLog) {
				newTiledCTs++
			}
		}
	}

	log.Printf("New tiled ct logs found: %d\n", newTiledCTs)

	// Optionally stop workers for logs not in the monitoredURLs set
	if *config.AppConfig.General.DropOldLogs {
		removed := 0
		for _, ctWorker := range w.workers {
			normURL := normalizeCtlogURL(ctWorker.ctURL)
			if _, ok := monitoredURLs[normURL]; !ok {
				log.Printf("Stopping worker. CT URL not found in LogList or retired: '%s'\n", ctWorker.ctURL)
				ctWorker.stop()
				removed++
			}
		}

		// Also stop tiled workers not in the list
		for _, tiledWorker := range w.tiledWorkers {
			normURL := normalizeCtlogURL(tiledWorker.monitoringURL)
			if _, ok := monitoredURLs[normURL]; !ok {
				log.Printf("Stopping tiled worker. CT URL not found in LogList or retired: '%s'\n", tiledWorker.monitoringURL)
				tiledWorker.stop()
				removed++
			}
		}
		log.Printf("Removed ct logs: %d\n", removed)
	}

	log.Printf("Currently monitored ct logs: %d (regular) + %d (tiled) = %d total\n", len(w.workers), len(w.tiledWorkers), len(w.workers)+len(w.tiledWorkers))
}

// addLogIfNew checks if a log is already being watched and adds it if not.
// Returns true if a new log was added, false otherwise.
func (w *Watcher) addLogIfNew(operatorName, description, url string) bool {
	normURL := normalizeCtlogURL(url)

	// Check if the log is already being watched
	for _, ctWorker := range w.workers {
		workerURL := normalizeCtlogURL(ctWorker.ctURL)
		if workerURL == normURL {
			return false
		}
	}

	// Log is not being watched, so add it
	w.wg.Add(1)

	lastCTIndex := metrics.GetCTIndex(normURL)
	ctWorker := worker{
		name:         description,
		operatorName: operatorName,
		ctURL:        url,
		entryChan:    w.certChan,
		ctIndex:      lastCTIndex,
	}
	w.workers = append(w.workers, &ctWorker)
	metrics.Init(operatorName, normURL)
	registerLogForStatus(url, description, operatorName, LogTypeRegular, nil)

	// Start a goroutine for each worker
	go func() {
		defer w.wg.Done()
		ctWorker.startDownloadingCerts(w.context)
		w.discardWorker(&ctWorker)
	}()

	return true
}

// discardWorker removes a worker from the watcher's list of workers.
// This needs to be done when a worker stops.
func (w *Watcher) discardWorker(worker *worker) {
	log.Println("Removing worker for CT log:", worker.ctURL)

	w.workersMu.Lock()
	defer w.workersMu.Unlock()

	for i, wo := range w.workers {
		if wo == worker {
			w.workers = append(w.workers[:i], w.workers[i+1:]...)
			return
		}
	}
}

// addTiledLogIfNew checks if a tiled log is already being watched and adds it if not.
// Returns true if a new tiled log was added, false otherwise.
func (w *Watcher) addTiledLogIfNew(operatorName, description string, tiledLog *loglist3.TiledLog) bool {
	normURL := normalizeCtlogURL(tiledLog.MonitoringURL)

	// Check if the tiled log is already being watched
	for _, tiledWorker := range w.tiledWorkers {
		workerURL := normalizeCtlogURL(tiledWorker.monitoringURL)
		if workerURL == normURL {
			return false
		}
	}

	// Parse the public key
	publicKey, err := x509.ParsePKIXPublicKey(tiledLog.Key)
	if err != nil {
		log.Printf("Failed to parse public key for tiled log '%s': %s\n", tiledLog.MonitoringURL, err)
		return false
	}

	// Tiled log is not being watched, so add it
	w.wg.Add(1)

	lastCTIndex := int64(metrics.GetCTIndex(normURL))
	tiledWorker := tiledWorker{
		name:          description,
		operatorName:  operatorName,
		monitoringURL: tiledLog.MonitoringURL,
		publicKey:     publicKey,
		entryChan:     w.certChan,
		ctIndex:       lastCTIndex,
	}
	w.tiledWorkers = append(w.tiledWorkers, &tiledWorker)
	metrics.Init(operatorName, normURL)
	registerLogForStatus(tiledLog.MonitoringURL, description, operatorName, LogTypeTiled, publicKey)

	// Start a goroutine for each tiled worker
	go func() {
		defer w.wg.Done()
		tiledWorker.startDownloadingCerts(w.context)
		w.discardTiledWorker(&tiledWorker)
	}()

	return true
}

// discardTiledWorker removes a tiled worker from the watcher's list of tiled workers.
// This needs to be done when a tiled worker stops.
func (w *Watcher) discardTiledWorker(worker *tiledWorker) {
	log.Println("Removing tiled worker for CT log:", worker.monitoringURL)

	w.workersMu.Lock()
	defer w.workersMu.Unlock()

	for i, wo := range w.tiledWorkers {
		if wo == worker {
			w.tiledWorkers = append(w.tiledWorkers[:i], w.tiledWorkers[i+1:]...)
			return
		}
	}
}

// Stop stops the watcher.
func (w *Watcher) Stop() {
	log.Printf("Stopping watcher\n")

	if config.AppConfig.General.Recovery.Enabled {
		// Store current CT Indexes before shutting down
		filePath := config.AppConfig.General.Recovery.CTIndexFile
		metrics.SaveCertIndexes(filePath)
	}

	w.cancelFunc()
}

// CreateIndexFile creates a ct_index.json file based on the current STHs of all availble logs.
func (w *Watcher) CreateIndexFile(filePath string) error {
	logs, err := getAllLogs()
	if err != nil {
		return err
	}

	w.context, w.cancelFunc = context.WithCancel(context.Background())
	log.Println("Fetching current STH for all logs...")
	for _, operator := range logs.Operators {
		// Iterate over each log of the operator
		for _, transparencyLog := range operator.Logs {
			// Check if the log is already being watched
			metrics.Init(operator.Name, normalizeCtlogURL(transparencyLog.URL))
			log.Println("Fetching STH for", normalizeCtlogURL(transparencyLog.URL))

			hc := http.Client{Timeout: 5 * time.Second}
			jsonClient, e := client.New(transparencyLog.URL, &hc, jsonclient.Options{UserAgent: userAgent})
			if e != nil {
				log.Printf("Error creating JSON client: %s\n", e)
				continue
			}

			sth, getSTHerr := jsonClient.GetSTH(w.context)
			if getSTHerr != nil {
				// TODO this can happen due to a 429 error. We should retry the request
				log.Printf("Could not get STH for '%s': %s\n", transparencyLog.URL, getSTHerr)
				continue
			}

			metrics.SetCTIndex(normalizeCtlogURL(transparencyLog.URL), sth.TreeSize)
		}

		for _, tiledLog := range operator.TiledLogs {
			normURL := normalizeCtlogURL(tiledLog.MonitoringURL)
			metrics.Init(operator.Name, normURL)
			log.Println("Fetching checkpoint for", normURL)

			size, err := tiledTreeSize(w.context, tiledLog)
			if err != nil {
				log.Printf("Could not get checkpoint for '%s': %s\n", tiledLog.MonitoringURL, err)
				continue
			}

			metrics.SetCTIndex(normURL, size)
		}
	}
	w.cancelFunc()

	metrics.SaveCertIndexes(filePath)
	log.Println("Index file saved to", filePath)

	return nil
}

// tiledTreeSize returns the size of a static CT log from its latest
// checkpoint, verified with the log's key. It gives up after
// checkpointTimeout, so one unreachable log cannot hold up the others.
func tiledTreeSize(ctx context.Context, tiledLog *loglist3.TiledLog) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()

	key, err := x509.ParsePKIXPublicKey(tiledLog.Key)
	if err != nil {
		return 0, fmt.Errorf("parsing key: %w", err)
	}

	client, err := sunlight.NewClient(&sunlight.ClientConfig{
		MonitoringPrefix: tiledLog.MonitoringURL,
		PublicKey:        key,
		HTTPClient:       &http.Client{Timeout: 10 * time.Second},
		UserAgent:        userAgent,
		Logger:           checkpointRetryLogger(tiledLog.MonitoringURL),
	})
	if err != nil {
		return 0, err
	}

	checkpoint, _, err := client.Checkpoint(ctx)
	if err != nil {
		return 0, err
	}

	return uint64(checkpoint.N), nil
}

// A worker processes a single CT log.
type worker struct {
	name         string
	operatorName string
	ctURL        string
	entryChan    chan models.Entry
	ctIndex      uint64
	mu           sync.Mutex
	running      bool
	cancel       context.CancelFunc
	ctx          context.Context
}

// startDownloadingCerts starts downloading certificates from the CT log. This method is blocking.
func (w *worker) startDownloadingCerts(ctx context.Context) {
	ctx, w.cancel = context.WithCancel(ctx)
	w.ctx = ctx

	// Normalize CT URL. We remove trailing slashes and prepend "https://" if it's not already there.
	w.ctURL = strings.TrimRight(w.ctURL, "/")
	if !strings.HasPrefix(w.ctURL, "https://") && !strings.HasPrefix(w.ctURL, "http://") {
		w.ctURL = "https://" + w.ctURL
	}

	log.Printf("Initializing worker for CT log: %s\n", w.ctURL)
	defer log.Printf("Stopping worker for CT log: %s\n", w.ctURL)

	w.mu.Lock()
	if w.running {
		log.Printf("Worker for '%s' already running\n", w.ctURL)
		w.mu.Unlock()

		return
	}

	w.running = true
	defer func() { w.running = false }()
	w.mu.Unlock()

	normURL := normalizeCtlogURL(w.ctURL)

	for {
		// A paused or stopped log waits here, making no requests, until it is
		// resumed. See logcontrol.go.
		if !waitWhileHeld(ctx, normURL) {
			return
		}

		log.Printf("Starting worker for CT log: %s\n", w.ctURL)
		workerErr := w.runWorker(ctx)
		if workerErr != nil {
			if errors.Is(workerErr, errFetchingSTHFailed) {
				// TODO this could happen due to a 429 error. We should retry the request
				log.Printf("Worker for '%s' failed - could not fetch STH\n", w.ctURL)
				RecordError(w.ctURL, w.name, ErrCatSTH, "could not fetch STH")
				return
			} else if errors.Is(workerErr, errCreatingClient) {
				log.Printf("Worker for '%s' failed - could not create client\n", w.ctURL)
				RecordError(w.ctURL, w.name, ErrCatConnection, "could not create HTTP client")
				return
			} else if strings.Contains(workerErr.Error(), "no such host") {
				log.Printf("Worker for '%s' failed to resolve host: %s\n", w.ctURL, workerErr)
				RecordError(w.ctURL, w.name, ErrCatConnection, workerErr.Error())
				return
			} else if errors.Is(workerErr, errScannerRestart) {
				// Planned restart: catch-up settings changed, or the log was
				// paused or stopped and will wait at the top of the loop.
				select {
				case <-ctx.Done():
					log.Printf("Context was cancelled; Stopping worker for '%s'\n", w.ctURL)
					return
				default:
					continue
				}
			}

			log.Printf("Worker for '%s' failed with unexpected error: %s\n", w.ctURL, workerErr)
			RecordError(w.ctURL, w.name, ErrCatOther, workerErr.Error())
		}

		// Check if the context was cancelled
		select {
		case <-ctx.Done():
			log.Printf("Context was cancelled; Stopping worker for '%s'\n", w.ctURL)

			return
		default:
			log.Printf("Worker for '%s' sleeping for 5 seconds due to error\n", w.ctURL)
			time.Sleep(5 * time.Second)
			log.Printf("Restarting worker for '%s'\n", w.ctURL)

			continue
		}
	}
}

func (w *worker) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.cancel()
}

// resumePosition picks the index a (re)starting worker should fetch from: the
// further of where it was originally placed and how far the log has got. With
// recovery disabled the worker jumps to the current tree head regardless, so
// its position is left alone.
func resumePosition(current, recorded uint64, recoveryEnabled bool) uint64 {
	if recoveryEnabled && recorded > current {
		return recorded
	}

	return current
}

// runWorker runs a single worker for a single CT log. This method is blocking.
func (w *worker) runWorker(ctx context.Context) error {
	hc := NewRateLimitedClient(w.ctURL, w.name, 30*time.Second)
	jsonClient, e := client.New(w.ctURL, hc, jsonclient.Options{UserAgent: userAgent})
	if e != nil {
		log.Printf("Error creating JSON client: %s\n", e)
		return errCreatingClient
	}

	normURL := normalizeCtlogURL(w.ctURL)

	// If recovery is enabled, we start at the saved index. Otherwise, we start at the latest STH.
	recoveryEnabled := config.AppConfig.General.Recovery.Enabled
	startAtHead := config.AppConfig.General.Recovery.StartAtHead

	// Resume from how far this log has actually got, not from where this
	// worker first started. runWorker runs again after every restart - a
	// catch-up toggle, or a transient error such as a failed STH fetch - and
	// w.ctIndex is only the position it was originally given. Without this, a
	// worker that had been running for hours re-fetched and re-broadcast
	// everything since it began each time it restarted, which hits hardest on
	// exactly the backlogged logs that catch-up is used for.
	w.ctIndex = resumePosition(w.ctIndex, metrics.GetCTIndex(normURL), recoveryEnabled)

	if !recoveryEnabled || (startAtHead && w.ctIndex == 0) {
		sth, getSTHerr := jsonClient.GetSTH(ctx)
		if getSTHerr != nil {
			// TODO this can happen due to a 429 error. We should retry the request
			log.Printf("Could not get STH for '%s': %s\n", w.ctURL, getSTHerr)
			return errFetchingSTHFailed
		}
		// Start at the latest STH to skip all the past certificates
		w.ctIndex = sth.TreeSize
		if startAtHead && recoveryEnabled {
			log.Printf("No saved index for '%s', starting from current STH: %d\n", w.ctURL, w.ctIndex)
		}

		// Publish the starting position immediately. metrics.Inc only runs once a
		// certificate has travelled the whole pipeline, so without this the log
		// stays recorded at index 0 — which persists to ct_index.json (making a
		// later start_at_head:false run backfill the entire log) and makes
		// /log-status report the whole tree as backlog.
		recordStartPosition(normalizeCtlogURL(w.ctURL), w.ctIndex)
	} else if w.ctIndex == 0 {
		// Recovery is on but this log has no saved position, so the scanner
		// backfills the log's entire history from index 0. On /log-status that
		// looks identical to falling behind, but it is a cold start working
		// through a fixed backlog, not an inability to keep up with live rate.
		log.Printf("No saved index for '%s' and start_at_head is disabled - backfilling entire log from index 0\n", w.ctURL)
		RecordError(w.ctURL, w.name, ErrCatBackfill,
			"no saved index for this log, so it is backfilling from index 0 - this is a cold start, not a throughput problem. Set recovery.start_at_head: true to begin at the current STH instead")
	}

	// Apply catch-up overrides: RFC 6962 caps get-entries at 1000.
	batchSize := config.AppConfig.General.Scanner.BatchSize
	parallelFetch := config.AppConfig.General.Scanner.ParallelFetch
	numWorkers := config.AppConfig.General.Scanner.NumWorkers
	if IsCatchupActive(normURL) {
		batchSize = 1000
		if parallelFetch < 4 {
			parallelFetch = 4
		}
		if numWorkers < 2 {
			numWorkers = 2
		}
	}

	// Inner scan context: cancelled by the outer context, by a catch-up restart
	// signal, or by the log being paused or stopped. Only fetching stops on
	// it: scanEntries hands on every entry already fetched, on ctx, so pausing
	// loses nothing.
	heldCtx, heldCancel := heldContext(ctx, normURL)
	defer heldCancel()

	scanCtx, scanCancel := context.WithCancel(heldCtx)
	defer scanCancel()

	if restartCh := GetScanRestartCh(normURL); restartCh != nil {
		go func() {
			select {
			case <-restartCh:
				scanCancel()
			case <-scanCtx.Done():
			}
		}()
	}

	scanErr := w.scanEntries(ctx, scanCtx, jsonClient, scanner.FetcherOptions{
		BatchSize:     batchSize,
		ParallelFetch: parallelFetch,
		StartIndex:    int64(w.ctIndex),
		Continuous:    true,
	}, numWorkers, config.AppConfig.General.BufferSizes.CTLog)

	// A cancelled scan context with a live outer context is a planned restart:
	// to pick up catch-up settings, or because the log was paused or stopped. This has to be checked whatever scanErr is:
	// scanner.Fetcher.Run returns nil when its context is cancelled, so the
	// previous check - made only when the scan returned an error - never fired.
	// The restart then took the error path instead: a misleading "sleeping due
	// to error" message, a 5 second pause, and a resume from a stale index.
	if scanCtx.Err() != nil && ctx.Err() == nil {
		return errScannerRestart
	}

	if scanErr != nil {
		log.Println("Scan error: ", scanErr)
		RecordError(w.ctURL, w.name, ErrCatScan, scanErr.Error())

		return scanErr
	}

	log.Printf("Exiting worker %s without error!\n", w.ctURL)

	return nil
}

// foundCertCallback is the callback that handles cases where new regular certs are found.
func (w *worker) foundCertCallback(rawEntry *ct.RawLogEntry) {
	entry, parseErr := ParseCertstreamEntry(rawEntry, w.operatorName, w.name, w.ctURL)
	if parseErr != nil {
		log.Println("Error parsing certstream entry: ", parseErr)
		RecordError(w.ctURL, w.name, ErrCatParse, parseErr.Error())
		return
	}

	entry.Data.UpdateType = "X509LogEntry"
	select {
	case w.entryChan <- entry:
	case <-w.ctx.Done():
		return
	}

	atomic.AddInt64(&processedCerts, 1)
}

// foundPrecertCallback is the callback that handles cases where new precerts are found.
func (w *worker) foundPrecertCallback(rawEntry *ct.RawLogEntry) {
	entry, parseErr := ParseCertstreamEntry(rawEntry, w.operatorName, w.name, w.ctURL)
	if parseErr != nil {
		log.Println("Error parsing certstream entry: ", parseErr)
		RecordError(w.ctURL, w.name, ErrCatParse, parseErr.Error())
		return
	}

	entry.Data.UpdateType = "PrecertLogEntry"
	select {
	case w.entryChan <- entry:
	case <-w.ctx.Done():
		return
	}

	atomic.AddInt64(&processedPrecerts, 1)
}

// certHandler takes the entries out of the entryChan channel and broadcasts them to all clients.
// Only a single instance of the certHandler runs per certstream server.
func certHandler(entryChan chan models.Entry) {
	var processed int64

	certChanCap.Store(int64(cap(entryChan)))

	for {
		// Timed explicitly rather than with range, so the wait at each end of the
		// pipeline can be attributed. See pipeline.go.
		receiveStart := time.Now()

		entry, ok := <-entryChan
		if !ok {
			return
		}

		received := time.Now()
		processed++

		if processed%100 == 0 {
			certChanDepth.Store(int64(len(entryChan)))
		}

		if processed%1000 == 0 {
			log.Printf("Processed %d entries | Queue length: %d\n", processed, len(entryChan))
			// Every thousandth entry, we store one certificate as example
			web.SetExampleCert(entry)
		}

		sendStart := time.Now()

		// Run json encoding in the background and send the result to the clients.
		web.ClientHandler.Broadcast <- entry

		sent := time.Now()

		// Update metrics
		url := entry.Data.Source.NormalizedURL
		operator := entry.Data.Source.Operator
		index := entry.Data.CertIndex

		metrics.Inc(operator, url, index)

		recordPipelineTiming(
			received.Sub(receiveStart),
			sent.Sub(sendStart),
			sendStart.Sub(received)+time.Since(sent),
		)
	}
}

// getGoogleLogList fetches the list of all CT logs from Google Chromes CT LogList.
func getGoogleLogList() (loglist3.LogList, error) {
	// Download the list of all logs from ctLogInfo and decode json
	resp, err := http.Get(loglist3.LogListURL)
	if err != nil {
		return loglist3.LogList{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return loglist3.LogList{}, errors.New("failed to download loglist")
	}

	bodyBytes, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		return loglist3.LogList{}, fmt.Errorf("failed to read loglist response body: %w", readErr)
	}

	allLogs, parseErr := loglist3.NewFromJSON(bodyBytes)
	if parseErr != nil {
		return loglist3.LogList{}, parseErr
	}

	return *allLogs, nil
}

// getAllLogs returns a list of all CT logs.
func getAllLogs() (loglist3.LogList, error) {
	var allLogs loglist3.LogList
	var err error

	// Ability to disable default logs, if the user only wants to monitor custom logs.
	if !config.AppConfig.General.DisableDefaultLogs {
		allLogs, err = getGoogleLogList()
		if err != nil {
			log.Printf("Error fetching log list from Google: %s\n", err)
			return loglist3.LogList{}, fmt.Errorf("failed to fetch log list from Google: %w", err)
		}
	}

	// Add manually added logs from config to the allLogs list
	if config.AppConfig.General.AdditionalLogs == nil {
		return allLogs, nil
	}

	for _, additionalLog := range config.AppConfig.General.AdditionalLogs {
		var operator *loglist3.Operator

		for _, op := range allLogs.Operators {
			if op.Name == additionalLog.Operator {
				operator = op
				break
			}
		}

		if operator == nil {
			operator = &loglist3.Operator{Name: additionalLog.Operator}
			allLogs.Operators = append(allLogs.Operators, operator)
		}

		// A log also in Google's list is watched once: the watcher skips
		// a URL it already has.
		if additionalLog.IsTiled() {
			key, err := additionalLog.PublicKey() // checked when the config was read
			if err != nil {
				log.Printf("Skipping additional tiled log %q: %v\n", additionalLog.MonitoringURL, err)
				continue
			}

			operator.TiledLogs = append(operator.TiledLogs, &loglist3.TiledLog{
				Description:   additionalLog.Description,
				Key:           key,
				SubmissionURL: additionalLog.URL,
				MonitoringURL: additionalLog.MonitoringURL,
			})

			continue
		}

		operator.Logs = append(operator.Logs, &loglist3.Log{
			URL:         additionalLog.URL,
			Description: additionalLog.Description,
		})
	}

	return allLogs, nil
}

func normalizeCtlogURL(input string) string {
	input = strings.TrimPrefix(input, "https://")
	input = strings.TrimPrefix(input, "http://")
	input = strings.TrimSuffix(input, "/")

	return input
}

// DownloadAndParseCSV downloads a CSV file from the given URL and parses it into a map.
// keyColIndex is the column index for the map key, valueColIndex is the column index for the map value.
// If skipHeader is true, the first row is skipped.
// The function retries up to 3 times with exponential backoff on network failures.
func DownloadAndParseCSV(url string, keyColIndex, valueColIndex int, skipHeader bool) (map[string]string, error) {
	var resp *http.Response
	var err error

	// Retry logic with exponential backoff
	maxRetries := 3
	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<uint(attempt-1)) * 2 * time.Second
			log.Printf("Retrying CCADB download in %v (attempt %d/%d)\n", backoff, attempt+1, maxRetries)
			time.Sleep(backoff)
		}

		resp, err = http.Get(url)
		if err == nil && resp.StatusCode == http.StatusOK {
			break
		}
		if resp != nil {
			resp.Body.Close()
		}
	}

	if err != nil {
		return nil, fmt.Errorf("failed to download CSV after %d attempts: %w", maxRetries, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to download CSV: HTTP %d", resp.StatusCode)
	}

	// Parse CSV
	reader := csv.NewReader(resp.Body)
	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSV: %w", err)
	}

	// Validate CSV has minimum expected data
	minRecords := 10 // CCADB should have hundreds of CAs, so 10 is a very low bar
	if len(records) < minRecords {
		return nil, fmt.Errorf("CSV has too few records (%d), expected at least %d - possible format change or corrupted download", len(records), minRecords)
	}

	// Validate CSV has expected columns (we need at least keyColIndex+1 columns)
	if len(records) > 0 && len(records[0]) <= keyColIndex {
		return nil, fmt.Errorf("CSV missing expected columns (has %d columns, need at least %d) - possible format change", len(records[0]), keyColIndex+1)
	}

	result := make(map[string]string)
	startRow := 0
	if skipHeader && len(records) > 0 {
		startRow = 1
	}

	validEntries := 0
	for i := startRow; i < len(records); i++ {
		record := records[i]
		if len(record) <= keyColIndex {
			continue
		}

		// For CCADB, the key is the base64-decoded SKI from column 18
		// and the value is the CA Owner from column 0
		key := record[keyColIndex]
		var value string
		if valueColIndex >= 0 && len(record) > valueColIndex {
			value = record[valueColIndex]
		} else if valueColIndex == 0 {
			value = record[0]
		}

		// Decode base64 key (SKI) and convert to lowercase hex
		if key != "" {
			decoded, err := base64.StdEncoding.DecodeString(key)
			if err == nil {
				hexKey := fmt.Sprintf("%x", decoded)
				result[hexKey] = value
				validEntries++
			}
		}
	}

	// Ensure we parsed at least some valid entries
	if validEntries == 0 {
		return nil, fmt.Errorf("no valid entries parsed from CSV - possible format change or data issue")
	}

	return result, nil
}
