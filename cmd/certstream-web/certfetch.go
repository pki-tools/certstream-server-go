package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"filippo.io/sunlight"
	ct "github.com/google/certificate-transparency-go"
	"golang.org/x/mod/sumdb/tlog"
)

// CertsConfig is the certs: section: fetching full certificates.
type CertsConfig struct {
	// CacheSize is how many downloaded certificates the account database
	// keeps; the oldest go first.
	CacheSize int `yaml:"cache_size"`

	// Timeout bounds one download.
	Timeout time.Duration `yaml:"timeout"`

	// CrtshURL is where certificates backfilled from crt.sh are fetched.
	CrtshURL string `yaml:"crtsh_url"`

	// AllowPrivate lets downloads reach private and loopback addresses.
	// Off, a ct_log_url pointing into the local network is refused.
	AllowPrivate bool `yaml:"allow_private"`
}

func (c *CertsConfig) setDefaults() {
	if c.CacheSize <= 0 {
		c.CacheSize = 500
	}

	if c.Timeout <= 0 {
		c.Timeout = 20 * time.Second
	}

	if c.CrtshURL == "" {
		c.CrtshURL = "https://crt.sh"
	}

	c.CrtshURL = strings.TrimRight(c.CrtshURL, "/")
}

const userAgent = "certstream-web (+https://github.com/pki-tools/certstream-server-go)"

// certSource is where a certificate in the database came from.
type certSource struct {
	LogURL      string
	Index       uint64
	Fingerprint []byte // SHA-256 of the certificate or precertificate as logged
}

// isCrtsh reports whether a row was backfilled from crt.sh, whose ID is
// then kept as ct_log_index.
func isCrtsh(logURL string) bool {
	u := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(logURL), "https://"), "http://")
	return u == "crt.sh" || strings.HasPrefix(u, "crt.sh/")
}

// FetchResult is a downloaded certificate.
type FetchResult struct {
	DER      []byte
	From     string // the URL it was read from
	Cached   bool
	Verified bool // its SHA-256 matches the database's fingerprint
}

// certFetcher downloads certificates from crt.sh or their CT log, one
// download per certificate at a time, and caches recent ones.
type certFetcher struct {
	cfg   CertsConfig
	http  *http.Client
	cache certCache

	sem chan struct{} // limits concurrent downloads

	mu       sync.Mutex
	inflight map[string]*fetchCall
	tiled    map[string]bool // log URL → serves static-CT tiles
}

type fetchCall struct {
	done chan struct{}
	res  *FetchResult
	err  error
}

func newCertFetcher(cfg CertsConfig, cache certCache) *certFetcher {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if !cfg.AllowPrivate {
		dialer.Control = refusePrivate
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = dialer.DialContext

	return &certFetcher{
		cfg:      cfg,
		cache:    cache,
		http:     &http.Client{Transport: transport, Timeout: cfg.Timeout},
		sem:      make(chan struct{}, 4),
		inflight: map[string]*fetchCall{},
		tiled:    map[string]bool{},
	}
}

// refusePrivate stops downloads reaching the local network, so a crafted
// ct_log_url cannot be used to probe it.
func refusePrivate(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}

	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return fmt.Errorf("refusing to connect to %s: not a public address", host)
	}

	return nil
}

// Fetch returns the certificate, from the cache or its source.
func (f *certFetcher) Fetch(ctx context.Context, src certSource) (*FetchResult, error) {
	key := hex.EncodeToString(src.Fingerprint)

	if der, ok := f.cache.CachedCert(src.Fingerprint); ok {
		return &FetchResult{DER: der, From: "cache", Cached: true, Verified: verify(der, src.Fingerprint)}, nil
	}

	// Several viewers asking for one certificate share one download.
	f.mu.Lock()
	if c, ok := f.inflight[key]; ok {
		f.mu.Unlock()

		select {
		case <-c.done:
			return c.res, c.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	c := &fetchCall{done: make(chan struct{})}
	f.inflight[key] = c
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		delete(f.inflight, key)
		f.mu.Unlock()
		close(c.done)
	}()

	select {
	case f.sem <- struct{}{}:
	case <-ctx.Done():
		c.err = ctx.Err()
		return nil, c.err
	}
	defer func() { <-f.sem }()

	// The download is not tied to the request, so a viewer who leaves
	// does not waste a half-finished one for the next.
	dctx, cancel := context.WithTimeout(context.Background(), 2*f.cfg.Timeout)
	defer cancel()

	der, from, err := f.download(dctx, src)
	if err != nil {
		c.err = err
		return nil, err
	}

	c.res = &FetchResult{DER: der, From: from, Verified: verify(der, src.Fingerprint)}

	// Only a certificate that matches the database is worth keeping.
	if c.res.Verified {
		if err := f.cache.CacheCert(src.Fingerprint, der, f.cfg.CacheSize); err != nil {
			log.Printf("caching certificate: %v", err)
		}
	}

	return c.res, nil
}

func verify(der, fp []byte) bool {
	sum := sha256.Sum256(der)
	return len(fp) == 32 && string(sum[:]) == string(fp)
}

func (f *certFetcher) download(ctx context.Context, src certSource) ([]byte, string, error) {
	if isCrtsh(src.LogURL) {
		return f.fromCrtsh(ctx, src.Index)
	}

	base, err := logBase(src.LogURL)
	if err != nil {
		return nil, "", err
	}

	f.mu.Lock()
	tiled, known := f.tiled[base]
	f.mu.Unlock()

	if known && tiled {
		return f.fromTiles(ctx, base, src.Index)
	}

	der, from, err := f.fromGetEntries(ctx, base, src.Index)
	if err == nil {
		f.remember(base, false)
		return der, from, nil
	}

	// A static-CT (tiled) log has no get-entries; try its tiles.
	var he *httpStatusError
	if !known && errors.As(err, &he) && (he.status == http.StatusNotFound || he.status == http.StatusBadRequest) {
		if der, from, terr := f.fromTiles(ctx, base, src.Index); terr == nil {
			f.remember(base, true)
			return der, from, nil
		}
	}

	return nil, "", err
}

func (f *certFetcher) remember(base string, tiled bool) {
	f.mu.Lock()
	f.tiled[base] = tiled
	f.mu.Unlock()
}

// logBase turns a stored log URL into an https base URL ending in "/".
func logBase(logURL string) (string, error) {
	s := strings.TrimSpace(logURL)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}

	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("cannot download from the log URL %q", logURL)
	}

	u.RawQuery, u.Fragment = "", ""

	return strings.TrimRight(u.String(), "/") + "/", nil
}

type httpStatusError struct {
	url    string
	status int
}

func (e *httpStatusError) Error() string {
	switch e.status {
	case http.StatusTooManyRequests:
		return fmt.Sprintf("%s is rate-limiting requests (429); try again in a minute", hostOf(e.url))
	default:
		return fmt.Sprintf("%s answered %d %s", e.url, e.status, http.StatusText(e.status))
	}
}

func hostOf(u string) string {
	if p, err := url.Parse(u); err == nil {
		return p.Host
	}

	return u
}

func (f *certFetcher) get(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", userAgent)

	resp, err := f.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{url: u, status: resp.StatusCode}
	}

	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// fromCrtsh downloads crt.sh's copy by its ID, as PEM.
func (f *certFetcher) fromCrtsh(ctx context.Context, id uint64) ([]byte, string, error) {
	u := f.cfg.CrtshURL + "/?d=" + strconv.FormatUint(id, 10)

	body, err := f.get(ctx, u, 1<<20)
	if err != nil {
		return nil, "", err
	}

	block, _ := pem.Decode(body)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, "", fmt.Errorf("crt.sh did not return a certificate for ID %d", id)
	}

	return block.Bytes, u, nil
}

// fromGetEntries reads one entry from an RFC 6962 log.
func (f *certFetcher) fromGetEntries(ctx context.Context, base string, index uint64) ([]byte, string, error) {
	u := fmt.Sprintf("%sct/v1/get-entries?start=%d&end=%d", base, index, index)

	body, err := f.get(ctx, u, 4<<20)
	if err != nil {
		return nil, "", err
	}

	var resp ct.GetEntriesResponse
	if err := json.Unmarshal(body, &resp); err != nil || len(resp.Entries) == 0 {
		return nil, "", fmt.Errorf("%s returned no entry", hostOf(u))
	}

	entry, err := ct.RawLogEntryFromLeaf(int64(index), &resp.Entries[0])
	if err != nil {
		return nil, "", fmt.Errorf("reading the log entry: %w", err)
	}

	// For a precertificate this is the precertificate as submitted.
	return entry.Cert.Data, u, nil
}

// fromTiles reads one entry from a static-CT (tiled) log's data tile. A
// tile that is not yet full is only available as a partial tile, whose
// width comes from the log's checkpoint.
func (f *certFetcher) fromTiles(ctx context.Context, base string, index uint64) ([]byte, string, error) {
	n := int64(index / sunlight.TileWidth)
	tile := tlog.Tile{H: sunlight.TileHeight, L: -1, N: n, W: sunlight.TileWidth}
	u := base + sunlight.TilePath(tile)

	data, err := f.get(ctx, u, 64<<20)

	var he *httpStatusError
	if errors.As(err, &he) && he.status == http.StatusNotFound {
		size, cerr := f.treeSize(ctx, base)
		if cerr != nil {
			return nil, "", cerr
		}

		if int64(index) >= size {
			return nil, "", fmt.Errorf("index %d is beyond the log's size %d", index, size)
		}

		tile.W = int(min(size-n*sunlight.TileWidth, sunlight.TileWidth))
		u = base + sunlight.TilePath(tile)
		data, err = f.get(ctx, u, 64<<20)
	}

	if err != nil {
		return nil, "", err
	}

	for len(data) > 0 {
		e, rest, err := sunlight.ReadTileLeaf(data)
		if err != nil {
			return nil, "", fmt.Errorf("reading %s: %w", u, err)
		}

		if uint64(e.LeafIndex) == index {
			if e.IsPrecert {
				return e.PreCertificate, u, nil
			}

			return e.Certificate, u, nil
		}

		data = rest
	}

	return nil, "", fmt.Errorf("entry %d is not in %s", index, u)
}

// treeSize reads the size from a log's checkpoint (its second line).
func (f *certFetcher) treeSize(ctx context.Context, base string) (int64, error) {
	body, err := f.get(ctx, base+"checkpoint", 64<<10)
	if err != nil {
		return 0, err
	}

	lines := strings.SplitN(string(body), "\n", 3)
	if len(lines) < 2 {
		return 0, errors.New("unreadable checkpoint")
	}

	return strconv.ParseInt(strings.TrimSpace(lines[1]), 10, 64)
}
