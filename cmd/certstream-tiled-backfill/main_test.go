package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/sunlight"
	"filippo.io/torchwood"
	ct "github.com/google/certificate-transparency-go"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

// base is the timestamp of entry 0; entry i is logged base + i seconds.
var base = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

// testLog serves a complete, verifiable static CT log: data tiles, hash
// tiles and a signed checkpoint. Every 4th entry is the precertificate of
// the certificate after it, so those pairs share a serial number.
type testLog struct {
	tiles map[string][]byte
	tree  tlog.Tree
	key   *ecdsa.PrivateKey
	hits  atomic.Int64
}

func newTestLog(t testing.TB, n int64) *testLog {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var stored []tlog.Hash

	hr := tlog.HashReaderFunc(func(ix []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(ix))
		for i, x := range ix {
			out[i] = stored[x]
		}

		return out, nil
	})

	var dataTiles [][]byte

	var cur []byte

	for i := int64(0); i < n; i++ {
		serial := i
		if i%4 == 0 {
			serial = i + 1 // the precertificate of the next entry's certificate
		}

		der, tbs := makeCert(t, key, serial, i%4 == 0)
		e := &sunlight.LogEntry{Certificate: der, LeafIndex: i, Timestamp: base.Add(time.Duration(i) * time.Second).UnixMilli()}

		if i%4 == 0 {
			e.IsPrecert = true
			e.Certificate = tbs
			e.PreCertificate = der
			e.IssuerKeyHash = sha256.Sum256([]byte("issuer"))
		}

		hashes, err := tlog.StoredHashes(i, e.MerkleTreeLeaf(), hr)
		if err != nil {
			t.Fatal(err)
		}

		stored = append(stored, hashes...)
		cur = sunlight.AppendTileLeaf(cur, e)

		if (i+1)%sunlight.TileWidth == 0 {
			dataTiles = append(dataTiles, cur)
			cur = nil
		}
	}

	if len(cur) > 0 {
		dataTiles = append(dataTiles, cur)
	}

	root, err := tlog.TreeHash(n, hr)
	if err != nil {
		t.Fatal(err)
	}

	l := &testLog{tiles: map[string][]byte{}, tree: tlog.Tree{N: n, Hash: root}, key: key}

	for _, tile := range tlog.NewTiles(sunlight.TileHeight, 0, n) {
		data, err := tlog.ReadTileData(tile, hr)
		if err != nil {
			t.Fatal(err)
		}

		l.tiles[sunlight.TilePath(tile)] = data

		if tile.L == 0 {
			dt := tile
			dt.L = -1
			l.tiles[sunlight.TilePath(dt)] = dataTiles[tile.N]
		}
	}

	l.sign(t, "log.example/2026h1")

	return l
}

// makeCert returns a certificate (or, with poison, a precertificate) and
// its TBSCertificate.
func makeCert(t testing.TB, key *ecdsa.PrivateKey, serial int64, poison bool) ([]byte, []byte) {
	t.Helper()

	name := "host" + big.NewInt(serial).String() + ".example.com"
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1000 + serial),
		Subject:      pkix.Name{CommonName: name},
		Issuer:       pkix.Name{CommonName: "Test CA"},
		NotBefore:    base,
		NotAfter:     base.Add(90 * 24 * time.Hour),
		DNSNames:     []string{name},
	}

	if poison {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: []byte{5, 0}}}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return der, c.RawTBSCertificate
}

func (l *testLog) sign(t testing.TB, origin string) {
	t.Helper()

	ts := uint64(time.Now().UnixMilli())

	input, err := ct.SerializeSTHSignatureInput(ct.SignedTreeHead{Version: ct.V1, TreeSize: uint64(l.tree.N), Timestamp: ts, SHA256RootHash: ct.SHA256Hash(l.tree.Hash)})
	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(input)

	sig, err := ecdsa.SignASN1(rand.Reader, l.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	var b cryptobyte.Builder
	b.AddUint8(4)
	b.AddUint8(3)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sig) })

	signer, err := sunlight.NewRFC6962InjectedSigner(origin, &l.key.PublicKey, b.BytesOrPanic(), int64(ts))
	if err != nil {
		t.Fatal(err)
	}

	signed, err := note.Sign(&note.Note{Text: torchwood.Checkpoint{Origin: origin, Tree: l.tree}.String()}, signer)
	if err != nil {
		t.Fatal(err)
	}

	l.tiles["checkpoint"] = signed
}

func (l *testLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.hits.Add(1)

	data, ok := l.tiles[strings.TrimPrefix(r.URL.Path, "/")]
	if !ok {
		http.NotFound(w, r)
		return
	}

	_, _ = w.Write(data)
}

// fakeCH counts the rows it is sent; failAfter makes later inserts fail.
type fakeCH struct {
	mu        sync.Mutex
	rows      int
	inserts   int
	failAfter int // 0 for never
}

func (f *fakeCH) insert(_ context.Context, body []byte, rows int) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if !strings.HasPrefix(string(body), string(chcerts.Header())) {
		return errors.New("body does not start with the RowBinary header")
	}

	if f.failAfter > 0 && f.inserts >= f.failAfter {
		return errors.New("ClickHouse is down")
	}

	f.inserts++
	f.rows += rows

	return nil
}

func testConfig(t *testing.T, statePath string, insert insertFunc, dedup int) *runConfig {
	t.Helper()

	st, err := loadState(statePath)
	if err != nil {
		t.Fatal(err)
	}

	rc := &runConfig{
		slack:            time.Minute,
		ua:               "test (+https://example.com)",
		fetchConcurrency: 4,
		chunkEntries:     2 * sunlight.TileWidth,
		parsers:          make(chan struct{}, 4),
		ignore:           chcerts.NewIgnoreRules(),
		dd:               chcerts.NewDedup(dedup),
		st:               st,
		c:                &counters{},
	}
	rc.pipe = newPipeline(insert, 300, 50*time.Millisecond, 2, rc.dd, rc.c)

	return rc
}

func run(t *testing.T, rc *runConfig, spec logSpec) (*logRun, error) {
	t.Helper()

	l, client, tree, err := prepare(context.Background(), spec, rc)
	if err != nil {
		t.Fatal(err)
	}

	err = l.load(context.Background(), client, tree, rc)
	if perr := rc.pipe.close(); err == nil {
		err = perr
	}

	if serr := rc.st.save(); serr != nil {
		t.Fatal(serr)
	}

	return l, err
}
