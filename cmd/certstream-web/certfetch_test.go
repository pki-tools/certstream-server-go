package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/sunlight"
	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/tls"
	ctx509 "github.com/google/certificate-transparency-go/x509"
	"golang.org/x/mod/sumdb/tlog"
)

var testKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

// makeCert returns a certificate for name; a precertificate has the CT
// poison extension, a final one an embedded SCT.
func makeCert(t *testing.T, name string, serial int64, precert bool) []byte {
	t.Helper()

	tmpl := &stdx509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Example Org"}, Country: []string{"GB"}},
		Issuer:                pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC),
		DNSNames:              []string{name, "www." + name},
		KeyUsage:              stdx509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []stdx509.ExtKeyUsage{stdx509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		OCSPServer:            []string{"http://ocsp.example"},
		IssuingCertificateURL: []string{"http://ca.example/ca.crt"},
		CRLDistributionPoints: []string{"http://crl.example/ca.crl"},
	}

	ov, _ := stdx509.OIDFromInts([]uint64{2, 23, 140, 1, 2, 2})
	tmpl.Policies = []stdx509.OID{ov}

	if precert {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: []byte{5, 0}}}
	} else {
		sct, _ := tls.Marshal(ct.SignedCertificateTimestamp{SCTVersion: ct.V1, Timestamp: 1762000000000, LogID: ct.LogID{KeyID: [32]byte{1, 2, 3}},
			Signature: ct.DigitallySigned{Algorithm: tls.SignatureAndHashAlgorithm{Hash: tls.SHA256, Signature: tls.ECDSA}, Signature: []byte{1}}})
		list, _ := tls.Marshal(ctx509.SignedCertificateTimestampList{SCTList: []ctx509.SerializedSCT{{Val: sct}}})
		val, _ := asn1.Marshal(list)
		tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: val}}
	}

	der, err := stdx509.CreateCertificate(rand.Reader, tmpl, tmpl, &testKey.PublicKey, testKey)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func fp(der []byte) []byte {
	s := sha256.Sum256(der)
	return s[:]
}

// rfc6962Log serves get-entries for entries[index].
func rfc6962Log(t *testing.T, entries map[uint64][]byte, precerts map[uint64]bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/log/ct/v1/get-entries" {
			http.NotFound(w, r)
			return
		}

		var idx uint64
		fmt.Sscan(r.URL.Query().Get("start"), &idx)

		der, ok := entries[idx]
		if !ok {
			http.Error(w, "no such entry", http.StatusBadRequest)
			return
		}

		leaf := ct.MerkleTreeLeaf{Version: ct.V1, LeafType: ct.TimestampedEntryLeafType,
			TimestampedEntry: &ct.TimestampedEntry{Timestamp: 1}}

		var extra []byte

		if precerts[idx] {
			leaf.TimestampedEntry.EntryType = ct.PrecertLogEntryType
			leaf.TimestampedEntry.PrecertEntry = &ct.PreCert{TBSCertificate: []byte{0x30, 0}}
			extra, _ = tls.Marshal(ct.PrecertChainEntry{PreCertificate: ct.ASN1Cert{Data: der}})
		} else {
			leaf.TimestampedEntry.EntryType = ct.X509LogEntryType
			leaf.TimestampedEntry.X509Entry = &ct.ASN1Cert{Data: der}
			extra, _ = tls.Marshal(ct.CertificateChain{})
		}

		li, err := tls.Marshal(leaf)
		if err != nil {
			t.Error(err)
		}

		_ = json.NewEncoder(w).Encode(ct.GetEntriesResponse{Entries: []ct.LeafEntry{{LeafInput: li, ExtraData: extra}}})
	}))
}

// tiledLog serves size entries as static-CT data tiles; every entry is
// cert, except the precertificate at precertAt.
func tiledLog(t *testing.T, size int, cert, precert []byte, precertAt int) (*httptest.Server, *int) {
	tiles := map[string][]byte{}

	var data []byte

	for i := range size {
		e := &sunlight.LogEntry{Certificate: cert, LeafIndex: int64(i), Timestamp: 1}
		if i == precertAt {
			e = &sunlight.LogEntry{Certificate: []byte{0x30, 0}, IsPrecert: true, PreCertificate: precert, LeafIndex: int64(i), Timestamp: 1}
		}

		data = sunlight.AppendTileLeaf(data, e)

		if (i+1)%sunlight.TileWidth == 0 || i == size-1 {
			w := i%sunlight.TileWidth + 1
			tiles["/"+tilePathFor(int64(i/sunlight.TileWidth), w)] = data
			data = nil
		}
	}

	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++

		switch {
		case r.URL.Path == "/checkpoint":
			fmt.Fprintf(w, "example.com/log\n%d\nAAAA\n\n— sig\n", size)
		case tiles[r.URL.Path] != nil:
			_, _ = w.Write(tiles[r.URL.Path])
		default:
			http.NotFound(w, r)
		}
	}))

	return srv, &requests
}

func tilePathFor(n int64, w int) string {
	return sunlight.TilePath(tlog.Tile{H: sunlight.TileHeight, L: -1, N: n, W: w})
}

func testFetcher(t *testing.T, size int, crtsh string) (*certFetcher, *Store) {
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { store.Close() })

	cfg := CertsConfig{CacheSize: size, CrtshURL: crtsh, AllowPrivate: true}
	cfg.setDefaults()

	return newCertFetcher(cfg, store), store
}

func TestFetchRFC6962(t *testing.T) {
	cert, pre := makeCert(t, "a.example", 1, false), makeCert(t, "b.example", 2, true)
	srv := rfc6962Log(t, map[uint64][]byte{7: cert, 8: pre}, map[uint64]bool{8: true})
	defer srv.Close()

	f, store := testFetcher(t, 10, "")

	for idx, der := range map[uint64][]byte{7: cert, 8: pre} {
		res, err := f.Fetch(context.Background(), certSource{LogURL: strings.TrimPrefix(srv.URL, "http://") + "/log", Index: idx, Fingerprint: fp(der)})
		if err == nil {
			t.Fatalf("a scheme-less URL should default to https and fail against a plain HTTP test server")
		}

		res, err = f.Fetch(context.Background(), certSource{LogURL: srv.URL + "/log/", Index: idx, Fingerprint: fp(der)})
		if err != nil {
			t.Fatal(err)
		}

		if !res.Verified || res.Cached || string(res.DER) != string(der) {
			t.Errorf("entry %d: %+v", idx, res)
		}

		res, err = f.Fetch(context.Background(), certSource{LogURL: srv.URL + "/log/", Index: idx, Fingerprint: fp(der)})
		if err != nil || !res.Cached {
			t.Errorf("entry %d not cached: %v", idx, err)
		}
	}

	// A copy that does not match the database is shown but not cached.
	other := makeCert(t, "c.example", 3, false)

	res, err := f.Fetch(context.Background(), certSource{LogURL: srv.URL + "/log", Index: 7, Fingerprint: fp(other)})
	if err != nil || res.Verified {
		t.Errorf("mismatch: %v %+v", err, res)
	}

	if _, ok := store.CachedCert(fp(other)); ok {
		t.Error("a mismatched certificate was cached")
	}
}

func TestFetchTiled(t *testing.T) {
	cert, pre := makeCert(t, "a.example", 1, false), makeCert(t, "b.example", 2, true)
	srv, _ := tiledLog(t, 300, cert, pre, 270)

	defer srv.Close()

	f, _ := testFetcher(t, 10, "")

	// Entry 5 is in the full first tile; 270 in the partial second one,
	// whose width comes from the checkpoint. The log has no get-entries,
	// so the fetcher falls back to tiles and remembers that.
	for idx, der := range map[uint64][]byte{5: cert, 270: pre} {
		res, err := f.Fetch(context.Background(), certSource{LogURL: srv.URL, Index: idx, Fingerprint: fp(der)})
		if err != nil {
			t.Fatalf("entry %d: %v", idx, err)
		}

		if !res.Verified || !strings.Contains(res.From, "/tile/data/") {
			t.Errorf("entry %d: %+v", idx, res)
		}
	}

	if !f.tiled[srv.URL+"/"] {
		t.Error("the log was not remembered as tiled")
	}

	if _, err := f.Fetch(context.Background(), certSource{LogURL: srv.URL, Index: 400, Fingerprint: fp([]byte("x"))}); err == nil {
		t.Error("an index beyond the log was found")
	}
}

func TestFetchCrtshAndCacheLimit(t *testing.T) {
	certs := map[string][]byte{}
	for i := range 3 {
		certs[fmt.Sprint(100+i)] = makeCert(t, fmt.Sprintf("c%d.example", i), int64(10+i), false)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		der, ok := certs[r.URL.Query().Get("d")]
		if !ok {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}

		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}))
	defer srv.Close()

	f, store := testFetcher(t, 2, srv.URL)

	for i := range 3 {
		der := certs[fmt.Sprint(100+i)]

		res, err := f.Fetch(context.Background(), certSource{LogURL: "crt.sh", Index: uint64(100 + i), Fingerprint: fp(der)})
		if err != nil || !res.Verified {
			t.Fatalf("crt.sh %d: %v %+v", i, err, res)
		}

	}

	if n := store.CachedCerts(); n != 2 {
		t.Fatalf("cache holds %d certificates, want 2", n)
	}

	if _, ok := store.CachedCert(fp(certs["100"])); ok {
		t.Error("the oldest certificate was kept")
	}

	if _, ok := store.CachedCert(fp(certs["102"])); !ok {
		t.Error("the newest certificate was not kept")
	}

	_, err := f.Fetch(context.Background(), certSource{LogURL: "https://crt.sh/", Index: 999, Fingerprint: fp([]byte("y"))})
	if err == nil || !strings.Contains(err.Error(), "rate-limiting") {
		t.Errorf("429: %v", err)
	}
}

func TestFetchRefusesPrivate(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	_, store := testFetcher(t, 10, "")

	cfg := CertsConfig{}
	cfg.setDefaults()

	f := newCertFetcher(cfg, store)
	f.http.Transport.(*http.Transport).Proxy = nil

	_, err := f.Fetch(context.Background(), certSource{LogURL: srv.URL, Index: 1, Fingerprint: fp([]byte("z"))})
	if err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Errorf("got %v", err)
	}
}

func TestParseCert(t *testing.T) {
	d, err := parseCert(makeCert(t, "a.example", 255, false))
	if err != nil {
		t.Fatal(err)
	}

	all, _ := json.Marshal(d)
	for _, want := range []string{"www.a.example", "TLS Web Server Authentication", "Organization Validated (CA/B Forum)",
		"http://ocsp.example", "http://crl.example/ca.crl", "CN=a.example", "O=Example Org", "P-256", "SCTs (1)",
		"2025-11-01 12:26:40.000", "AQID", `"Serial number","value":"FF"`, "BEGIN CERTIFICATE"} {
		if !strings.Contains(string(all), want) {
			t.Errorf("details lack %q", want)
		}
	}

	if d.Precert {
		t.Error("final certificate marked as a precertificate")
	}

	p, err := parseCert(makeCert(t, "b.example", 2, true))
	if err != nil || !p.Precert {
		t.Errorf("precert: %v %v", err, p)
	}

	if _, err := parseCert([]byte("junk")); err == nil {
		t.Error("junk parsed")
	}
}

func TestCertKeyAndSource(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/cert?nb=1762000000&serial=0A:bc", nil)

	k, err := parseCertKey(r)
	if err != nil || k.NotBefore != "2025-11-01 12:26:40" || k.Serial != "0abc" {
		t.Errorf("%+v %v", k, err)
	}

	for _, bad := range []string{"nb=x&serial=0a", "nb=2026-01-01 00:00:00&serial=zz", "nb=2026-01-01 00:00:00&serial="} {
		if _, err := parseCertKey(httptest.NewRequest("GET", "/api/cert?"+strings.ReplaceAll(bad, " ", "%20"), nil)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}

	if !isCrtsh("crt.sh") || !isCrtsh("https://crt.sh/") || isCrtsh("https://ct.googleapis.com/logs/xenon") {
		t.Error("isCrtsh")
	}

	if b, err := logBase("ct.example/log"); err != nil || b != "https://ct.example/log/" {
		t.Errorf("logBase: %s %v", b, err)
	}
}
