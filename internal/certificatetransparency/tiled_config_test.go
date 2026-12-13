package certificatetransparency

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdx509 "crypto/x509"
	"encoding/base64"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/sunlight"
	"filippo.io/torchwood"
	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/loglist3"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/note"

	"github.com/d-Rickyy-b/certstream-server-go/internal/config"
)

// signCheckpoint makes the test log serve a checkpoint for its tree, signed
// with key as a static CT log signs one (an RFC 6962 tree head signature in a
// signed note). It returns the key in the base64 DER form of the log list.
func (l *testTiledLog) signCheckpoint(t *testing.T, origin string, key *ecdsa.PrivateKey) string {
	t.Helper()

	timestamp := uint64(time.Now().UnixMilli())

	input, err := ct.SerializeSTHSignatureInput(ct.SignedTreeHead{
		Version:        ct.V1,
		TreeSize:       uint64(l.tree.N),
		Timestamp:      timestamp,
		SHA256RootHash: ct.SHA256Hash(l.tree.Hash),
	})
	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(input)

	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	// DigitallySigned: SHA-256 (4), ECDSA (3), then the signature.
	var b cryptobyte.Builder
	b.AddUint8(4)
	b.AddUint8(3)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sig) })

	signer, err := sunlight.NewRFC6962InjectedSigner(origin, &key.PublicKey, b.BytesOrPanic(), int64(timestamp))
	if err != nil {
		t.Fatal(err)
	}

	text := torchwood.Checkpoint{Origin: origin, Tree: l.tree}.String()

	signed, err := note.Sign(&note.Note{Text: text}, signer)
	if err != nil {
		t.Fatal(err)
	}

	l.tiles["checkpoint"] = signed

	der, err := stdx509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	return base64.StdEncoding.EncodeToString(der)
}

func withAdditionalLogs(t *testing.T, logs []config.LogConfig) {
	t.Helper()

	prevDisable, prevLogs := config.AppConfig.General.DisableDefaultLogs, config.AppConfig.General.AdditionalLogs
	config.AppConfig.General.DisableDefaultLogs = true
	config.AppConfig.General.AdditionalLogs = logs

	t.Cleanup(func() {
		config.AppConfig.General.DisableDefaultLogs = prevDisable
		config.AppConfig.General.AdditionalLogs = prevLogs
	})
}

// A static CT log can be listed in additional_logs by its monitoring URL
// and key, and is then watched like the tiled logs of Google's list.
func TestAdditionalTiledLog(t *testing.T) {
	tl := newTestTiledLog(t, 600)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	keyB64 := tl.signCheckpoint(t, "log.example.com/2027h1", key)

	srv := httptest.NewServer(tl)
	defer srv.Close()

	withAdditionalLogs(t, []config.LogConfig{
		{Operator: "Example", Description: "RFC 6962 log", URL: "https://rfc6962.example.com/log/"},
		{Operator: "Example", Description: "Static CT log", URL: "https://log.example.com/2027h1/",
			MonitoringURL: srv.URL + "/", Key: keyB64},
	})

	logs, err := getAllLogs()
	if err != nil {
		t.Fatal(err)
	}

	if len(logs.Operators) != 1 {
		t.Fatalf("got %d operators, want both logs under one", len(logs.Operators))
	}

	op := logs.Operators[0]
	if len(op.Logs) != 1 || op.Logs[0].URL != "https://rfc6962.example.com/log/" {
		t.Errorf("RFC 6962 logs = %+v", op.Logs)
	}

	if len(op.TiledLogs) != 1 {
		t.Fatalf("got %d tiled logs, want 1", len(op.TiledLogs))
	}

	tiled := op.TiledLogs[0]
	if tiled.MonitoringURL != srv.URL+"/" || tiled.SubmissionURL != "https://log.example.com/2027h1/" || tiled.Description != "Static CT log" {
		t.Errorf("tiled log = %+v", tiled)
	}

	// What -create-index-file records for it: the size from its verified
	// checkpoint.
	size, err := tiledTreeSize(context.Background(), tiled)
	if err != nil {
		t.Fatal(err)
	}

	if size != 600 {
		t.Errorf("tree size = %d, want 600", size)
	}

	// The wrong key must be refused, not trusted.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDER, _ := stdx509.MarshalPKIXPublicKey(&other.PublicKey)
	wrong := *tiled
	wrong.Key = otherDER

	if _, err := tiledTreeSize(context.Background(), &wrong); err == nil {
		t.Error("checkpoint accepted with the wrong key")
	}
}

// The static CT client refuses a User-Agent without contact details, which
// used to stop every tiled log with the default one.
func TestDefaultUserAgentAcceptedForTiledLogs(t *testing.T) {
	if ua := getDefaultUserAgent(); !userAgentContactOK(ua) {
		t.Fatalf("default user agent %q has no email address or +https:// URL", ua)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	if _, err := sunlight.NewClient(&sunlight.ClientConfig{
		MonitoringPrefix: "https://log.example.com/",
		PublicKey:        &key.PublicKey,
		UserAgent:        getDefaultUserAgent(),
	}); err != nil {
		t.Fatalf("static CT client refused the default user agent: %v", err)
	}

	if userAgentContactOK("Certstream Server (github.com/example)") {
		t.Error("a user agent without contact details passed the check")
	}
}

// A log that keeps failing used to hold up --create-index-file for minutes
// with no output. Its retries are now logged, and it is given up on after
// checkpointTimeout.
func TestCheckpointRetriesLoggedAndBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	prevTimeout := checkpointTimeout
	checkpointTimeout = 3 * time.Second

	var buf bytes.Buffer

	prevOut := log.Writer()
	log.SetOutput(&buf)

	t.Cleanup(func() {
		checkpointTimeout = prevTimeout
		log.SetOutput(prevOut)
	})

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := stdx509.MarshalPKIXPublicKey(&key.PublicKey)

	start := time.Now()
	_, err := tiledTreeSize(context.Background(), &loglist3.TiledLog{MonitoringURL: srv.URL + "/", Key: der})
	took := time.Since(start)

	if err == nil {
		t.Fatal("no error from a log answering 503")
	}

	if took > 5*time.Second {
		t.Errorf("gave up after %s, want about %s", took, checkpointTimeout)
	}

	out := buf.String()
	if !strings.Contains(out, "retry 1 of 4 in 1s") || !strings.Contains(out, "503") {
		t.Errorf("retries not logged; log was:\n%s", out)
	}
}
