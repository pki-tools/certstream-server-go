package main

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A ClickHouse behind a self-signed certificate is refused by default, and
// reached with ca_file or insecure_skip_verify.
func TestClickHouseTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[\"x\"]\n[\"UInt8\"]\n[1]\n"))
	}))
	defer srv.Close()

	caFile := filepath.Join(t.TempDir(), "ca.pem")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	query := func(cfg ClickHouseConfig) error {
		cfg.URL, cfg.Timeout = srv.URL, 10*time.Second

		ch, err := newCH(cfg)
		if err != nil {
			return err
		}

		_, err = ch.readTable(context.Background(), "SELECT 1", nil, "test", 10)

		return err
	}

	if err := query(ClickHouseConfig{}); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("unverified certificate accepted: %v", err)
	}

	if err := query(ClickHouseConfig{CAFile: caFile}); err != nil {
		t.Errorf("ca_file: %v", err)
	}

	if err := query(ClickHouseConfig{InsecureSkipVerify: true}); err != nil {
		t.Errorf("insecure_skip_verify: %v", err)
	}

	if err := query(ClickHouseConfig{CAFile: filepath.Join(t.TempDir(), "missing.pem")}); err == nil {
		t.Error("missing ca_file accepted")
	}
}
