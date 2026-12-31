package main

import (
	"crypto/x509"
	"encoding/base64"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// TestExportLog writes a test log to $TB_EXPORT_DIR, for trying the command
// against files (-source file://…) by hand. It prints the log's key.
func TestExportLog(t *testing.T) {
	dir := os.Getenv("TB_EXPORT_DIR")
	if dir == "" {
		t.Skip("set TB_EXPORT_DIR to write a test log there")
	}

	n := int64(5000)
	if v, err := strconv.ParseInt(os.Getenv("TB_EXPORT_N"), 10, 64); err == nil {
		n = v
	}

	tl := newTestLog(t, n)

	for path, data := range tl.tiles {
		p := filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	der, err := x509.MarshalPKIXPublicKey(&tl.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	t.Logf("key: %s", base64.StdEncoding.EncodeToString(der))
}
