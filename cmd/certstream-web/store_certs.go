package main

import (
	"database/sql"
	"errors"
	"time"
)

// Downloaded certificates are cached in the account database, keyed by
// their SHA-256, newest kept.
const certCacheSchema = `
CREATE TABLE IF NOT EXISTS cert_cache (
	fingerprint BLOB PRIMARY KEY,
	der         BLOB NOT NULL,
	added       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS cert_cache_added ON cert_cache (added);
`

// certCache is what the fetcher needs from the cache.
type certCache interface {
	CachedCert(fp []byte) ([]byte, bool)
	CacheCert(fp, der []byte, keep int) error
}

func (s *Store) migrateCertCache() error {
	_, err := s.db.Exec(certCacheSchema)
	return err
}

func (s *Store) CachedCert(fp []byte) ([]byte, bool) {
	var der []byte

	err := s.db.QueryRow(`SELECT der FROM cert_cache WHERE fingerprint = ?`, fp).Scan(&der)
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		return nil, false
	}

	return der, true
}

// CacheCert stores a certificate, then removes the oldest beyond keep.
func (s *Store) CacheCert(fp, der []byte, keep int) error {
	if _, err := s.db.Exec(`INSERT OR REPLACE INTO cert_cache (fingerprint, der, added) VALUES (?, ?, ?)`,
		fp, der, time.Now().UnixNano()); err != nil {
		return err
	}

	_, err := s.db.Exec(`DELETE FROM cert_cache WHERE added < (
		SELECT added FROM cert_cache ORDER BY added DESC LIMIT 1 OFFSET ?)`, keep-1)

	return err
}

// CachedCerts counts the cached certificates.
func (s *Store) CachedCerts() int {
	var n int
	_ = s.db.QueryRow(`SELECT count(*) FROM cert_cache`).Scan(&n)

	return n
}
