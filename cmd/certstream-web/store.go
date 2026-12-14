package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/mail"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver; keeps CGO_ENABLED=0 builds working
)

// Store keeps the invited users, sign-in links and sessions in SQLite.
// Links and session cookies are random tokens; only their SHA-256 is
// stored, so a copy of the database cannot be used to sign in.
type Store struct {
	db *sql.DB
}

type User struct {
	Email     string
	InvitedAt time.Time
	InvitedBy string
	Disabled  bool
	LastLogin time.Time
	AI        bool
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
	email      TEXT PRIMARY KEY,
	invited_at INTEGER NOT NULL,
	invited_by TEXT NOT NULL DEFAULT '',
	disabled   INTEGER NOT NULL DEFAULT 0,
	last_login INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS login_tokens (
	hash    BLOB PRIMARY KEY,
	email   TEXT NOT NULL,
	created INTEGER NOT NULL,
	expires INTEGER NOT NULL,
	used    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS login_tokens_email ON login_tokens (email, created);
CREATE TABLE IF NOT EXISTS sessions (
	hash      BLOB PRIMARY KEY,
	email     TEXT NOT NULL,
	created   INTEGER NOT NULL,
	expires   INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	client    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS sessions_email ON sessions (email);
`

var errNoUser = errors.New("no such user")

func openStore(dir string) (*Store, error) {
	path := filepath.Join(dir, "certstream-web.db")

	// WAL lets the invite command write while the server is running.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}

	db.SetMaxOpenConns(1)

	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	s := &Store{db: db}

	err = s.migrateAI()
	if err == nil {
		err = s.migrateCertCache()
	}

	if err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// normalizeEmail returns the bare, lower-case address in s.
func normalizeEmail(s string) (string, error) {
	a, err := mail.ParseAddress(strings.TrimSpace(s))
	if err != nil {
		return "", fmt.Errorf("%q is not an email address", s)
	}

	return strings.ToLower(a.Address), nil
}

func newToken() (token string, hash []byte) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}

	token = base64.RawURLEncoding.EncodeToString(b)

	return token, hashToken(token)
}

func hashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// Invite adds email as a user, or enables it again.
func (s *Store) Invite(email, by string) error {
	_, err := s.db.Exec(`INSERT INTO users (email, invited_at, invited_by) VALUES (?, ?, ?)
		ON CONFLICT (email) DO UPDATE SET disabled = 0`, email, time.Now().Unix(), by)

	return err
}

// Revoke disables email and ends its sessions and unused links.
func (s *Store) Revoke(email string) error {
	res, err := s.db.Exec(`UPDATE users SET disabled = 1 WHERE email = ?`, email)
	if err != nil {
		return err
	}

	if n, _ := res.RowsAffected(); n == 0 {
		return errNoUser
	}

	if _, err := s.db.Exec(`DELETE FROM sessions WHERE email = ?`, email); err != nil {
		return err
	}

	_, err = s.db.Exec(`UPDATE login_tokens SET used = 1 WHERE email = ?`, email)

	return err
}

func (s *Store) Users() ([]User, error) {
	rows, err := s.db.Query(`SELECT email, invited_at, invited_by, disabled, last_login, ai FROM users ORDER BY email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []User

	for rows.Next() {
		var u User

		var invited, last int64
		if err := rows.Scan(&u.Email, &invited, &u.InvitedBy, &u.Disabled, &last, &u.AI); err != nil {
			return nil, err
		}

		u.InvitedAt = time.Unix(invited, 0)
		if last > 0 {
			u.LastLogin = time.Unix(last, 0)
		}

		out = append(out, u)
	}

	return out, rows.Err()
}

// activeUser reports whether email is invited and not disabled.
func (s *Store) activeUser(email string) (bool, error) {
	var disabled bool

	err := s.db.QueryRow(`SELECT disabled FROM users WHERE email = ?`, email).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}

	return err == nil && !disabled, err
}

// recentLinks counts the sign-in links made for email since t.
func (s *Store) recentLinks(email string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM login_tokens WHERE email = ? AND created >= ?`, email, since.Unix()).Scan(&n)

	return n, err
}

// NewLoginToken makes a single-use sign-in link token for email.
func (s *Store) NewLoginToken(email string, valid time.Duration) (string, error) {
	token, hash := newToken()
	now := time.Now()

	_, err := s.db.Exec(`INSERT INTO login_tokens (hash, email, created, expires) VALUES (?, ?, ?, ?)`,
		hash, email, now.Unix(), now.Add(valid).Unix())

	return token, err
}

// PeekLoginToken returns the address a usable token signs in, without
// using it up.
func (s *Store) PeekLoginToken(token string) (string, error) {
	var email string

	err := s.db.QueryRow(`SELECT t.email FROM login_tokens t JOIN users u ON u.email = t.email
		WHERE t.hash = ? AND t.used = 0 AND t.expires > ? AND u.disabled = 0`,
		hashToken(token), time.Now().Unix()).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errNoUser
	}

	return email, err
}

// UseLoginToken uses up token and starts a session for its user, returning
// the session cookie value.
func (s *Store) UseLoginToken(token, client string, lifetime time.Duration) (session, email string, err error) {
	email, err = s.PeekLoginToken(token)
	if err != nil {
		return "", "", err
	}

	// The update succeeds once only, so two requests racing with one link
	// cannot both sign in.
	res, err := s.db.Exec(`UPDATE login_tokens SET used = 1 WHERE hash = ? AND used = 0`, hashToken(token))
	if err != nil {
		return "", "", err
	}

	if n, _ := res.RowsAffected(); n != 1 {
		return "", "", errNoUser
	}

	session, hash := newToken()
	now := time.Now()

	if _, err := s.db.Exec(`INSERT INTO sessions (hash, email, created, expires, last_seen, client) VALUES (?, ?, ?, ?, ?, ?)`,
		hash, email, now.Unix(), now.Add(lifetime).Unix(), now.Unix(), client); err != nil {
		return "", "", err
	}

	_, err = s.db.Exec(`UPDATE users SET last_login = ? WHERE email = ?`, now.Unix(), email)

	return session, email, err
}

// SessionUser returns the user a session cookie belongs to.
func (s *Store) SessionUser(session string) (string, error) {
	var (
		email    string
		lastSeen int64
	)

	hash := hashToken(session)
	now := time.Now()

	err := s.db.QueryRow(`SELECT s.email, s.last_seen FROM sessions s JOIN users u ON u.email = s.email
		WHERE s.hash = ? AND s.expires > ? AND u.disabled = 0`, hash, now.Unix()).Scan(&email, &lastSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errNoUser
	}

	if err != nil {
		return "", err
	}

	if now.Unix()-lastSeen > 600 {
		_, _ = s.db.Exec(`UPDATE sessions SET last_seen = ? WHERE hash = ?`, now.Unix(), hash)
	}

	return email, nil
}

func (s *Store) EndSession(session string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE hash = ?`, hashToken(session))
	return err
}

// Prune removes expired sessions and links.
func (s *Store) Prune() error {
	now := time.Now().Unix()
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE expires <= ?`, now); err != nil {
		return err
	}

	// Links are kept a day past expiry so rate limiting can count them.
	_, err := s.db.Exec(`DELETE FROM login_tokens WHERE expires <= ?`, now-86400)

	return err
}
