package main

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the YAML configuration file. See certstream-web.example.yaml.
type Config struct {
	// Listen is the address the web server listens on.
	Listen string `yaml:"listen"`

	// PublicURL is the address users reach the site at, used in emailed
	// links. With https the session cookie is marked Secure.
	PublicURL string `yaml:"public_url"`

	// BehindProxy trusts the last address in X-Forwarded-For as the client's
	// address, for rate limiting and logs. Set it only when a reverse proxy
	// that sets the header is the only way in.
	BehindProxy bool `yaml:"behind_proxy"`

	// DataDir holds the account database (certstream-web.db).
	DataDir string `yaml:"data_dir"`

	// SessionDays is how long a sign-in lasts.
	SessionDays int `yaml:"session_days"`

	ClickHouse ClickHouseConfig `yaml:"clickhouse"`
	SMTP       SMTPConfig       `yaml:"smtp"`
	Limits     LimitsConfig     `yaml:"limits"`
	AI         AIConfig         `yaml:"ai"`
	Certs      CertsConfig      `yaml:"certs"`
}

type ClickHouseConfig struct {
	URL          string `yaml:"url"`
	User         string `yaml:"user"`
	Password     string `yaml:"password"`
	PasswordFile string `yaml:"password_file"`
	Database     string `yaml:"database"`

	// Timeout is ClickHouse's max_execution_time for each query.
	Timeout time.Duration `yaml:"timeout"`

	// MaxMemory is ClickHouse's max_memory_usage for each query, in bytes.
	// 0 leaves the server's setting.
	MaxMemory int64 `yaml:"max_memory"`

	// CAFile is a PEM file of CA certificates to trust for an https URL,
	// in addition to the system's, e.g. for a self-signed certificate.
	CAFile string `yaml:"ca_file"`

	// InsecureSkipVerify turns off checking ClickHouse's TLS certificate.
	// The connection is still encrypted, but anyone able to intercept it
	// can read the password and the data. Prefer ca_file.
	InsecureSkipVerify bool `yaml:"insecure_skip_verify"`
}

type SMTPConfig struct {
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"`
	User         string `yaml:"user"`
	Password     string `yaml:"password"`
	PasswordFile string `yaml:"password_file"`
	From         string `yaml:"from"`

	// TLS is "starttls" (the default), "tls" (implicit TLS, usually port
	// 465) or "none".
	TLS string `yaml:"tls"`
}

type LimitsConfig struct {
	// PageRows is how many rows the search table loads at a time.
	PageRows int `yaml:"page_rows"`

	// SQLRows caps the rows a SQL query returns to the browser.
	SQLRows int `yaml:"sql_rows"`

	// ExportRows caps the rows in a CSV or XLSX export.
	ExportRows int `yaml:"export_rows"`
}

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	c := &Config{}
	if err := yaml.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	if err := c.setDefaults(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return c, nil
}

func (c *Config) setDefaults() error {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8090"
	}

	if c.PublicURL == "" {
		c.PublicURL = "http://" + c.Listen
	}

	c.PublicURL = strings.TrimRight(c.PublicURL, "/")
	if u, err := url.Parse(c.PublicURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("public_url %q is not an http(s) URL", c.PublicURL)
	}

	if c.DataDir == "" {
		c.DataDir = "."
	}

	if c.SessionDays <= 0 {
		c.SessionDays = 90
	}

	ch := &c.ClickHouse
	if ch.URL == "" {
		ch.URL = "http://127.0.0.1:8123"
	}

	if ch.User == "" {
		ch.User = "default"
	}

	if ch.PasswordFile != "" {
		pw, err := readSecret(ch.PasswordFile)
		if err != nil {
			return fmt.Errorf("clickhouse.password_file: %w", err)
		}

		ch.Password = pw
	}

	if ch.Database == "" {
		ch.Database = "ctlogs"
	}

	if !identRe.MatchString(ch.Database) {
		return fmt.Errorf("clickhouse.database %q is not a plain name", ch.Database)
	}

	if ch.Timeout <= 0 {
		ch.Timeout = 60 * time.Second
	}

	m := &c.SMTP
	if m.Port == 0 {
		m.Port = 587
		if m.TLS == "tls" {
			m.Port = 465
		}
	}

	switch m.TLS {
	case "":
		m.TLS = "starttls"
	case "starttls", "tls", "none":
	default:
		return fmt.Errorf("smtp.tls must be starttls, tls or none, not %q", m.TLS)
	}

	if m.PasswordFile != "" {
		pw, err := readSecret(m.PasswordFile)
		if err != nil {
			return fmt.Errorf("smtp.password_file: %w", err)
		}

		m.Password = pw
	}

	if m.Host != "" {
		if m.From == "" {
			return errors.New("smtp.from is required when smtp.host is set")
		}

		if _, err := mail.ParseAddress(m.From); err != nil {
			return fmt.Errorf("smtp.from: %w", err)
		}
	}

	l := &c.Limits
	if l.PageRows <= 0 {
		l.PageRows = 200
	}

	l.PageRows = min(l.PageRows, 5000)

	if l.SQLRows <= 0 {
		l.SQLRows = 50000
	}

	if l.ExportRows <= 0 {
		l.ExportRows = 1000000
	}

	c.Certs.setDefaults()

	return c.AI.setDefaults()
}

// secureCookie reports whether the site is served over https.
func (c *Config) secureCookie() bool {
	return strings.HasPrefix(c.PublicURL, "https://")
}

func readSecret(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	return strings.TrimRight(string(b), "\r\n"), nil
}
