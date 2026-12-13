package config

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	AppConfig Config
	Version   = "1.9.7"
)

type ServerConfig struct {
	ListenAddr  string   `yaml:"listen_addr"`
	ListenPort  int      `yaml:"listen_port"`
	CertPath    string   `yaml:"cert_path"`
	CertKeyPath string   `yaml:"cert_key_path"`
	RealIP      bool     `yaml:"real_ip"`
	Whitelist   []string `yaml:"whitelist"`
}

// LogConfig is a log listed in general.additional_logs.
//
// An RFC 6962 log needs only URL. A static CT (tiled) log is given by
// MonitoringURL and Key instead; URL, its submission URL, is optional and
// unused. Both come from the log's entry in the log list (submission_url,
// monitoring_url and key).
type LogConfig struct {
	Operator    string `yaml:"operator"`
	URL         string `yaml:"url"`
	Description string `yaml:"description"`

	// MonitoringURL marks a static CT log: the prefix its checkpoint and
	// tiles are read from.
	MonitoringURL string `yaml:"monitoring_url"`
	// Key is the static CT log's public key, base64 DER as in the log list.
	// It verifies the log's signed checkpoints.
	Key string `yaml:"key"`
}

// IsTiled reports whether the entry is a static CT (tiled) log.
func (l LogConfig) IsTiled() bool { return l.MonitoringURL != "" }

// PublicKey decodes Key.
func (l LogConfig) PublicKey() ([]byte, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(l.Key))
	if err != nil {
		return nil, fmt.Errorf("key is not base64: %w", err)
	}

	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return nil, fmt.Errorf("key is not a public key: %w", err)
	}

	return der, nil
}

type BufferSizes struct {
	Websocket        int `yaml:"websocket"`
	CTLog            int `yaml:"ctlog"`
	BroadcastManager int `yaml:"broadcastmanager"`
	CertChan         int `yaml:"certchan"`
}

type ScannerOptions struct {
	// BatchSize is the number of entries fetched per HTTP request for regular (RFC 6962) logs.
	// CT log operators allow up to 1000; higher values mean fewer round-trips during catch-up.
	BatchSize int `yaml:"batch_size"`
	// ParallelFetch is the number of concurrent HTTP fetch requests per regular log.
	// Values above 3 risk rate-limiting from log operators.
	ParallelFetch int `yaml:"parallel_fetch"`
	// NumWorkers is the number of certificate-parsing goroutines per log, for
	// both regular (RFC 6962) and tiled (static-CT) logs.
	NumWorkers int `yaml:"num_workers"`
	// FastParser parses certificates with the standard library first, falling
	// back to certificate-transparency-go when it refuses one. Defaults to true;
	// set false to parse everything with ct-go as before.
	FastParser *bool `yaml:"fast_parser"`
	// HTTPCompression asks CT logs for gzip-compressed responses. Defaults to
	// true. Setting false saves the CPU spent decompressing - about 17% in one
	// production profile, almost all of it RFC 6962 get-entries responses - at
	// the cost of several times the bandwidth on those logs: certificate chains
	// repeat in every entry, so responses compress very well (9.6x measured on
	// a synthetic 1000-entry response).
	HTTPCompression *bool `yaml:"http_compression"`
	// TiledBatchSize is obsolete and ignored. It once capped the entries a tiled
	// log processed per poll; once batches were drained back-to-back it bounded
	// nothing, and cutting torchwood's tile iterator short made it re-download
	// each 50-tile window about 20 times. Kept so existing configs still load.
	TiledBatchSize int `yaml:"tiled_batch_size"`
}

// ProxyConfig points at a certstream-proxy instance used as an alternative
// egress address for fetching from CT logs.
type ProxyConfig struct {
	// Name labels the proxy in logs and on the status pages. Defaults to its host.
	Name string `yaml:"name"`
	// URL is the proxy endpoint, e.g. "https://198.51.100.7:8443".
	URL string `yaml:"url"`
	// Token is the shared secret the proxy requires.
	Token string `yaml:"token"`
}

// LogControlOptions configures operator control of ingestion from the UI.
type LogControlOptions struct {
	// AllowedIPs are the client addresses (IPs or CIDRs) permitted to pause,
	// stop, resume or catch up a log. Empty disables the controls entirely:
	// they change what the server ingests, so they are never open by default.
	// Behind a reverse proxy, set real_ip on the listener serving the UI so
	// the client's address is seen rather than the proxy's.
	AllowedIPs []string `yaml:"allowed_ips"`
	// StateFile persists which logs are stopped, so they stay stopped across
	// restarts. Paused logs are not persisted.
	StateFile string `yaml:"state_file"`
}

type DashboardOptions struct {
	// Enabled turns the /dashboard endpoint and its background sampler on.
	Enabled bool `yaml:"enabled"`
	// DBPath is the SQLite file used to persist samples across restarts.
	DBPath string `yaml:"db_path"`
	// SampleInterval is how often (in seconds) log state is snapshotted.
	SampleInterval int `yaml:"sample_interval"`
	// RetentionDays is how long samples are kept before being pruned.
	RetentionDays int `yaml:"retention_days"`
}

type Config struct {
	Webserver struct {
		ServerConfig       `yaml:",inline"`
		FullURL            string `yaml:"full_url"`
		LiteURL            string `yaml:"lite_url"`
		DomainsOnlyURL     string `yaml:"domains_only_url"`
		CompressionEnabled bool   `yaml:"compression_enabled"`
		// UI optionally moves the HTML dashboards onto their own listener, so a
		// proxy can treat them as an ordinary HTTP backend separate from the
		// long-lived websocket connections.
		UI struct {
			ServerConfig `yaml:",inline"`
			Enabled      bool `yaml:"enabled"`
		} `yaml:"ui"`
	}
	Prometheus struct {
		ServerConfig        `yaml:",inline"`
		Enabled             bool   `yaml:"enabled"`
		MetricsURL          string `yaml:"metrics_url"`
		ExposeSystemMetrics bool   `yaml:"expose_system_metrics"`
	}
	General struct {
		// DisableDefaultLogs indicates whether the default logs used in Google Chrome and provided by Google should be disabled.
		DisableDefaultLogs bool `yaml:"disable_default_logs"`
		// AdditionalLogs contains additional logs provided by the user that can be used in addition to the default logs.
		AdditionalLogs []LogConfig      `yaml:"additional_logs"`
		BufferSizes    BufferSizes      `yaml:"buffer_sizes"`
		Scanner        ScannerOptions   `yaml:"scanner"`
		Dashboard      DashboardOptions `yaml:"dashboard"`
		// Proxies spread CT fetching across additional egress addresses.
		Proxies []ProxyConfig `yaml:"proxies"`
		// Pprof exposes Go's profiling endpoints under /debug/pprof on the web UI
		// listener. Off by default: the profiles reveal internals and capturing one
		// briefly costs CPU, so restrict the listener before enabling it.
		Pprof bool `yaml:"pprof"`
		// LogControls governs the pause, stop, resume and catch-up actions on
		// the log-status page.
		LogControls LogControlOptions `yaml:"log_controls"`
		DropOldLogs *bool             `yaml:"drop_old_logs"`
		Recovery    struct {
			Enabled     bool   `yaml:"enabled"`
			StartAtHead bool   `yaml:"start_at_head"`
			CTIndexFile string `yaml:"ct_index_file"`
		} `yaml:"recovery"`
	}
}

// ReadConfig reads the config file and returns a filled Config struct.
func ReadConfig(configPath string) (Config, error) {
	log.Printf("Reading config file '%s'...\n", configPath)

	conf, parseErr := parseConfigFromFile(configPath)
	if parseErr != nil {
		log.Fatalln("Error while parsing yaml file:", parseErr)
	}

	if !validateConfig(conf) {
		log.Fatalln("Invalid config")
	}
	AppConfig = *conf

	return *conf, nil
}

// parseConfigFromFile reads the config file as bytes and passes it to parseConfigFromBytes.
// It returns a filled Config struct.
func parseConfigFromFile(configFile string) (*Config, error) {
	if configFile == "" {
		configFile = "config.yml"
	}

	// Check if the file exists
	absPath, err := filepath.Abs(configFile)
	if err != nil {
		log.Printf("Couldn't convert to absolute path: '%s'\n", configFile)
		return &Config{}, err
	}

	if _, statErr := os.Stat(absPath); os.IsNotExist(statErr) {
		log.Printf("Config file '%s' does not exist\n", absPath)
		ext := filepath.Ext(absPath)
		absPath = strings.TrimSuffix(absPath, ext)

		switch ext {
		case ".yaml":
			absPath += ".yml"
		case ".yml":
			absPath += ".yaml"
		default:
			log.Printf("Config file '%s' does not have a valid extension\n", configFile)
			return &Config{}, statErr
		}

		if _, secondStatErr := os.Stat(absPath); os.IsNotExist(secondStatErr) {
			log.Printf("Config file '%s' does not exist\n", absPath)
			return &Config{}, secondStatErr
		}
	}
	log.Printf("File '%s' exists\n", absPath)

	yamlFileContent, readErr := os.ReadFile(absPath)
	if readErr != nil {
		return &Config{}, readErr
	}

	conf, parseErr := parseConfigFromBytes(yamlFileContent)
	if parseErr != nil {
		return &Config{}, parseErr
	}

	return conf, nil
}

// parseConfigFromBytes parses the config bytes and returns a filled Config struct.
// Settings the server does not know are ignored, with a warning for each.
func parseConfigFromBytes(data []byte) (*Config, error) {
	var config Config

	err := yaml.Unmarshal(data, &config)
	if err != nil {
		return &config, err
	}

	for _, w := range unknownSettings(data) {
		log.Println(w)
	}

	return &config, nil
}

var unknownFieldRe = regexp.MustCompile(`^line (\d+): field (\S+) not found in type`)

// unknownSettings returns a warning for each setting in data that the
// server does not know. Such a setting is ignored, which usually means it is
// misspelt or indented under the wrong section; a whole section in the wrong
// place would otherwise go unnoticed until its settings were found missing.
func unknownSettings(data []byte) []string {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var strict Config

	var te *yaml.TypeError
	if err := dec.Decode(&strict); !errors.As(err, &te) {
		return nil
	}

	var out []string

	for _, e := range te.Errors {
		if m := unknownFieldRe.FindStringSubmatch(e); m != nil {
			out = append(out, fmt.Sprintf("config line %s: unknown setting %q is ignored; check its spelling and indentation", m[1], m[2]))
		}
	}

	return out
}

// validateConfig validates the config values and sets defaults for missing values.
// defaultNumWorkers returns the per-log parsing parallelism to use when none is
// configured: one per schedulable core, capped at 4.
func defaultNumWorkers() int {
	const maxDefault = 4

	n := runtime.GOMAXPROCS(0)
	if n > maxDefault {
		n = maxDefault
	}

	if n < 1 {
		n = 1
	}

	return n
}

func validateConfig(config *Config) bool {
	// Still matches invalid IP addresses but good enough for detecting completely wrong formats
	// A path such as /full-stream, or / alone.
	URLPathRegex := regexp.MustCompile(`^/([a-zA-Z0-9\-._]+(/[a-zA-Z0-9\-._]+)*)?$`)
	URLRegex := regexp.MustCompile(`^https?://[a-zA-Z0-9\-._]+(:[0-9]+)?(/[a-zA-Z0-9\-._]+)*/?$`)

	// Check webserver config. A setting left out takes its default from
	// config.sample.yaml, so a config without a webserver section still
	// starts; a setting given but invalid stops the server.
	if config.Webserver.ListenAddr == "" {
		log.Println("webserver.listen_addr is not set; listening on all interfaces (0.0.0.0)")
		config.Webserver.ListenAddr = "0.0.0.0"
	} else if net.ParseIP(config.Webserver.ListenAddr) == nil {
		log.Fatalf("webserver.listen_addr %q is not an IP address; use one such as 0.0.0.0, 127.0.0.1 or ::\n", config.Webserver.ListenAddr)
		return false
	}

	if config.Webserver.ListenPort == 0 {
		log.Println("webserver.listen_port is not set; using 8080")
		config.Webserver.ListenPort = 8080
	}

	for _, p := range []struct {
		name  string
		value *string
		def   string
	}{
		{"full_url", &config.Webserver.FullURL, "/full-stream"},
		{"lite_url", &config.Webserver.LiteURL, "/"},
		{"domains_only_url", &config.Webserver.DomainsOnlyURL, "/domains-only"},
	} {
		switch {
		case *p.value == "":
			log.Printf("webserver.%s is not set; using %q\n", p.name, p.def)
			*p.value = p.def
		case !URLPathRegex.MatchString(*p.value):
			log.Printf("webserver.%s %q is not a path such as /full-stream; using %q\n", p.name, *p.value, p.def)
			*p.value = p.def
		}
	}

	if config.Webserver.FullURL == config.Webserver.LiteURL ||
		config.Webserver.FullURL == config.Webserver.DomainsOnlyURL ||
		config.Webserver.LiteURL == config.Webserver.DomainsOnlyURL {
		log.Fatalf("webserver.full_url (%q), lite_url (%q) and domains_only_url (%q) must all be different\n",
			config.Webserver.FullURL, config.Webserver.LiteURL, config.Webserver.DomainsOnlyURL)
		return false
	}

	var validProxies []ProxyConfig
	for _, p := range config.General.Proxies {
		if p.URL == "" {
			log.Println("Ignoring proxy entry with no url")
			continue
		}
		if p.Token == "" {
			log.Printf("Ignoring proxy %q: a token is required\n", p.URL)
			continue
		}
		validProxies = append(validProxies, p)
	}
	config.General.Proxies = validProxies

	if config.Webserver.UI.Enabled {
		// Default to the same interface as the websocket listener; only the port
		// normally differs.
		if config.Webserver.UI.ListenAddr == "" {
			config.Webserver.UI.ListenAddr = config.Webserver.ListenAddr
		}

		if net.ParseIP(config.Webserver.UI.ListenAddr) == nil {
			log.Fatalln("Web UI listen IP is not a valid IP: ", config.Webserver.UI.ListenAddr)
			return false
		}

		if config.Webserver.UI.ListenPort == 0 {
			log.Fatalln("Web UI is enabled but webserver.ui.listen_port is not set")
			return false
		}

		if config.Webserver.UI.ListenPort == config.Webserver.ListenPort &&
			config.Webserver.UI.ListenAddr == config.Webserver.ListenAddr {
			log.Println("Web UI listener matches the websocket listener; serving the dashboards on the existing port")
			config.Webserver.UI.Enabled = false
		}

		for _, ip := range config.Webserver.UI.Whitelist {
			if net.ParseIP(ip) == nil {
				if _, _, err := net.ParseCIDR(ip); err != nil {
					log.Fatalln("Invalid IP in webserver.ui whitelist: ", ip)
					return false
				}
			}
		}
	}

	if config.Prometheus.Enabled {
		// Left out, metrics are served on the websocket listener.
		if config.Prometheus.ListenAddr == "" {
			log.Printf("prometheus.listen_addr is not set; using webserver.listen_addr (%s)\n", config.Webserver.ListenAddr)
			config.Prometheus.ListenAddr = config.Webserver.ListenAddr
		} else if net.ParseIP(config.Prometheus.ListenAddr) == nil {
			log.Fatalf("prometheus.listen_addr %q is not an IP address; use one such as 0.0.0.0, 127.0.0.1 or ::\n", config.Prometheus.ListenAddr)
			return false
		}

		if config.Prometheus.ListenPort == 0 {
			log.Printf("prometheus.listen_port is not set; using webserver.listen_port (%d)\n", config.Webserver.ListenPort)
			config.Prometheus.ListenPort = config.Webserver.ListenPort
		}

		if config.Prometheus.Whitelist == nil {
			config.Prometheus.Whitelist = []string{}
		}

		// Check if IPs in whitelist match pattern
		for _, ip := range config.Prometheus.Whitelist {
			if net.ParseIP(ip) == nil {
				// Provided entry is not an IP, check if it's a CIDR range
				_, _, err := net.ParseCIDR(ip)
				if err != nil {
					log.Fatalln("Invalid IP in metrics whitelist: ", ip)
					return false
				}
			}
		}
	}

	var validLogs []LogConfig
	if len(config.General.AdditionalLogs) > 0 {
		for _, ctLog := range config.General.AdditionalLogs {
			if ctLog.IsTiled() {
				if !URLRegex.MatchString(ctLog.MonitoringURL) {
					log.Printf("Ignoring additional tiled log: invalid monitoring_url %q\n", ctLog.MonitoringURL)
					continue
				}

				if ctLog.Key == "" {
					log.Printf("Ignoring additional tiled log %q: no key (copy the log's \"key\" from the log list)\n", ctLog.MonitoringURL)
					continue
				}

				if _, err := ctLog.PublicKey(); err != nil {
					log.Printf("Ignoring additional tiled log %q: %v\n", ctLog.MonitoringURL, err)
					continue
				}

				validLogs = append(validLogs, ctLog)

				continue
			}

			if !URLRegex.MatchString(ctLog.URL) {
				log.Println("Ignoring invalid additional log URL: ", ctLog.URL)
				continue
			}

			validLogs = append(validLogs, ctLog)
		}

		if len(validLogs) == 0 && config.General.DisableDefaultLogs {
			log.Fatalln("Default logs are disabled, and none of the additional logs is valid. Please fix them, or enable default logs.")
		}
	} else if len(config.General.AdditionalLogs) == 0 && config.General.DisableDefaultLogs {
		log.Fatalln("Default logs are disabled, but no additional logs are configured. Please add at least one log to the config or enable default logs.")
	}

	config.General.AdditionalLogs = validLogs

	if config.General.BufferSizes.Websocket <= 0 {
		config.General.BufferSizes.Websocket = 300
	}

	if config.General.BufferSizes.CTLog <= 0 {
		config.General.BufferSizes.CTLog = 1000
	}

	if config.General.BufferSizes.BroadcastManager <= 0 {
		config.General.BufferSizes.BroadcastManager = 10000
	}

	if config.General.BufferSizes.CertChan <= 0 {
		config.General.BufferSizes.CertChan = 2000
	}

	// 1000 is the maximum RFC 6962 get-entries range that operators accept, and
	// it is certificate-transparency-go's own default. A log returns fewer
	// entries than asked for whenever it wants to (section 4.6) and the fetcher
	// re-requests the remainder, so asking for less than the operator would
	// honour simply spends more requests for the same entries - and the limit
	// operators enforce is on requests. The previous default of 256 cost up to
	// four times the request budget on logs that serve full batches.
	if config.General.Scanner.BatchSize <= 0 {
		config.General.Scanner.BatchSize = 1000
	}

	if config.General.Scanner.ParallelFetch <= 0 {
		config.General.Scanner.ParallelFetch = 1
	}

	// num_workers is per log, and it is the only parallelism that applies to
	// parsing: the scanner runs this many matcher goroutines per log, all
	// consuming one shared channel. With the previous default of 1, a single
	// backlogged log could only ever use one core - the common case where the
	// process sits at 100% of one core while the rest of the machine idles.
	//
	// Unlike parallel_fetch this costs the operator nothing: it issues no extra
	// requests and so cannot attract rate limiting. Scaled to the cores Go is
	// actually scheduling for, and capped because the value is per log and idle
	// workers, while cheap, are not free.
	if config.General.Scanner.NumWorkers <= 0 {
		config.General.Scanner.NumWorkers = defaultNumWorkers()
	}

	for _, entry := range config.General.LogControls.AllowedIPs {
		if net.ParseIP(entry) == nil {
			if _, _, err := net.ParseCIDR(entry); err != nil {
				log.Fatalln("Invalid IP or CIDR in general.log_controls.allowed_ips: ", entry)
				return false
			}
		}
	}

	if config.General.LogControls.StateFile == "" {
		config.General.LogControls.StateFile = "./log_controls.json"
	}

	if config.General.Scanner.FastParser == nil {
		fastParser := true
		config.General.Scanner.FastParser = &fastParser
	}

	if config.General.Scanner.HTTPCompression == nil {
		httpCompression := true
		config.General.Scanner.HTTPCompression = &httpCompression
	}

	if config.General.Scanner.TiledBatchSize <= 0 {
		config.General.Scanner.TiledBatchSize = 500
	}

	if config.General.Dashboard.Enabled {
		if config.General.Dashboard.DBPath == "" {
			log.Println("Dashboard enabled but no db_path specified. Defaulting to ./dashboard.db")
			config.General.Dashboard.DBPath = "./dashboard.db"
		}

		if config.General.Dashboard.SampleInterval <= 0 {
			config.General.Dashboard.SampleInterval = 60
		}

		if config.General.Dashboard.RetentionDays <= 0 {
			config.General.Dashboard.RetentionDays = 7
		}
	}

	// If the cleanup flag is not set, default to true
	if config.General.DropOldLogs == nil {
		log.Println("drop_old_logs is not set, defaulting to true")
		defaultCleanup := true
		config.General.DropOldLogs = &defaultCleanup
	}

	if config.General.Recovery.StartAtHead && !config.General.Recovery.Enabled {
		log.Println("start_at_head requires recovery to be enabled. Enabling recovery.")
		config.General.Recovery.Enabled = true
	}

	if config.General.Recovery.Enabled && config.General.Recovery.CTIndexFile == "" {
		log.Println("Recovery enabled but no index file specified. Defaulting to ./ct_index.json")
		config.General.Recovery.CTIndexFile = "./ct_index.json"
	}

	return true
}
