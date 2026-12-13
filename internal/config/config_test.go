package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"runtime"
	"testing"
)

func validBase() *Config {
	var c Config
	c.Webserver.ListenAddr = "127.0.0.1"
	c.Webserver.ListenPort = 8080
	c.Webserver.FullURL = "/full-stream"
	c.Webserver.LiteURL = "/"
	c.Webserver.DomainsOnlyURL = "/domains-only"

	return &c
}

// TestUIListenerDefaultsToWebsocketInterface checks that only the port normally
// needs setting when splitting the web UI onto its own listener.
func TestUIListenerDefaultsToWebsocketInterface(t *testing.T) {
	c := validBase()
	c.Webserver.UI.Enabled = true
	c.Webserver.UI.ListenPort = 8081

	if !validateConfig(c) {
		t.Fatal("config rejected")
	}

	if got := c.Webserver.UI.ListenAddr; got != "127.0.0.1" {
		t.Errorf("UI listen addr = %q, want it inherited from the websocket listener", got)
	}
	if !c.Webserver.UI.Enabled {
		t.Error("UI listener was disabled unexpectedly")
	}
}

// TestUIListenerOnSameAddressIsFoldedBack guards the misconfiguration where the
// UI is pointed at the port already serving websockets. Starting a second
// listener there would fail to bind, so validation collapses it back onto one.
func TestUIListenerOnSameAddressIsFoldedBack(t *testing.T) {
	c := validBase()
	c.Webserver.UI.Enabled = true
	c.Webserver.UI.ListenAddr = "127.0.0.1"
	c.Webserver.UI.ListenPort = 8080

	if !validateConfig(c) {
		t.Fatal("config rejected")
	}

	if c.Webserver.UI.Enabled {
		t.Error("UI listener sharing the websocket address should have been folded back onto one listener")
	}
}

// A different interface on the same port number is a genuine second listener.
func TestUIListenerOnDifferentInterfaceIsKept(t *testing.T) {
	c := validBase()
	c.Webserver.UI.Enabled = true
	c.Webserver.UI.ListenAddr = "127.0.0.2"
	c.Webserver.UI.ListenPort = 8080

	if !validateConfig(c) {
		t.Fatal("config rejected")
	}

	if !c.Webserver.UI.Enabled {
		t.Error("UI listener on a different interface should have been kept")
	}
}

func TestUIListenerDisabledByDefault(t *testing.T) {
	c := validBase()

	if !validateConfig(c) {
		t.Fatal("config rejected")
	}

	if c.Webserver.UI.Enabled {
		t.Error("UI listener must stay off unless explicitly enabled")
	}
}

// TestDefaultNumWorkersScalesWithCores pins the default that replaced a
// hardcoded 1: parsing parallelism is per log, so a single value of 1 left a
// backlogged log unable to use more than one core.
func TestDefaultNumWorkersScalesWithCores(t *testing.T) {
	got := defaultNumWorkers()

	cores := runtime.GOMAXPROCS(0)
	want := cores

	if want > 4 {
		want = 4
	}

	if want < 1 {
		want = 1
	}

	if got != want {
		t.Errorf("defaultNumWorkers() = %d, want %d (GOMAXPROCS=%d, capped at 4)", got, want, cores)
	}

	if got < 1 {
		t.Errorf("defaultNumWorkers() = %d, must be at least 1", got)
	}

	if got > 4 {
		t.Errorf("defaultNumWorkers() = %d, must be capped at 4", got)
	}
}

// A config with only a general section (as in an example that shows just the
// settings it is about) used to stop the server with "Webhook listen IP is
// not a valid IP:". Missing webserver settings now take their defaults.
func TestMissingWebserverSectionTakesDefaults(t *testing.T) {
	c, err := parseConfigFromBytes([]byte(`
general:
  disable_default_logs: true
  additional_logs:
    - url: https://ct.googleapis.com/logs/us1/argon2027h1/
      operator: "Google"
      description: "Google 'Argon2027h1' log"
`))
	if err != nil {
		t.Fatal(err)
	}

	if !validateConfig(c) {
		t.Fatal("config rejected")
	}

	w := c.Webserver
	if w.ListenAddr != "0.0.0.0" || w.ListenPort != 8080 || w.FullURL != "/full-stream" || w.LiteURL != "/" || w.DomainsOnlyURL != "/domains-only" {
		t.Errorf("webserver defaults = %+v", w)
	}
}

// A missing domains_only_url used to be "defaulted" into full_url instead,
// moving the full stream to /domains-only.
func TestMissingDomainsOnlyURLKeepsFullURL(t *testing.T) {
	c := validBase()
	c.Webserver.FullURL = "/full"
	c.Webserver.LiteURL = "/lite"
	c.Webserver.DomainsOnlyURL = ""

	if !validateConfig(c) {
		t.Fatal("config rejected")
	}

	if c.Webserver.FullURL != "/full" || c.Webserver.LiteURL != "/lite" || c.Webserver.DomainsOnlyURL != "/domains-only" {
		t.Errorf("paths = %q, %q, %q", c.Webserver.FullURL, c.Webserver.LiteURL, c.Webserver.DomainsOnlyURL)
	}
}

func TestInvalidPathsFallBackToDefaults(t *testing.T) {
	c := validBase()
	c.Webserver.LiteURL = "no-slash"

	if !validateConfig(c) {
		t.Fatal("config rejected")
	}

	if c.Webserver.LiteURL != "/" {
		t.Errorf("lite_url = %q, want the default /", c.Webserver.LiteURL)
	}
}

func TestPrometheusDefaultsToWebserverListener(t *testing.T) {
	c := validBase()
	c.Prometheus.Enabled = true

	if !validateConfig(c) {
		t.Fatal("config rejected")
	}

	if c.Prometheus.ListenAddr != "127.0.0.1" || c.Prometheus.ListenPort != 8080 {
		t.Errorf("prometheus listener = %s:%d", c.Prometheus.ListenAddr, c.Prometheus.ListenPort)
	}
}

// A section indented under the wrong parent is ignored by YAML; it is now
// reported, with its line, instead of silently left out.
func TestUnknownSettingsAreReported(t *testing.T) {
	got := unknownSettings([]byte(`general:
  disable_default_logs: true
  webserver:
    listen_addr: "0.0.0.0"
prometheus:
  enabeld: true
`))

	want := []string{
		`config line 3: unknown setting "webserver" is ignored; check its spelling and indentation`,
		`config line 6: unknown setting "enabeld" is ignored; check its spelling and indentation`,
	}

	if len(got) != len(want) {
		t.Fatalf("got %q, want %q", got, want)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Errorf("warning %d = %q, want %q", i, got[i], want[i])
		}
	}

	if w := unknownSettings([]byte("general:\n  disable_default_logs: true\n")); len(w) != 0 {
		t.Errorf("valid config gave warnings: %q", w)
	}
}

// A static CT log in additional_logs needs monitoring_url and a valid key;
// url is optional for it.
func TestAdditionalTiledLogValidation(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	key := base64.StdEncoding.EncodeToString(der)

	c := validBase()
	c.General.DisableDefaultLogs = true
	c.General.AdditionalLogs = []LogConfig{
		{Operator: "A", MonitoringURL: "https://mon.example.com/2027h1/", Key: key}, // kept
		{Operator: "A", MonitoringURL: "https://mon.example.com/2027h2/"},           // no key
		{Operator: "A", MonitoringURL: "https://mon.example.com/2028h1/", Key: "x"}, // not base64
		{Operator: "A", MonitoringURL: "not a url", Key: key},                       // bad URL
		{Operator: "A", URL: "https://ct.example.com/rfc6962/"},                     // RFC 6962, kept
	}

	if !validateConfig(c) {
		t.Fatal("config rejected")
	}

	got := c.General.AdditionalLogs
	if len(got) != 2 || !got[0].IsTiled() || got[0].MonitoringURL != "https://mon.example.com/2027h1/" || got[1].IsTiled() {
		t.Fatalf("kept %+v", got)
	}

	if der, err := got[0].PublicKey(); err != nil || len(der) == 0 {
		t.Errorf("PublicKey() = %d bytes, %v", len(der), err)
	}
}
