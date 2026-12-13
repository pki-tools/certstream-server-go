package certificatetransparency

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A refused request is logged with the start of the body, which says who
// refused it and why, and the caller still gets the whole body.
func TestAccessDeniedLoggedWithBody(t *testing.T) {
	body := `<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>AccessDenied</Code><Message>Access denied.</Message></Error>` + strings.Repeat(" ", 1000) + "END"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	var buf bytes.Buffer

	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	logURL := srv.URL + "/log/"
	hc := NewRateLimitedClient(logURL, "test log", 5*time.Second)

	for i := 0; i < 2; i++ {
		resp, err := hc.Get(srv.URL + "/log/checkpoint")
		if err != nil {
			t.Fatal(err)
		}

		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden || string(got) != body {
			t.Fatalf("request %d: status %d, body intact %v", i, resp.StatusCode, string(got) == body)
		}
	}

	out := buf.String()
	if !strings.Contains(out, "HTTP 403 for "+srv.URL+"/log/checkpoint (directly)") ||
		!strings.Contains(out, "<Code>AccessDenied</Code>") {
		t.Errorf("refusal not logged with its body; log was:\n%s", out)
	}

	if n := strings.Count(out, "Request refused"); n != 1 {
		t.Errorf("logged %d times, want once per interval", n)
	}
}
