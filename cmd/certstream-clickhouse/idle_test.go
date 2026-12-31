package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/d-Rickyy-b/certstream-server-go/internal/chcerts"
)

// wsServer starts a websocket server that pings every pingEvery (never, if
// zero) and otherwise stays silent.
func wsServer(t *testing.T, pingEvery time.Duration) string {
	t.Helper()

	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()

		go func() { // read so pongs are processed
			for {
				if _, _, err := c.ReadMessage(); err != nil {
					return
				}
			}
		}()

		if pingEvery == 0 {
			time.Sleep(5 * time.Second)
			return
		}

		for i := 0; i < 20; i++ {
			time.Sleep(pingEvery)
			if c.WriteControl(websocket.PingMessage, nil, time.Now().Add(time.Second)) != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)

	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

func TestIdleTimeout(t *testing.T) {
	old := idleTimeout
	idleTimeout = 300 * time.Millisecond
	t.Cleanup(func() { idleTimeout = old })

	rows := make(chan row, 1)

	// A silent server is given up on after idleTimeout.
	start := time.Now()
	err := readConnection(context.Background(), wsServer(t, 0), rows, chcerts.NewIgnoreRules(), nil)
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("silent server: err = %v, want a timeout", err)
	}

	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("silent server: gave up after %s", took)
	}

	// Pings keep the connection open past idleTimeout.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	err = readConnection(ctx, wsServer(t, 100*time.Millisecond), rows, chcerts.NewIgnoreRules(), nil)
	if ctx.Err() == nil {
		t.Fatalf("pinging server: connection ended early: %v", err)
	}
}
