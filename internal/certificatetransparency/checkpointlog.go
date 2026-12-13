package certificatetransparency

import (
	"context"
	"log"
	"log/slog"
	"strings"
	"time"
)

// checkpointTimeout bounds how long --create-index-file waits for one tiled
// log's checkpoint before moving on to the next log.
var checkpointTimeout = 60 * time.Second

// checkpointRetryLogger returns a logger for the static CT client that
// reports its retries of a log's checkpoint request.
//
// The client retries a request that fails to connect, times out, or is
// answered 429 or 5xx, up to five times, pausing 1, 5, 25 and 125 seconds (or
// as long as the log's Retry-After asks) in between. Without a logger it does
// so silently, so a log that cannot be reached looked like a fetch that took
// minutes for no reason. Retries of data and hash tiles are left out: a busy
// log can produce many, and they are already counted on /log-status.
func checkpointRetryLogger(monitoringURL string) *slog.Logger {
	return slog.New(checkpointRetryHandler{url: monitoringURL})
}

type checkpointRetryHandler struct{ url string }

func (h checkpointRetryHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h checkpointRetryHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Message != "retrying GET request" {
		return nil
	}

	var path, pause, errs, retry string

	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "path":
			path = a.Value.String()
		case "pause":
			pause = a.Value.String()
		case "errs":
			errs = a.Value.String()
		case "retry":
			retry = a.Value.String()
		}

		return true
	})

	if path != "checkpoint" {
		return nil
	}

	// errs accumulates every failure so far, one per line; the latest is
	// the one to report.
	if i := strings.LastIndexByte(errs, '\n'); i >= 0 {
		errs = errs[i+1:]
	}

	log.Printf("Checkpoint request for tiled log '%s' failed (%s); retry %s of 4 in %s\n", h.url, errs, retry, pause)

	return nil
}

func (h checkpointRetryHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h checkpointRetryHandler) WithGroup(string) slog.Handler      { return h }
