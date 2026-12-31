package main

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/certificate-transparency-go/loglist3"
)

// logSpec is one static CT (tiled) log to read.
type logSpec struct {
	Name     string
	Operator string
	URL      string // monitoring prefix, as Google's log list gives it; stored as ct_log_url
	Key      crypto.PublicKey
	Source   string // where to read tiles from, if not URL (e.g. archive+file:///data/ct/log)
	State    string
	Interval string // the log's temporal interval (certificate expiry range)
}

// fetchLogList downloads Google's CT log list.
func fetchLogList(ctx context.Context, ua string) (*loglist3.LogList, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loglist3.LogListURL, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", ua)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", loglist3.LogListURL, resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}

	return loglist3.NewFromJSON(body)
}

// tiledLogs lists the static CT logs in a log list.
func tiledLogs(ll *loglist3.LogList) []logSpec {
	var out []logSpec

	for _, op := range ll.Operators {
		for _, tl := range op.TiledLogs {
			key, err := x509.ParsePKIXPublicKey(tl.Key)
			if err != nil {
				continue
			}

			s := logSpec{Name: tl.Description, Operator: op.Name, URL: tl.MonitoringURL, Key: key, State: statusName(tl.State.LogStatus())}
			if ti := tl.TemporalInterval; ti != nil {
				s.Interval = ti.StartInclusive.Format("2006-01-02") + " to " + ti.EndExclusive.Format("2006-01-02")
			}

			out = append(out, s)
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })

	return out
}

// statusName is a log list state as the list itself spells it.
func statusName(s loglist3.LogStatus) string {
	switch s {
	case loglist3.PendingLogStatus:
		return "pending"
	case loglist3.QualifiedLogStatus:
		return "qualified"
	case loglist3.UsableLogStatus:
		return "usable"
	case loglist3.ReadOnlyLogStatus:
		return "readonly"
	case loglist3.RetiredLogStatus:
		return "retired"
	case loglist3.RejectedLogStatus:
		return "rejected"
	default:
		return "unknown"
	}
}

// active reports whether a log can still be read: not retired or rejected.
func (s logSpec) active() bool {
	return s.State != "retired" && s.State != "rejected"
}

func normURL(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")

	return strings.TrimRight(s, "/")
}

// resolveLogs picks the logs named by -log: a monitoring URL, or a unique
// part of a log's name or URL in the log list. A log that is not in the
// list needs -key, and so does -source; both apply to a single -log.
func resolveLogs(args []string, all bool, keyB64, source string, known []logSpec) ([]logSpec, error) {
	if all {
		if len(args) > 0 {
			return nil, errors.New("give -log or -all-logs, not both")
		}

		var out []logSpec

		for _, s := range known {
			if s.active() {
				out = append(out, s)
			}
		}

		if len(out) == 0 {
			return nil, errors.New("the log list has no active tiled logs")
		}

		return out, nil
	}

	if len(args) == 0 {
		return nil, errors.New("name the logs to read with -log (see -list), or use -all-logs")
	}

	if (keyB64 != "" || source != "") && len(args) != 1 {
		return nil, errors.New("-key and -source apply to a single -log")
	}

	var key crypto.PublicKey

	if keyB64 != "" {
		der, err := base64.StdEncoding.DecodeString(keyB64)
		if err != nil {
			return nil, fmt.Errorf("-key: %w", err)
		}

		if key, err = x509.ParsePKIXPublicKey(der); err != nil {
			return nil, fmt.Errorf("-key: %w", err)
		}
	}

	var out []logSpec

	for _, a := range args {
		s, err := matchLog(a, known)

		switch {
		case err == nil:
		case key != nil && strings.Contains(a, "://"):
			s = logSpec{Name: strings.TrimRight(a, "/"), URL: a}
		default:
			return nil, err
		}

		if key != nil {
			s.Key = key
		}

		s.Source = source
		out = append(out, s)
	}

	return out, nil
}

func matchLog(arg string, known []logSpec) (logSpec, error) {
	want := normURL(arg)

	for _, s := range known {
		if normURL(s.URL) == want {
			return s, nil
		}
	}

	var hits []logSpec

	low := strings.ToLower(arg)

	for _, s := range known {
		if strings.Contains(strings.ToLower(s.Name), low) || strings.Contains(normURL(s.URL), want) {
			hits = append(hits, s)
		}
	}

	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		return logSpec{}, fmt.Errorf("no tiled log in the log list matches %q (see -list); for a log that is not listed, give its monitoring URL and -key", arg)
	default:
		names := make([]string, len(hits))
		for i, h := range hits {
			names[i] = h.Name
		}

		return logSpec{}, fmt.Errorf("%q matches several logs: %s", arg, strings.Join(names, "; "))
	}
}
