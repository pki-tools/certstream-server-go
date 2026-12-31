package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/certificate-transparency-go/loglist3"
)

func spec(t *testing.T, l *testLog, url string) logSpec {
	t.Helper()

	return logSpec{Name: "test", URL: url, Key: &l.key.PublicKey}
}

func TestIndexAtTime(t *testing.T) {
	tl := newTestLog(t, 1000) // four tiles, the last partial
	srv := httptest.NewServer(tl)
	defer srv.Close()

	rc := testConfig(t, "", (&fakeCH{}).insert, 0)

	client, err := newClient(spec(t, tl, srv.URL), rc)
	if err != nil {
		t.Fatal(err)
	}

	r := newTileReader(client.TileReader(), tl.tree.N)

	for _, c := range []struct {
		at   time.Duration
		want int64
	}{
		{-time.Hour, 0},
		{0, 0},
		{300 * time.Second, 300},
		{300*time.Second + time.Millisecond, 301},
		{767 * time.Second, 767}, // the last tile's first entry
		{999 * time.Second, 999},
		{1000 * time.Second, 1000},
		{time.Hour, 1000},
	} {
		got, err := r.indexAtTime(context.Background(), base.Add(c.at))
		if err != nil {
			t.Fatal(err)
		}

		if got != c.want {
			t.Errorf("indexAtTime(base%+v) = %d, want %d", c.at, got, c.want)
		}
	}

	if r.reads > 4 {
		t.Errorf("read %d tiles for a four-tile log", r.reads)
	}
}

// The period 100s–700s holds entries 100–699: 150 groups of a
// precertificate, its certificate and two other certificates, so 450 rows
// once the duplicate filter drops each precertificate's certificate.
const wantRows = 450

func TestLoadPeriodAndResume(t *testing.T) {
	tl := newTestLog(t, 1000)
	srv := httptest.NewServer(tl)
	defer srv.Close()

	statePath := filepath.Join(t.TempDir(), "state.json")
	ch := &fakeCH{}

	rc := testConfig(t, statePath, ch.insert, 10000)
	rc.from, rc.to, rc.rangeKey = base.Add(100*time.Second), base.Add(700*time.Second), "period"

	l, err := run(t, rc, spec(t, tl, srv.URL))
	if err != nil {
		t.Fatal(err)
	}

	if l.start != 40 || l.end != 760 {
		t.Errorf("range %d–%d, want 40–760 (the period widened by a minute)", l.start, l.end)
	}

	if ch.rows != wantRows || rc.c.inserted.Load() != wantRows {
		t.Errorf("inserted %d rows, want %d", ch.rows, wantRows)
	}

	if rc.c.outOfPeriod.Load() != 120 || rc.c.duplicates.Load() != 150 || rc.c.parseErrors.Load() != 0 {
		t.Errorf("out of period %d (want 120), duplicates %d (want 150), parse errors %d",
			rc.c.outOfPeriod.Load(), rc.c.duplicates.Load(), rc.c.parseErrors.Load())
	}

	saved, _ := loadState(statePath)
	if ls := saved.Logs[srv.URL+" period"]; ls == nil || ls.Next != 760 || !ls.Done {
		t.Fatalf("saved progress: %+v", ls)
	}

	// The same command again loads nothing.
	ch2 := &fakeCH{}
	rc2 := testConfig(t, statePath, ch2.insert, 10000)
	rc2.from, rc2.to, rc2.rangeKey = rc.from, rc.to, "period"

	if _, err := run(t, rc2, spec(t, tl, srv.URL)); err != nil {
		t.Fatal(err)
	}

	if ch2.rows != 0 || rc2.c.read.Load() != 0 {
		t.Errorf("rerun read %d entries and inserted %d rows", rc2.c.read.Load(), ch2.rows)
	}
}

func TestInsertFailureKeepsProgress(t *testing.T) {
	tl := newTestLog(t, 1000)
	srv := httptest.NewServer(tl)
	defer srv.Close()

	statePath := filepath.Join(t.TempDir(), "state.json")

	// Chunks of two tiles: 40–552 (339 rows) then 552–760 (111 rows), one
	// insert each. The second insert fails.
	broken := &fakeCH{failAfter: 1}
	rc := testConfig(t, statePath, broken.insert, 10000)
	rc.from, rc.to, rc.rangeKey = base.Add(100*time.Second), base.Add(700*time.Second), "period"

	if _, err := run(t, rc, spec(t, tl, srv.URL)); err == nil {
		t.Fatal("a failed insert was not reported")
	}

	saved, _ := loadState(statePath)
	if ls := saved.Logs[srv.URL+" period"]; ls == nil || ls.Next != 552 || ls.Done {
		t.Fatalf("progress after the failure: %+v", ls)
	}

	// Rerun: it resumes after the inserted chunk and loads the rest.
	ok := &fakeCH{}
	rc2 := testConfig(t, statePath, ok.insert, 10000)
	rc2.from, rc2.to, rc2.rangeKey = rc.from, rc.to, "period"

	l, err := run(t, rc2, spec(t, tl, srv.URL))
	if err != nil {
		t.Fatal(err)
	}

	if broken.rows+ok.rows != wantRows || l.next != 760 {
		t.Errorf("rows %d + %d, want %d in all; resumed to %d", broken.rows, ok.rows, wantRows, l.next)
	}
}

func TestIndexRangeAndBackpressure(t *testing.T) {
	tl := newTestLog(t, 1000)
	srv := httptest.NewServer(tl)
	defer srv.Close()

	// A slow ClickHouse makes readers wait, not drop entries.
	slow := &fakeCH{}
	rc := testConfig(t, "", func(ctx context.Context, body []byte, rows int) error {
		time.Sleep(30 * time.Millisecond)
		return slow.insert(ctx, body, rows)
	}, 0)
	rc.startIdx, rc.endIdx, rc.rangeKey = 0, -1, "all"

	if _, err := run(t, rc, spec(t, tl, srv.URL)); err != nil {
		t.Fatal(err)
	}

	// With the duplicate filter off, every entry is a row.
	if slow.rows != 1000 || rc.c.read.Load() != 1000 {
		t.Errorf("read %d, inserted %d; want 1000 of each", rc.c.read.Load(), slow.rows)
	}
}

func TestWrongKeyRefused(t *testing.T) {
	tl := newTestLog(t, 300)
	srv := httptest.NewServer(tl)
	defer srv.Close()

	other := newTestLog(t, 1)
	rc := testConfig(t, "", (&fakeCH{}).insert, 0)
	rc.startIdx, rc.endIdx = 0, -1

	if _, _, _, err := prepare(context.Background(), logSpec{Name: "x", URL: srv.URL, Key: &other.key.PublicKey}, rc); err == nil {
		t.Error("a checkpoint signed by another key was accepted")
	}
}

func TestResolveLogs(t *testing.T) {
	known := []logSpec{
		{Name: "Let's Encrypt 'Sycamore2026h1'", URL: "https://mon.sycamore.ct.letsencrypt.org/2026h1/", State: "usable"},
		{Name: "Let's Encrypt 'Sycamore2026h2'", URL: "https://mon.sycamore.ct.letsencrypt.org/2026h2/", State: "usable"},
		{Name: "Old log", URL: "https://old.example/", State: "retired"},
	}

	got, err := resolveLogs([]string{"sycamore2026h1"}, false, "", "", known)
	if err != nil || len(got) != 1 || got[0].URL != known[0].URL {
		t.Errorf("by name: %v %v", got, err)
	}

	if got, err := resolveLogs([]string{"mon.sycamore.ct.letsencrypt.org/2026h2"}, false, "", "", known); err != nil || got[0].URL != known[1].URL {
		t.Errorf("by URL: %v %v", got, err)
	}

	if _, err := resolveLogs([]string{"sycamore"}, false, "", "", known); err == nil {
		t.Error("ambiguous name accepted")
	}

	if got, _ := resolveLogs(nil, true, "", "", known); len(got) != 2 {
		t.Errorf("-all-logs gave %d logs, want the 2 active ones", len(got))
	}

	tl := newTestLog(t, 1)
	der, _ := x509.MarshalPKIXPublicKey(&tl.key.PublicKey)

	got, err = resolveLogs([]string{"https://unlisted.example/log/"}, false, base64.StdEncoding.EncodeToString(der), "archive+file:///data", known)
	if err != nil || got[0].Key == nil || got[0].Source != "archive+file:///data" {
		t.Errorf("unlisted log with -key: %v %v", got, err)
	}

	if _, err := resolveLogs([]string{"https://unlisted.example/log/"}, false, "", "", known); err == nil {
		t.Error("unlisted log without -key accepted")
	}
}

func TestRangeFlags(t *testing.T) {
	rc := &runConfig{slack: time.Hour}
	if err := rc.setRange("2026-03-01", "2026-03-02T12:00", -1, -1); err != nil {
		t.Fatal(err)
	}

	if !rc.from.Equal(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)) || !rc.to.Equal(time.Date(2026, 3, 2, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("period %v – %v", rc.from, rc.to)
	}

	for _, bad := range []struct {
		from, to   string
		start, end int64
	}{
		{"", "", -1, -1},
		{"2026-03-02", "2026-03-01", -1, -1},
		{"2026-03-01", "", 5, -1},
		{"", "2026-03-01", -1, -1},
		{"", "", 10, 5},
		{"yesterday", "", -1, -1},
	} {
		if err := (&runConfig{}).setRange(bad.from, bad.to, bad.start, bad.end); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestTiledLogsFromList(t *testing.T) {
	tl := newTestLog(t, 1)
	der, _ := x509.MarshalPKIXPublicKey(&tl.key.PublicKey)
	key := base64.StdEncoding.EncodeToString(der)
	id := base64.StdEncoding.EncodeToString(make([]byte, 32))

	js := `{"version":"1","log_list_timestamp":"2026-12-01T00:00:00Z","operators":[{"name":"Example Op","email":["ct@example.com"],"logs":[],
	  "tiled_logs":[
	    {"description":"Example 'Ash2026h1'","log_id":"` + id + `","key":"` + key + `","monitoring_url":"https://mon.example/ash2026h1/",
	     "submission_url":"https://sub.example/ash2026h1/","mmd":60,"state":{"usable":{"timestamp":"2025-06-01T00:00:00Z"}},
	     "temporal_interval":{"start_inclusive":"2026-01-01T00:00:00Z","end_exclusive":"2026-07-01T00:00:00Z"}},
	    {"description":"Example 'Ash2024h1'","log_id":"` + id + `","key":"` + key + `","monitoring_url":"https://mon.example/ash2024h1/",
	     "submission_url":"https://sub.example/ash2024h1/","mmd":60,"state":{"retired":{"timestamp":"2025-01-01T00:00:00Z"}}}]}]}`

	ll, err := loglist3.NewFromJSON([]byte(js))
	if err != nil {
		t.Fatal(err)
	}

	got := tiledLogs(ll)
	if len(got) != 2 {
		t.Fatalf("got %d logs", len(got))
	}

	ash26 := got[1]
	if ash26.Name != "Example 'Ash2026h1'" || ash26.Operator != "Example Op" || ash26.State != "usable" ||
		ash26.Interval != "2026-01-01 to 2026-07-01" || ash26.Key == nil || !ash26.active() {
		t.Errorf("parsed %+v", ash26)
	}

	if got[0].State != "retired" || got[0].active() {
		t.Errorf("retired log: %+v", got[0])
	}
}
