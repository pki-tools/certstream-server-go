package main

import (
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := []struct{ mode, in, want string }{
		{"fqdn", " https://WWW.Example.com:443/path?x ", "www.example.com"},
		{"fqdn", "*.example.com.", "*.example.com"},
		{"domain", "www.shop.example.co.uk", "example.co.uk"},
		{"domain", "*.example.com", "example.com"},
		{"org", `  "Acme Inc"  `, `"Acme Inc"`},
	}

	for _, c := range cases {
		r := &SearchRequest{Mode: c.mode, Query: c.in}
		if got := r.Normalized(); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.mode, c.in, got, c.want)
		}
	}

	if got := reverseName("www.example.com"); got != "com.example.www" {
		t.Errorf("reverseName: %q", got)
	}
}

// Searched-for values and filter terms must reach ClickHouse only as query
// parameters, never in the SQL text.
func TestSearchValuesAreParameters(t *testing.T) {
	evil := `x'); DROP TABLE t; --`

	for _, mode := range []string{"fqdn", "domain", "org", "ca"} {
		for _, sub := range []bool{false, true} {
			r := &SearchRequest{Mode: mode, Query: evil + ".com", Subdomains: sub,
				Filter: `word "two words" ca_owner:"` + evil + `" -issuer_cn:` + evil + ` reg_domain:` + evil,
				Sort:   "x; DROP", Dim: "ca_owner", ColDim: "issued_month"}

			for name, build := range map[string]func(string) (*query, error){
				"rows":    func(db string) (*query, error) { return r.rowsQuery(db, 10) },
				"count":   r.countQuery,
				"summary": r.summaryQuery,
				"pivot":   r.pivotQuery,
			} {
				q, err := build("ctlogs")
				if err != nil {
					t.Fatalf("%s %s: %v", mode, name, err)
				}

				if strings.Contains(q.SQL, "DROP") || strings.Contains(q.SQL, "two words") {
					t.Errorf("%s %s: user text in SQL: %s", mode, name, q.SQL)
				}

				for k := range q.Params {
					if !strings.HasPrefix(k, "param_p") {
						t.Errorf("%s %s: unexpected parameter %s", mode, name, k)
					}
				}
			}
		}
	}
}

func TestSearchConditions(t *testing.T) {
	b := newBuilder("ctlogs")
	r := &SearchRequest{Mode: "fqdn", Query: "www.example.com"}

	cond, err := r.where(b)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(cond, "fqdn_rev IN ({p1:String}, {p2:String})") || !strings.Contains(cond, "na_date >= today()") ||
		!strings.Contains(cond, "not_after > now()") {
		t.Errorf("fqdn condition: %s", cond)
	}

	if b.params.Get("param_p1") != "com.example.www" || b.params.Get("param_p2") != "com.example.*" {
		t.Errorf("fqdn params: %v", b.params)
	}

	b = newBuilder("ctlogs")
	r = &SearchRequest{Mode: "domain", Query: "www.example.com", Subdomains: true, Expired: true}

	cond, _ = r.where(b)
	if !strings.Contains(cond, "cert_reg_domains WHERE reg_domain = {p1:String})") || strings.Contains(cond, "now()") {
		t.Errorf("domain condition: %s", cond)
	}

	if b.params.Get("param_p1") != "example.com" {
		t.Errorf("domain params: %v", b.params)
	}

	if _, err := (&SearchRequest{Mode: "fqdn", Query: "  "}).where(newBuilder("ctlogs")); err == nil {
		t.Error("empty query accepted")
	}

	if _, err := (&SearchRequest{Mode: "nope", Query: "x"}).where(newBuilder("ctlogs")); err == nil {
		t.Error("unknown mode accepted")
	}

	if _, err := (&SearchRequest{Mode: "ca", Query: "x", Dim: "nope"}).summaryQuery("ctlogs"); err == nil {
		t.Error("unknown dimension accepted")
	}
}

func TestParseFilter(t *testing.T) {
	b := newBuilder("ctlogs")

	got, err := parseFilter(`mail -ca_owner:"Let's Encrypt" reg_domain:example.com unknown:x`, b)
	if err != nil {
		t.Fatal(err)
	}

	want := "positionCaseInsensitiveUTF8(" + filterText + ", {p1:String}) > 0 AND NOT (ca_owner = {p2:String}) AND " +
		"has(reg_domains, {p3:String}) AND positionCaseInsensitiveUTF8(" + filterText + ", {p4:String}) > 0"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	if b.params.Get("param_p2") != "Let's Encrypt" || b.params.Get("param_p4") != "unknown:x" {
		t.Errorf("params: %v", b.params)
	}
}

func TestSortIsWhitelisted(t *testing.T) {
	r := &SearchRequest{Mode: "ca", Query: "x", Sort: "issuer_cn", Desc: true}

	q, _ := r.rowsQuery("ctlogs", 50)
	if !strings.Contains(q.SQL, "ORDER BY issuer_cn DESC, not_before DESC, serial_number DESC LIMIT 50 OFFSET 0") {
		t.Errorf("sort: %s", q.SQL)
	}

	r.Sort = "issuer_cn; DROP"

	q, _ = r.rowsQuery("ctlogs", 50)
	if !strings.Contains(q.SQL, "ORDER BY not_before DESC, serial_number DESC") {
		t.Errorf("default sort: %s", q.SQL)
	}
}

func TestFoldPivot(t *testing.T) {
	type c struct {
		r, c string
		n    int64
	}

	var cells []c
	for i := range 40 {
		cells = append(cells, c{string(rune('A' + i)), "x", int64(100 - i)}, c{string(rune('A' + i)), "y", 1})
	}

	p := foldPivot(len(cells), func(i int) (string, string, int64) { return cells[i].r, cells[i].c, cells[i].n }, false, false)

	if len(p.Rows) != pivotRows+1 || p.Rows[0] != "A" || p.Rows[pivotRows] != "Other" {
		t.Fatalf("rows: %v", p.Rows)
	}

	var sum int64
	for _, v := range p.RowTotals {
		sum += v
	}

	if sum != p.Total || p.Cells[0][0] != 100 || len(p.Cols) != 2 {
		t.Errorf("totals: %d vs %d; %v %v", sum, p.Total, p.Cells[0], p.Cols)
	}
}
