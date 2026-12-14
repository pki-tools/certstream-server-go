package main

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"
)

// SearchRequest describes a search and how its results are shown. Every
// value from it reaches ClickHouse either as a query parameter or by
// choosing from the fixed lists below, never as SQL text.
type SearchRequest struct {
	Mode       string `json:"mode"` // fqdn, domain, org or ca
	Query      string `json:"q"`
	Subdomains bool   `json:"subdomains"`
	Expired    bool   `json:"expired"`

	Filter string `json:"filter"` // words, and field:value terms
	Sort   string `json:"sort"`
	Desc   bool   `json:"desc"`
	Offset int    `json:"offset"`
	Limit  int    `json:"limit"`

	Dim    string `json:"dim"`    // summary: group by
	ColDim string `json:"coldim"` // pivot: columns
}

// column is one column of the results table.
type column struct {
	Name string
	Expr string
}

// The results columns, in table order.
var resultColumns = []column{
	{"not_before", "not_before"},
	{"not_after", "not_after"},
	{"subject_cn", "subject_cn"},
	{"sans", "arrayStringConcat(san_identities, ', ')"},
	{"san_count", "san_count"},
	{"subject_o", "subject_o"},
	{"subject_c", "subject_c"},
	{"subject_st", "subject_st"},
	{"extra", "if(empty(subject_extra), '', toJSONString(subject_extra))"},
	{"issuer_cn", "issuer_cn"},
	{"ca_owner", "ca_owner"},
	{"validation_type", "validation_type"},
	{"cert_type", "cert_type"},
	{"key_type", "key_type"},
	{"key_size", "key_size"},
	{"sig_alg", "sig_alg"},
	{"is_ca", "is_ca"},
	{"domains", "arrayStringConcat(reg_domains, ', ')"},
	{"serial", "lower(hex(serial_number))"},
	{"fingerprint", "lower(hex(fingerprint_sha256))"},
	{"ct_log_url", "ct_log_url"},
	{"ct_log_index", "ct_log_index"},
}

// dimension is a field results can be grouped by and filtered on.
type dimension struct {
	Label string
	Expr  string // the value grouped by, as a string
	// Match is the condition for field:value, with {v} standing for the
	// value; empty means Expr = {v}.
	Match string
	Time  bool // ordered by value rather than count
}

var dimensions = map[string]dimension{
	"ca_owner":        {Label: "CA owner", Expr: "ca_owner"},
	"issuer_cn":       {Label: "Issuing CA", Expr: "issuer_cn"},
	"subject_o":       {Label: "Organisation", Expr: "subject_o"},
	"subject_c":       {Label: "Country", Expr: "subject_c"},
	"validation_type": {Label: "Validation", Expr: "toString(validation_type)"},
	"cert_type":       {Label: "Certificate type", Expr: "cert_type"},
	"key":             {Label: "Key", Expr: "concat(key_type, if(key_size > 0, concat(' ', toString(key_size)), ''))"},
	"sig_alg":         {Label: "Signature algorithm", Expr: "sig_alg"},
	"ct_log":          {Label: "CT log", Expr: "ct_log_url"},
	"reg_domain":      {Label: "Registrable domain", Expr: "arrayJoin(reg_domains)", Match: "has(reg_domains, {v})"},
	"status":          {Label: "Valid or expired", Expr: "if(not_after > now(), 'valid', 'expired')"},
	"issued_month":    {Label: "Issued (month)", Expr: "formatDateTime(not_before, '%Y-%m')", Time: true},
	"issued_day":      {Label: "Issued (day)", Expr: "toString(toDate(not_before))", Time: true},
	"expires_month":   {Label: "Expires (month)", Expr: "formatDateTime(not_after, '%Y-%m')", Time: true},
}

// dimensionOrder is the order the UI lists dimensions in.
var dimensionOrder = []string{
	"ca_owner", "issuer_cn", "subject_o", "reg_domain", "validation_type", "cert_type",
	"key", "sig_alg", "subject_c", "ct_log", "status", "issued_month", "issued_day", "expires_month",
}

// filterText is what a plain word in the filter is looked for in.
const filterText = "concat(subject_cn, ' ', arrayStringConcat(san_identities, ' '), ' ', subject_o, ' ', " +
	"issuer_cn, ' ', ca_owner, ' ', lower(hex(serial_number)), ' ', lower(hex(fingerprint_sha256)))"

// query is SQL with its parameters.
type query struct {
	SQL    string
	Params url.Values
}

type builder struct {
	db     string
	params url.Values
	n      int
}

// param adds a String query parameter and returns its placeholder.
func (b *builder) param(v string) string {
	b.n++
	name := "p" + strconv.Itoa(b.n)
	b.params.Set("param_"+name, v)

	return "{" + name + ":String}"
}

var errEmptyQuery = errors.New("enter something to search for")

// normalizeName turns a pasted name or URL into a lower-case DNS name.
func normalizeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}

	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}

	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}

	if h, _, ok := strings.Cut(s, ":"); ok && !strings.Contains(s, "]") {
		s = h
	}

	return strings.Trim(s, ".")
}

// reverseName reverses the labels of a DNS name, as cert_fqdns stores it.
func reverseName(s string) string {
	labels := strings.Split(s, ".")
	for i, j := 0, len(labels)-1; i < j; i, j = i+1, j-1 {
		labels[i], labels[j] = labels[j], labels[i]
	}

	return strings.Join(labels, ".")
}

// Normalized returns the value actually searched for, which for names may
// differ from what was typed.
func (r *SearchRequest) Normalized() string {
	switch r.Mode {
	case "fqdn":
		return normalizeName(r.Query)
	case "domain":
		n := normalizeName(r.Query)
		if d, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimPrefix(n, "*.")); err == nil {
			return d
		}

		return strings.TrimPrefix(n, "*.")
	default:
		return strings.TrimSpace(r.Query)
	}
}

// where returns the condition selecting the searched-for certificates.
func (r *SearchRequest) where(b *builder) (string, error) {
	q := r.Normalized()
	if q == "" {
		return "", errEmptyQuery
	}

	db := b.db

	// Lookup tables are partitioned by expiry month too, so this skips
	// the partitions that can hold only expired certificates.
	live := ""
	if !r.Expired {
		live = " AND na_date >= today()"
	}

	var cond string

	switch r.Mode {
	case "fqdn":
		// A wildcard certificate for *.example.com also covers
		// www.example.com.
		rev := reverseName(q)
		names := []string{b.param(rev)}

		if !strings.HasPrefix(q, "*.") {
			if i := strings.LastIndexByte(rev, '.'); i > 0 {
				names = append(names, b.param(rev[:i]+".*"))
			}
		}

		cond = fmt.Sprintf("(not_before, serial_number) IN (SELECT not_before, serial_number FROM %s.cert_fqdns WHERE fqdn_rev IN (%s)%s)",
			db, strings.Join(names, ", "), live)
	case "domain":
		if r.Subdomains {
			cond = fmt.Sprintf("(not_before, serial_number) IN (SELECT not_before, serial_number FROM %s.cert_reg_domains WHERE reg_domain = %s%s)",
				db, b.param(q), live)
		} else {
			cond = fmt.Sprintf("(not_before, serial_number) IN (SELECT not_before, serial_number FROM %s.cert_fqdns WHERE fqdn_rev = %s%s)",
				db, b.param(reverseName(q)), live)
		}
	case "org":
		// A quoted name is matched exactly, which reads only that part of
		// the lookup table; otherwise any organisation containing it.
		var match string
		if len(q) >= 2 && q[0] == '"' && q[len(q)-1] == '"' {
			match = "subject_o = " + b.param(q[1:len(q)-1])
		} else {
			match = "positionCaseInsensitiveUTF8(subject_o, " + b.param(q) + ") > 0"
		}

		cond = fmt.Sprintf("(not_before, serial_number) IN (SELECT not_before, serial_number FROM %s.cert_orgs WHERE %s%s)",
			db, match, live)
	case "ca":
		p := b.param(q)
		cond = fmt.Sprintf("(positionCaseInsensitiveUTF8(ca_owner, %s) > 0 OR positionCaseInsensitiveUTF8(issuer_cn, %s) > 0)", p, p)
	default:
		return "", fmt.Errorf("unknown search type %q", r.Mode)
	}

	if !r.Expired {
		cond += " AND not_after > now()"
	}

	filter, err := parseFilter(r.Filter, b)
	if err != nil {
		return "", err
	}

	if filter != "" {
		cond += " AND " + filter
	}

	return cond, nil
}

// parseFilter turns the table filter into a condition. Plain words must
// all appear somewhere in the certificate's names, organisation, issuer or
// serial; field:value (quoted if it has spaces) matches one field exactly,
// and -field:value excludes it.
func parseFilter(s string, b *builder) (string, error) {
	var conds []string

	for _, t := range splitFilter(s) {
		neg := false
		if strings.HasPrefix(t, "-") && len(t) > 1 {
			neg, t = true, t[1:]
		}

		var c string

		key, val, ok := strings.Cut(t, ":")
		if d, known := dimensions[key]; ok && known {
			val = unquote(val)
			if d.Match != "" {
				c = strings.ReplaceAll(d.Match, "{v}", b.param(val))
			} else {
				c = d.Expr + " = " + b.param(val)
			}
		} else {
			t = unquote(t)
			if t == "" {
				continue
			}

			c = "positionCaseInsensitiveUTF8(" + filterText + ", " + b.param(t) + ") > 0"
		}

		if neg {
			c = "NOT (" + c + ")"
		}

		conds = append(conds, c)
	}

	if len(conds) > 20 {
		return "", errors.New("the filter has too many terms")
	}

	return strings.Join(conds, " AND "), nil
}

// splitFilter splits on spaces outside double quotes.
func splitFilter(s string) []string {
	var (
		out   []string
		cur   strings.Builder
		quote bool
	)

	for _, r := range s {
		switch {
		case r == '"':
			quote = !quote
			cur.WriteRune(r)
		case unicode.IsSpace(r) && !quote:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}

	if cur.Len() > 0 {
		out = append(out, cur.String())
	}

	return out
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}

	return strings.Trim(s, `"`)
}

func newBuilder(db string) *builder {
	return &builder{db: db, params: url.Values{}}
}

// rowsQuery returns a page of results; limit <= 0 means all.
func (r *SearchRequest) rowsQuery(db string, limit int) (*query, error) {
	b := newBuilder(db)

	cond, err := r.where(b)
	if err != nil {
		return nil, err
	}

	cols := make([]string, len(resultColumns))
	for i, c := range resultColumns {
		if c.Expr == c.Name {
			cols[i] = c.Name
		} else {
			cols[i] = c.Expr + " AS " + c.Name
		}
	}

	dir := "ASC"
	if r.Desc {
		dir = "DESC"
	}

	order := "not_before DESC, serial_number DESC"

	for _, c := range resultColumns {
		if c.Name == r.Sort {
			// serial_number keeps paging stable among equal values, and with
			// not_before lets ClickHouse read in primary key order.
			order = c.Name + " " + dir + ", serial_number " + dir
			if c.Name != "not_before" {
				order = c.Name + " " + dir + ", not_before " + dir + ", serial_number " + dir
			}
		}
	}

	sql := fmt.Sprintf("SELECT %s FROM %s.certs FINAL WHERE %s ORDER BY %s", strings.Join(cols, ", "), db, cond, order)
	if limit > 0 {
		sql += fmt.Sprintf(" LIMIT %d OFFSET %d", limit, max(r.Offset, 0))
	}

	return &query{SQL: sql, Params: b.params}, nil
}

func (r *SearchRequest) countQuery(db string) (*query, error) {
	b := newBuilder(db)

	cond, err := r.where(b)
	if err != nil {
		return nil, err
	}

	return &query{
		SQL:    fmt.Sprintf("SELECT count() AS total FROM %s.certs FINAL WHERE %s", db, cond),
		Params: b.params,
	}, nil
}

// summaryQuery counts results by one dimension: the 100 largest groups, or
// for dates, the latest 400.
func (r *SearchRequest) summaryQuery(db string) (*query, error) {
	d, ok := dimensions[r.Dim]
	if !ok {
		return nil, fmt.Errorf("unknown field %q", r.Dim)
	}

	b := newBuilder(db)

	cond, err := r.where(b)
	if err != nil {
		return nil, err
	}

	order, limit := "certs DESC, value", 100
	if d.Time {
		order, limit = "value DESC", 400
	}

	return &query{
		SQL: fmt.Sprintf("SELECT %s AS value, count() AS certs, count() OVER () AS groups FROM %s.certs FINAL WHERE %s GROUP BY value ORDER BY %s LIMIT %d",
			d.Expr, db, cond, order, limit),
		Params: b.params,
	}, nil
}

// pivotQuery counts results by two dimensions. The handler folds the
// smaller groups into "Other".
func (r *SearchRequest) pivotQuery(db string) (*query, error) {
	rd, ok := dimensions[r.Dim]
	if !ok {
		return nil, fmt.Errorf("unknown field %q", r.Dim)
	}

	cd, ok := dimensions[r.ColDim]
	if !ok {
		return nil, fmt.Errorf("unknown field %q", r.ColDim)
	}

	b := newBuilder(db)

	cond, err := r.where(b)
	if err != nil {
		return nil, err
	}

	return &query{
		SQL: fmt.Sprintf("SELECT %s AS r, %s AS c, count() AS certs FROM %s.certs FINAL WHERE %s GROUP BY r, c LIMIT 200000",
			rd.Expr, cd.Expr, db, cond),
		Params: b.params,
	}, nil
}
