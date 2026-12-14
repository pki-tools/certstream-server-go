package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// sqlRunner is what the agent needs from ClickHouse. Tests replace it.
type sqlRunner interface {
	// check refuses anything but a single SELECT that reads a sensible
	// number of rows.
	check(ctx context.Context, sql, user string) error
	run(ctx context.Context, sql, user string, maxRows int) (*Table, error)
	findValues(ctx context.Context, field, text, user string) ([]valueCount, error)
	hints(ctx context.Context) string
}

type valueCount struct {
	Value string `json:"value"`
	Certs int64  `json:"certs"`
	Owner string `json:"ca_owner,omitempty"`
}

// aiSQL runs the agent's queries through the same read-only client as the
// SQL page, with a shorter time limit and extra checks.
type aiSQL struct {
	ch  *CH
	db  string
	cfg *AIConfig

	mu        sync.Mutex
	hintText  string
	hintsTime time.Time
}

func (a *aiSQL) params() url.Values {
	p := url.Values{}
	p.Set("max_execution_time", strconv.Itoa(int(a.cfg.QueryTimeout.Seconds())))

	return p
}

var errNotSelect = &chError{msg: "only a single SELECT query is allowed (WITH and UNION are fine; no FORMAT, SETTINGS or INTO OUTFILE)"}

func (a *aiSQL) check(ctx context.Context, sql, user string) error {
	sql = cleanSQL(sql)
	if sql == "" {
		return errNotSelect
	}

	// ClickHouse's own parser decides what kind of statement this is.
	ast, err := a.ch.readTable(ctx, "EXPLAIN AST "+sql, a.params(), user, 100000)
	if err != nil {
		return err
	}

	lines := make([]string, 0, len(ast.Data))

	for _, raw := range ast.Data {
		var row []string
		if json.Unmarshal(raw, &row) == nil && len(row) > 0 {
			lines = append(lines, row[0])
		}
	}

	if err := checkAST(lines); err != nil {
		return err
	}

	est, err := a.ch.readTable(ctx, "EXPLAIN ESTIMATE "+sql, a.params(), user, 10000)
	if err != nil {
		return err
	}

	var rows int64

	for _, raw := range est.Data {
		var row []any
		if json.Unmarshal(raw, &row) == nil && len(row) >= 4 {
			rows += toInt(row[3])
		}
	}

	if rows > a.cfg.MaxRowsEstimate {
		return &chError{msg: fmt.Sprintf("this query would read about %s rows, more than the %s allowed. "+
			"Find certificates by name, domain or organisation through the lookup tables (cert_fqdns, cert_reg_domains, cert_orgs), "+
			"use cert_stats_daily for counts per CA over time, or narrow not_before to a shorter range.",
			humanCount(rows), humanCount(a.cfg.MaxRowsEstimate))}
	}

	return nil
}

// checkAST accepts the EXPLAIN AST output of a plain SELECT: its top node
// is a select, with no clause beside the query list (FORMAT, SETTINGS and
// INTO OUTFILE appear there).
func checkAST(lines []string) error {
	if len(lines) == 0 {
		return errNotSelect
	}

	if !strings.HasPrefix(lines[0], "SelectWithUnionQuery") && !strings.HasPrefix(lines[0], "SelectIntersectExceptQuery") {
		return errNotSelect
	}

	for _, l := range lines[1:] {
		if strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, " ExpressionList") {
			return errNotSelect
		}
	}

	return nil
}

func humanCount(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f billion", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f million", float64(n)/1e6)
	default:
		return strconv.FormatInt(n, 10)
	}
}

func (a *aiSQL) run(ctx context.Context, sql, user string, maxRows int) (*Table, error) {
	return a.ch.readTable(ctx, cleanSQL(sql), a.params(), user, maxRows)
}

// findValueQueries look a text up among the values of a field. Counts are
// approximate: they skip FINAL, or come from the daily statistics.
var findValueQueries = map[string]string{
	"ca_owner": `SELECT ca_owner AS value, toInt64(uniqCombinedMerge(14)(certs)) AS certs, '' AS owner
		FROM {db}.cert_stats_daily WHERE nb_date >= today() - 90 AND positionCaseInsensitiveUTF8(ca_owner, {t:String}) > 0
		GROUP BY value ORDER BY certs DESC LIMIT 25`,
	"issuer_cn": `SELECT issuer_cn AS value, toInt64(uniqCombinedMerge(14)(certs)) AS certs, any(ca_owner) AS owner
		FROM {db}.cert_stats_daily WHERE nb_date >= today() - 90 AND positionCaseInsensitiveUTF8(issuer_cn, {t:String}) > 0
		GROUP BY value ORDER BY certs DESC LIMIT 25`,
	"subject_o": `SELECT subject_o AS value, toInt64(count()) AS certs, '' AS owner
		FROM {db}.cert_orgs WHERE positionCaseInsensitiveUTF8(subject_o, {t:String}) > 0
		GROUP BY value ORDER BY certs DESC LIMIT 25`,
	"ct_log_url": `SELECT ct_log_url AS value, toInt64(count()) AS certs, '' AS owner
		FROM {db}.certs WHERE not_before >= now() - INTERVAL 1 DAY AND positionCaseInsensitiveUTF8(ct_log_url, {t:String}) > 0
		GROUP BY value ORDER BY certs DESC LIMIT 25`,
}

func (a *aiSQL) findValues(ctx context.Context, field, text, user string) ([]valueCount, error) {
	q, ok := findValueQueries[field]
	if !ok {
		return nil, fmt.Errorf("field must be one of ca_owner, issuer_cn, subject_o, ct_log_url")
	}

	p := a.params()
	p.Set("param_t", text)

	t, err := a.ch.readTable(ctx, strings.ReplaceAll(q, "{db}", a.db), p, user, 25)
	if err != nil {
		return nil, err
	}

	out := make([]valueCount, 0, len(t.Data))

	for _, raw := range t.Data {
		var row []any
		if json.Unmarshal(raw, &row) == nil && len(row) == 3 {
			out = append(out, valueCount{Value: cellString(row[0]), Certs: toInt(row[1]), Owner: cellString(row[2])})
		}
	}

	return out, nil
}

// hints lists the CA owners, the commonest issuing CAs and the CT logs,
// refreshed hourly, so the model uses real values.
func (a *aiSQL) hints(ctx context.Context) string {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.hintText != "" && time.Since(a.hintsTime) < time.Hour {
		return a.hintText
	}

	var b strings.Builder

	sections := []struct{ title, sql string }{
		{"CA owners (ca_owner), with certificates issued in the last 90 days",
			`SELECT ca_owner, toInt64(uniqCombinedMerge(14)(certs)) AS n FROM {db}.cert_stats_daily
			WHERE nb_date >= today() - 90 GROUP BY ca_owner ORDER BY n DESC LIMIT 200`},
		{"The 150 busiest issuing CAs (issuer_cn) in the last 90 days, with their owner",
			`SELECT issuer_cn, any(ca_owner), toInt64(uniqCombinedMerge(14)(certs)) AS n FROM {db}.cert_stats_daily
			WHERE nb_date >= today() - 90 GROUP BY issuer_cn ORDER BY n DESC LIMIT 150`},
		{"CT logs (ct_log_url) seen in the last day",
			`SELECT ct_log_url, toInt64(count()) AS n FROM {db}.certs
			WHERE not_before >= now() - INTERVAL 1 DAY GROUP BY ct_log_url ORDER BY n DESC LIMIT 100`},
	}

	for _, s := range sections {
		t, err := a.ch.readTable(ctx, strings.ReplaceAll(s.sql, "{db}", a.db), a.params(), "hints", 1000)
		if err != nil {
			continue
		}

		fmt.Fprintf(&b, "%s:\n", s.title)

		for _, raw := range t.Data {
			var row []any
			if json.Unmarshal(raw, &row) != nil {
				continue
			}

			parts := make([]string, len(row))
			for i, v := range row {
				parts[i] = cellString(v)
			}

			fmt.Fprintf(&b, "- %s\n", strings.Join(parts, " | "))
		}

		b.WriteString("\n")
	}

	if b.Len() > 0 {
		a.hintText, a.hintsTime = b.String(), time.Now()
	}

	return a.hintText
}

var grantRe = regexp.MustCompile(`^GRANT SELECT(\([^)]*\))? ON ` + "`?" + `([A-Za-z0-9_]+)` + "`?" + `\.\S+ TO `)

// checkGrants refuses a ClickHouse user that can do more than read the
// database: a model's queries run as that user.
func (c *CH) checkGrants(ctx context.Context, db string) error {
	t, err := c.readTable(ctx, "SHOW GRANTS", nil, "startup", 1000)
	if err != nil {
		return fmt.Errorf("checking the ClickHouse user's grants: %w", err)
	}

	var broad []string

	for _, raw := range t.Data {
		var row []string
		if json.Unmarshal(raw, &row) != nil || len(row) == 0 {
			continue
		}

		m := grantRe.FindStringSubmatch(row[0])
		if m == nil || m[2] != db {
			broad = append(broad, row[0])
		}
	}

	if len(broad) > 0 {
		return errors.New("the ClickHouse user can do more than SELECT on " + db + ": " + strings.Join(broad, "; "))
	}

	return nil
}
