package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"gopkg.in/yaml.v3"
)

func newAgent(cfg *Config, ch *CH) *Agent {
	llm := &llmClient{http: &http.Client{}, timeout: cfg.AI.RequestTimeout}

	return &Agent{
		cfg:  &cfg.AI,
		db:   cfg.ClickHouse.Database,
		sql:  &aiSQL{ch: ch, db: cfg.ClickHouse.Database, cfg: &cfg.AI},
		chat: llm.chat,
		now:  time.Now,
	}
}

func setAI(store *Store, args []string, on bool) error {
	if len(args) == 0 {
		return errors.New("give one or more email addresses")
	}

	for _, a := range args {
		email, err := normalizeEmail(a)
		if err != nil {
			return err
		}

		if err := store.SetAI(email, on); err != nil {
			return fmt.Errorf("%s: %w (invite them first)", email, err)
		}

		if on {
			fmt.Printf("%s can now use the Ask page.\n", email)
		} else {
			fmt.Printf("%s can no longer use the Ask page.\n", email)
		}
	}

	return nil
}

func requireAI(cfg *Config) error {
	if !cfg.AI.Enabled {
		return errors.New("the ai section of the config is not enabled")
	}

	return nil
}

// aiCheck tests the setup from the server: ClickHouse grants, value
// hints, and a small request to each model.
func aiCheck(cfg *Config, args []string) error {
	if err := requireAI(cfg); err != nil {
		return err
	}

	fs := flag.NewFlagSet("ai-check", flag.ExitOnError)
	only := fs.String("model", "", "check only this model")
	_ = fs.Parse(args)

	ch, err := newCH(cfg.ClickHouse)
	if err != nil {
		return err
	}

	ctx := context.Background()
	agent := newAgent(cfg, ch)

	if err := ch.checkGrants(ctx, cfg.ClickHouse.Database); err != nil {
		fmt.Printf("ClickHouse grants: PROBLEM: %v\n", err)
	} else {
		fmt.Println("ClickHouse grants: ok (SELECT on the database only)")
	}

	hints := agent.sql.hints(ctx)
	fmt.Printf("Value hints: %d lines\n", strings.Count(hints, "\n- "))

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "MODEL\tMODE\tRESULT\tTIME\tTOKENS IN/OUT")

	for _, m := range cfg.AI.Models {
		if *only != "" && m.Key() != *only && m.ID != *only {
			continue
		}

		start := time.Now()
		result, in, out := probeModel(ctx, agent, m)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d/%d\n", m.Key(), m.Mode, result, time.Since(start).Round(10*time.Millisecond), in, out)
	}

	return tw.Flush()
}

// probeModel checks that a model answers, and in tools mode, calls a tool.
func probeModel(ctx context.Context, a *Agent, m *ModelConfig) (string, int, int) {
	temp := 0.0
	req := &chatRequest{MaxTokens: 400, Temperature: &temp}

	if m.Mode == "tools" {
		req.Tools = agentTools[1:2]
		req.Messages = []json.RawMessage{message("user", "Call the run_query tool with the query SELECT 1.")}
	} else {
		req.ResponseFormat = map[string]string{"type": "json_object"}
		req.Messages = []json.RawMessage{message("user", `Reply with the JSON object {"ok": true} and nothing else.`)}
	}

	resp, err := a.chat(ctx, m, req)
	if err != nil {
		return "FAILED: " + oneLine(err.Error(), 200), 0, 0
	}

	msg := &assistantMessage{}
	_ = json.Unmarshal(resp.Choices[0].Message, msg)

	in, out := resp.Usage.PromptTokens, resp.Usage.CompletionTokens

	if m.Mode == "tools" {
		if len(msg.ToolCalls) > 0 && msg.ToolCalls[0].Function.Name == "run_query" {
			return "ok, called the tool", in, out
		}

		return "NO TOOL CALL: use mode: json for this model", in, out
	}

	if msg.Content != nil && strings.Contains(*msg.Content, "ok") {
		return "ok", in, out
	}

	return "UNEXPECTED REPLY", in, out
}

func aiUsage(store *Store, args []string) error {
	fs := flag.NewFlagSet("ai-usage", flag.ExitOnError)
	days := fs.Int("days", 7, "report the last N days")
	_ = fs.Parse(args)

	since := time.Now().AddDate(0, 0, -*days)

	for _, byUser := range []bool{false, true} {
		rows, err := store.Usage(since, byUser)
		if err != nil {
			return err
		}

		head := "MODEL"
		if byUser {
			head = "USER"
		}

		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "%s\tQUESTIONS\tOK\tERRORS\tTOKENS IN\tTOKENS OUT\tCOST USD\tAVG S\tGOOD/BAD\n", head)

		for _, r := range rows {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%.4f\t%.1f\t%d/%d\n",
				r.Key, r.Questions, r.OK, r.Errors, r.In, r.Out, r.CostUSD, r.AvgSeconds, r.Good, r.Bad)
		}

		_ = tw.Flush()

		fmt.Println()
	}

	spent, _ := store.SpentToday()
	fmt.Printf("Spent today (UTC): $%.4f\n", spent)

	return nil
}

//go:embed ai_evals.yaml
var defaultEvals []byte

// evalCase is one test question with a reference query.
type evalCase struct {
	Q       string   `yaml:"q"`
	SQL     string   `yaml:"sql"`
	Ordered bool     `yaml:"ordered"`
	Approx  bool     `yaml:"approx"`
	MustUse []string `yaml:"must_use"`
}

// evalRun asks every question with each model and compares the panels'
// results with the reference query's.
func evalRun(cfg *Config, args []string) error {
	if err := requireAI(cfg); err != nil {
		return err
	}

	fs := flag.NewFlagSet("eval", flag.ExitOnError)

	var models stringList

	fs.Var(&models, "model", "model to test (repeatable; default all)")
	file := fs.String("file", "", "questions file (default: the built-in set)")
	match := fs.String("only", "", "only questions containing this text")
	verbose := fs.Bool("v", false, "show each step")
	_ = fs.Parse(args)

	data := defaultEvals

	if *file != "" {
		var err error
		if data, err = os.ReadFile(*file); err != nil {
			return err
		}
	}

	var cases []evalCase
	if err := yaml.Unmarshal(data, &cases); err != nil {
		return err
	}

	// The questions are written for the default database name.
	for i := range cases {
		cases[i].SQL = strings.ReplaceAll(cases[i].SQL, "ctlogs.", cfg.ClickHouse.Database+".")
	}

	ch, err := newCH(cfg.ClickHouse)
	if err != nil {
		return err
	}

	agent := newAgent(cfg, ch)
	ctx := context.Background()

	selected := cfg.AI.Models
	if len(models) > 0 {
		selected = nil

		for _, k := range models {
			m := cfg.AI.model(k)
			if m == nil {
				return fmt.Errorf("unknown model %q", k)
			}

			selected = append(selected, m)
		}
	}

	type summary struct {
		pass, n int
		secs    []float64
		cost    float64
	}

	sums := map[string]*summary{}

	for _, m := range selected {
		s := &summary{}
		sums[m.Key()] = s

		fmt.Printf("== %s\n", m.Key())

		for _, c := range cases {
			if *match != "" && !strings.Contains(strings.ToLower(c.Q), strings.ToLower(*match)) {
				continue
			}

			s.n++

			ref, err := agent.sql.run(ctx, c.SQL, "eval", 10000)
			if err != nil {
				fmt.Printf("  SKIP  %s: reference query failed: %v\n", c.Q, err)
				s.n--

				continue
			}

			emit := func(Event) {}
			if *verbose {
				emit = func(e Event) {
					if e.Type == "step" {
						fmt.Printf("        %s %s\n", e.Text, oneLine(e.SQL, 200))
					}
				}
			}

			res, err := agent.Ask(ctx, "eval", m, c.Q, nil, emit)
			secs := float64(res.Usage.Millis) / 1000
			s.secs = append(s.secs, secs)
			s.cost += res.Usage.CostUSD

			verdict := "FAIL"

			why := ""

			switch {
			case err != nil:
				why = oneLine(err.Error(), 160)
			default:
				ok, reason := judge(c, ref, res.Panels)
				if ok {
					verdict = "PASS"
					s.pass++
				}

				why = reason
			}

			fmt.Printf("  %s  %5.1fs $%.4f  %s  %s\n", verdict, secs, res.Usage.CostUSD, c.Q, why)
		}
	}

	fmt.Println()

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "MODEL\tPASSED\tMEDIAN S\tP95 S\tCOST USD\tPER QUESTION")

	for _, m := range selected {
		s := sums[m.Key()]
		if s.n == 0 {
			continue
		}

		sort.Float64s(s.secs)
		fmt.Fprintf(tw, "%s\t%d/%d (%.0f%%)\t%.1f\t%.1f\t%.4f\t%.4f\n", m.Key(), s.pass, s.n, 100*float64(s.pass)/float64(s.n),
			percentile(s.secs, 0.5), percentile(s.secs, 0.95), s.cost, s.cost/float64(s.n))
	}

	return tw.Flush()
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}

	i := int(math.Ceil(p*float64(len(sorted)))) - 1

	return sorted[max(0, min(i, len(sorted)-1))]
}

// judge passes a question when some panel returns the reference rows: the
// same number of rows, each holding the reference row's values (extra
// columns are fine), in order if the question needs it. Approximate
// questions compare numbers to two significant figures.
func judge(c evalCase, ref *Table, panels []PanelResult) (bool, string) {
	for _, need := range c.MustUse {
		used := false

		for _, p := range panels {
			if strings.Contains(p.SQL, need) {
				used = true
			}
		}

		if !used {
			return false, "no panel uses " + need
		}
	}

	want := normRows(ref, c.Approx)
	reason := "no panel returned the reference rows"

	for _, p := range panels {
		if p.Table == nil {
			continue
		}

		got := normRows(p.Table, c.Approx)
		if len(got) != len(want) {
			reason = fmt.Sprintf("panel %q has %d rows, reference %d", p.Title, len(got), len(want))
			continue
		}

		if rowsMatch(want, got, c.Ordered) {
			return true, ""
		}
	}

	return false, reason
}

func normRows(t *Table, approx bool) [][]string {
	out := make([][]string, 0, len(t.Data))

	for _, raw := range t.Data {
		var vals []any
		_ = json.Unmarshal(raw, &vals)

		row := make([]string, len(vals))
		for i, v := range vals {
			row[i] = normCell(cellString(v), approx)
		}

		out = append(out, row)
	}

	return out
}

func normCell(s string, approx bool) string {
	s = strings.TrimSpace(s)

	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return s
	}

	if approx {
		return strconv.FormatFloat(f, 'g', 2, 64)
	}

	return strconv.FormatFloat(f, 'g', 10, 64)
}

// contains reports whether every value of want is among got's values.
func contains(got, want []string) bool {
	left := map[string]int{}
	for _, v := range got {
		left[v]++
	}

	for _, v := range want {
		if left[v] == 0 {
			return false
		}

		left[v]--
	}

	return true
}

func rowsMatch(want, got [][]string, ordered bool) bool {
	if ordered {
		for i := range want {
			if !contains(got[i], want[i]) {
				return false
			}
		}

		return true
	}

	used := make([]bool, len(got))

	for _, w := range want {
		found := false

		for j, g := range got {
			if !used[j] && contains(g, w) {
				used[j], found = true, true
				break
			}
		}

		if !found {
			return false
		}
	}

	return true
}
