package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeSQL answers queries from a fixed table and refuses SQL containing
// "BAD".
type fakeSQL struct{ ran []string }

func (f *fakeSQL) check(_ context.Context, sql, _ string) error {
	if strings.Contains(sql, "BAD") {
		return &chError{msg: "Unknown identifier BAD"}
	}

	return nil
}

func (f *fakeSQL) run(_ context.Context, sql, _ string, maxRows int) (*Table, error) {
	f.ran = append(f.ran, sql)

	t := &Table{Meta: []colMeta{{"ca_owner", "LowCardinality(String)"}, {"certs", "UInt64"}}}
	for _, r := range []string{`["Let's Encrypt","900"]`, `["DigiCert","100"]`} {
		t.Data = append(t.Data, json.RawMessage(r))
	}

	if len(t.Data) > maxRows {
		t.Data, t.Truncated = t.Data[:maxRows], true
	}

	return t, nil
}

func (f *fakeSQL) findValues(_ context.Context, field, text, _ string) ([]valueCount, error) {
	return []valueCount{{Value: "Let's Encrypt", Certs: 900}}, nil
}

func (f *fakeSQL) hints(context.Context) string { return "- Let's Encrypt | 900\n" }

// script returns the replies in order and records the requests.
type script struct {
	replies []string
	reqs    []*chatRequest
}

func (s *script) chat(_ context.Context, _ *ModelConfig, req *chatRequest) (*chatResponse, error) {
	cp := *req
	cp.Messages = append([]json.RawMessage(nil), req.Messages...)
	s.reqs = append(s.reqs, &cp)

	if len(s.replies) == 0 {
		return nil, errors.New("script ran out")
	}

	r := &chatResponse{}
	r.Choices = make([]struct {
		Message      json.RawMessage `json:"message"`
		FinishReason string          `json:"finish_reason"`
	}, 1)
	r.Choices[0].Message = json.RawMessage(s.replies[0])
	r.Usage.PromptTokens, r.Usage.CompletionTokens = 1000, 100
	s.replies = s.replies[1:]

	return r, nil
}

func toolReply(id, name string, args any) string {
	a, _ := json.Marshal(args)
	s, _ := json.Marshal(string(a))

	return `{"role":"assistant","content":null,"reasoning_content":"thinking","tool_calls":[{"id":"` + id +
		`","type":"function","function":{"name":"` + name + `","arguments":` + string(s) + `}}]}`
}

func testAgent(s *script, f *fakeSQL) *Agent {
	cfg := &AIConfig{MaxSteps: 6, PanelRows: 100}

	return &Agent{cfg: cfg, db: "ctlogs", sql: f, chat: s.chat, now: time.Now}
}

var testModel = &ModelConfig{ID: "m", Provider: "p", Mode: "tools", PriceIn: 1, PriceOut: 2, MaxTokens: 1000}

func TestAgentToolsAndRepair(t *testing.T) {
	bad := map[string]any{"title": "T", "answer": "A", "panels": []any{
		map[string]any{"title": "By CA", "sql": "SELECT BAD", "viz": "bar", "x": "ca_owner", "y": []string{"certs"}},
	}}
	good := map[string]any{"title": "T", "answer": "A", "panels": []any{
		map[string]any{"title": "By CA", "sql": "SELECT ca_owner, count() AS certs", "viz": "bar", "x": "ca_owner", "y": []string{"certs"}},
		map[string]any{"title": "Rows", "sql": "SELECT 1", "viz": "table"},
	}}

	s := &script{replies: []string{
		toolReply("c1", "find_values", map[string]string{"field": "ca_owner", "text": "encrypt"}),
		toolReply("c2", "run_query", map[string]string{"sql": "SELECT ca_owner, count() AS certs"}),
		toolReply("c3", "show_dashboard", bad),
		toolReply("c4", "show_dashboard", good),
	}}
	f := &fakeSQL{}

	var events []Event

	res, err := testAgent(s, f).Ask(context.Background(), "u", testModel, "Which CAs?", nil, func(e Event) { events = append(events, e) })
	if err != nil {
		t.Fatal(err)
	}

	if res.Dashboard == nil || len(res.Panels) != 2 || res.Panels[0].Table == nil || res.Panels[0].Error != "" {
		t.Fatalf("result: %+v", res)
	}

	if res.Usage.Calls != 4 || res.Usage.In != 4000 || res.Usage.CostUSD < 0.00479 || res.Usage.CostUSD > 0.00481 {
		t.Errorf("usage: %+v", res.Usage)
	}

	// The failing panel's error went back to the model, and the assistant
	// messages were sent back as received (with reasoning_content).
	last := s.reqs[3].Messages
	all := string(json.RawMessage(strings.Join(func() []string {
		out := make([]string, len(last))
		for i, m := range last {
			out[i] = string(m)
		}

		return out
	}(), "\n")))

	if !strings.Contains(all, "Unknown identifier BAD") || !strings.Contains(all, `"reasoning_content":"thinking"`) ||
		!strings.Contains(all, "untrusted data") || !strings.Contains(all, `"tool_call_id":"c3"`) {
		t.Errorf("messages sent back:\n%s", all)
	}

	if !strings.Contains(string(last[0]), "Let's Encrypt | 900") {
		t.Error("value hints missing from the system prompt")
	}

	if len(events) == 0 {
		t.Error("no progress events")
	}
}

func TestAgentJSONMode(t *testing.T) {
	m := *testModel
	m.Mode = "json"

	s := &script{replies: []string{
		`{"role":"assistant","content":"Here you go"}`,
		`{"role":"assistant","content":"` + "```json\\n" + `{\"title\":\"T\",\"answer\":\"A\",\"panels\":[{\"title\":\"N\",\"sql\":\"SELECT 1\",\"viz\":\"stat\"}]}` + "\\n```" + `"}`,
	}}

	res, err := testAgent(s, &fakeSQL{}).Ask(context.Background(), "u", &m, "How many?", nil, func(Event) {})
	if err != nil {
		t.Fatal(err)
	}

	if res.Dashboard == nil || res.Panels[0].Table == nil {
		t.Fatalf("result: %+v", res)
	}

	if s.reqs[0].Tools != nil || s.reqs[0].ResponseFormat == nil {
		t.Error("json mode should send response_format and no tools")
	}

	if !strings.Contains(string(s.reqs[1].Messages[len(s.reqs[1].Messages)-1]), "single JSON object") {
		t.Error("no correction after a reply without JSON")
	}
}

func TestAgentGivesUp(t *testing.T) {
	var replies []string
	for range 10 {
		replies = append(replies, toolReply("x", "run_query", map[string]string{"sql": "SELECT 1"}))
	}

	s := &script{replies: replies}

	_, err := testAgent(s, &fakeSQL{}).Ask(context.Background(), "u", testModel, "q", nil, func(Event) {})
	if err == nil || len(s.reqs) != 6 {
		t.Fatalf("err %v after %d calls", err, len(s.reqs))
	}

	if !strings.Contains(string(s.reqs[5].Messages[len(s.reqs[5].Messages)-1]), "last step") {
		t.Error("no last-step warning")
	}
}

func TestPanelColumns(t *testing.T) {
	tbl := &Table{Meta: []colMeta{{"day", "Date"}, {"certs", "UInt64"}, {"owner", "String"}}}

	for _, c := range []struct {
		p  Panel
		ok bool
	}{
		{Panel{Viz: "column", X: "day", Y: []string{"certs"}}, true},
		{Panel{Viz: "line", X: "day", Y: []string{"certs"}, Series: "owner"}, true},
		{Panel{Viz: "bar", X: "owner", Y: []string{"owner"}}, false},
		{Panel{Viz: "bar", X: "nope", Y: []string{"certs"}}, false},
		{Panel{Viz: "pivot", Rows: "owner", Cols: "day", Value: "certs"}, true},
		{Panel{Viz: "pivot", Rows: "owner", Cols: "day"}, false},
		{Panel{Viz: "stat"}, true},
		{Panel{Viz: "table"}, true},
	} {
		if err := c.p.checkColumns(tbl); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.p, err)
		}
	}
}

func TestCheckAST(t *testing.T) {
	sel := []string{"SelectWithUnionQuery (children 1)", " ExpressionList (children 1)", "  SelectQuery (children 1)"}
	if err := checkAST(sel); err != nil {
		t.Error(err)
	}

	for _, bad := range [][]string{
		{"InsertQuery   (children 3)", " Identifier ctlogs"},
		{"ShowTables"},
		{"SelectWithUnionQuery (children 2)", " ExpressionList (children 1)", "  SelectQuery", " Identifier CSV"},
		{},
	} {
		if checkAST(bad) == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestLLMClient(t *testing.T) {
	var got struct {
		path, auth, gw string
		body           map[string]any
	}

	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}

		got.path, got.auth, got.gw = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("cf-aig-authorization")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got.body)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"1","function":{"name":"run_query","arguments":{"sql":"SELECT 1"}}}]}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}`))
	}))
	defer srv.Close()

	p := &ProviderConfig{Type: "openai", BaseURL: srv.URL + "/v1", APIKey: "k", name: "deepseek"}
	m := &ModelConfig{ID: "deepseek-x", provider: p}
	c := &llmClient{http: srv.Client(), timeout: 5 * time.Second}

	resp, err := c.chat(context.Background(), m, &chatRequest{Messages: []json.RawMessage{message("user", "hi")}})
	if err != nil {
		t.Fatal(err)
	}

	if calls != 2 || got.path != "/v1/chat/completions" || got.auth != "Bearer k" || got.gw != "" || got.body["model"] != "deepseek-x" {
		t.Errorf("request: %d calls, %+v", calls, got)
	}

	msg := &assistantMessage{}
	_ = json.Unmarshal(resp.Choices[0].Message, msg)

	var args struct{ SQL string }
	if err := msg.ToolCalls[0].args(&args); err != nil || args.SQL != "SELECT 1" {
		t.Errorf("object arguments: %v %q", err, args.SQL)
	}

	// Workers AI endpoints.
	wp := &ProviderConfig{Type: "workers-ai", AccountID: "acc", Gateway: "gw"}
	if u, model := endpoint(&ModelConfig{ID: "@cf/x/y", provider: wp}); u != "https://gateway.ai.cloudflare.com/v1/acc/gw/compat/chat/completions" || model != "workers-ai/@cf/x/y" {
		t.Errorf("gateway endpoint: %s %s", u, model)
	}

	wp.Gateway = ""
	if u, model := endpoint(&ModelConfig{ID: "@cf/x/y", provider: wp}); u != "https://api.cloudflare.com/client/v4/accounts/acc/ai/v1/chat/completions" || model != "@cf/x/y" {
		t.Errorf("direct endpoint: %s %s", u, model)
	}
}

func TestAIConfig(t *testing.T) {
	a := &AIConfig{
		Enabled: true,
		Providers: map[string]*ProviderConfig{
			"cloudflare": {Type: "workers-ai", AccountID: "acc", APIKey: "k"},
			"deepseek":   {Type: "openai", BaseURL: "https://api.deepseek.com/", APIKey: "k"},
		},
		Models: []*ModelConfig{
			{ID: "@cf/openai/gpt-oss-120b", Provider: "cloudflare"},
			{ID: "deepseek-chat", Provider: "deepseek", Mode: "json"},
		},
		DefaultModel: "deepseek-chat",
	}

	if err := a.setDefaults(); err != nil {
		t.Fatal(err)
	}

	if a.DefaultModel != "deepseek:deepseek-chat" || a.Models[0].Label != "gpt-oss-120b" || a.Models[0].Mode != "tools" ||
		a.Providers["deepseek"].BaseURL != "https://api.deepseek.com" || a.DailyBudgetUSD != 2.20 {
		t.Errorf("defaults: %+v", a)
	}

	a.Models = append(a.Models, &ModelConfig{ID: "x", Provider: "nope"})
	if a.setDefaults() == nil {
		t.Error("unknown provider accepted")
	}
}

func TestJudge(t *testing.T) {
	tbl := func(rows ...string) *Table {
		t := &Table{}
		for _, r := range rows {
			t.Data = append(t.Data, json.RawMessage(r))
		}

		return t
	}

	ref := tbl(`["A","1000"]`, `["B","500"]`)
	panels := []PanelResult{{Panel: Panel{SQL: "x cert_fqdns"}, Table: tbl(`["B","503","extra"]`, `["A","1004","extra"]`)}}

	if ok, why := judge(evalCase{Approx: true}, ref, panels); !ok {
		t.Errorf("approx unordered: %s", why)
	}

	if ok, _ := judge(evalCase{Approx: true, Ordered: true}, ref, panels); ok {
		t.Error("order ignored")
	}

	if ok, _ := judge(evalCase{}, ref, panels); ok {
		t.Error("exact compare passed different numbers")
	}

	if ok, _ := judge(evalCase{Approx: true, MustUse: []string{"cert_orgs"}}, ref, panels); ok {
		t.Error("must_use ignored")
	}
}

func TestStoreAI(t *testing.T) {
	s, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	_ = s.Invite("a@example.com", "test")

	if s.UserAI("a@example.com") {
		t.Error("AI on by default")
	}

	if err := s.SetAI("a@example.com", true); err != nil || !s.UserAI("a@example.com") {
		t.Errorf("SetAI: %v", err)
	}

	if s.SetAI("b@example.com", true) == nil {
		t.Error("SetAI on unknown user")
	}

	id, err := s.SaveRun(&AIRun{Email: "a@example.com", Model: "m", Question: "q", Status: "ok",
		Spec: &Dashboard{Title: "T"}, Usage: Usage{In: 10, Out: 5, CostUSD: 0.5}})
	if err != nil {
		t.Fatal(err)
	}

	if r, err := s.Run(id, "a@example.com"); err != nil || r.Spec.Title != "T" {
		t.Errorf("Run: %v %+v", err, r)
	}

	if _, err := s.Run(id, "other@example.com"); err == nil {
		t.Error("another user's run returned")
	}

	if n, _ := s.QuestionsToday("a@example.com"); n != 1 {
		t.Errorf("QuestionsToday: %d", n)
	}

	if v, _ := s.SpentToday(); v != 0.5 {
		t.Errorf("SpentToday: %v", v)
	}
}
