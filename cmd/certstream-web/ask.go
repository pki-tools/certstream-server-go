package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"unicode/utf8"
)

// aiAllowed reports whether a user may use the Ask page.
func (s *Server) aiAllowed(email string) bool {
	return s.agent != nil && email != "" && s.store.UserAI(email)
}

func (s *Server) askPage(w http.ResponseWriter, r *http.Request) {
	if !s.aiAllowed(userOf(r)) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	s.render(w, "ask.html", map[string]any{"User": userOf(r), "Path": r.URL.Path, "AI": true})
}

var errNoAI = badRequest{"The Ask page is not enabled for your account."}

type modelInfo struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

func (s *Server) apiAskConfig(r *http.Request) (any, error) {
	user := userOf(r)
	if !s.aiAllowed(user) {
		return nil, errNoAI
	}

	models := make([]modelInfo, len(s.cfg.AI.Models))
	for i, m := range s.cfg.AI.Models {
		models[i] = modelInfo{Key: m.Key(), Label: m.Label}
	}

	used, _ := s.store.QuestionsToday(user)

	return map[string]any{
		"models":        models,
		"default_model": s.cfg.AI.DefaultModel,
		"daily_limit":   s.cfg.AI.DailyQuestionsPerUser,
		"used_today":    used,
		"export_rows":   s.cfg.Limits.ExportRows,
	}, nil
}

type askRequest struct {
	Question string `json:"question"`
	Model    string `json:"model"`
	ParentID int64  `json:"parent_id"`
}

// apiAsk answers a question, streaming progress events as JSON lines.
func (s *Server) apiAsk(w http.ResponseWriter, r *http.Request) {
	user := userOf(r)

	fail := func(status int, msg string) {
		writeJSON(w, status, map[string]string{"error": msg})
	}

	if !s.aiAllowed(user) {
		fail(http.StatusForbidden, errNoAI.Error())
		return
	}

	var req askRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		fail(http.StatusBadRequest, "invalid request")
		return
	}

	question := strings.TrimSpace(req.Question)
	if question == "" {
		fail(http.StatusBadRequest, "Ask a question first.")
		return
	}

	if utf8.RuneCountInString(question) > 2000 {
		fail(http.StatusBadRequest, "Keep the question under 2,000 characters.")
		return
	}

	m := s.cfg.AI.model(req.Model)
	if m == nil {
		fail(http.StatusBadRequest, "Unknown model.")
		return
	}

	if n, err := s.store.QuestionsToday(user); err != nil || n >= s.cfg.AI.DailyQuestionsPerUser {
		fail(http.StatusTooManyRequests, fmt.Sprintf("You have used today's %d questions. The limit resets at midnight UTC.", s.cfg.AI.DailyQuestionsPerUser))
		return
	}

	if spent, err := s.store.SpentToday(); err != nil || spent >= s.cfg.AI.DailyBudgetUSD {
		fail(http.StatusTooManyRequests, "Today's budget for questions has been used up. It resets at midnight UTC.")
		return
	}

	var prev *Previous

	if req.ParentID > 0 {
		run, err := s.store.Run(req.ParentID, user)
		if err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}

		prev = &Previous{Question: run.Question, Dashboard: run.Spec}
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("X-Accel-Buffering", "no") // let nginx pass events through at once
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)

	var mu sync.Mutex

	emit := func(e Event) {
		mu.Lock()
		defer mu.Unlock()

		_ = enc.Encode(e)

		if flusher != nil {
			flusher.Flush()
		}
	}

	res, err := s.agent.Ask(r.Context(), user, m, question, prev, emit)

	run := &AIRun{Email: user, Model: m.Key(), Question: question, ParentID: req.ParentID, Status: "ok"}
	if res != nil {
		run.Spec, run.Steps, run.Usage = res.Dashboard, res.Steps, res.Usage
	}

	if err != nil {
		run.Status, run.Error = "error", err.Error()
	}

	id, serr := s.store.SaveRun(run)
	if serr != nil {
		log.Printf("saving AI run: %v", serr)
	}

	log.Printf("%s asked %s (%s, %d calls, %d+%d tokens, $%.4f, %.1fs): %s",
		user, m.Key(), run.Status, run.Usage.Calls, run.Usage.In, run.Usage.Out, run.Usage.CostUSD,
		float64(run.Usage.Millis)/1000, oneLine(question, 200))

	if err != nil {
		if r.Context().Err() == nil {
			emit(Event{Type: "error", Error: err.Error(), RunID: id})
		}

		return
	}

	emit(Event{Type: "dashboard", Title: res.Dashboard.Title, Answer: res.Dashboard.Answer})

	for i := range res.Panels {
		emit(Event{Type: "panel", Index: i, Panel: &res.Panels[i]})
	}

	emit(Event{Type: "done", RunID: id, Model: m.Label, Usage: &res.Usage})
}

func (s *Server) apiAskFeedback(r *http.Request) (any, error) {
	user := userOf(r)
	if !s.aiAllowed(user) {
		return nil, errNoAI
	}

	var req struct {
		RunID int64 `json:"run_id"`
		Value int   `json:"value"`
	}

	if err := decode(r, &req); err != nil {
		return nil, err
	}

	return map[string]bool{"ok": true}, s.store.SetFeedback(req.RunID, user, max(-1, min(1, req.Value)))
}
