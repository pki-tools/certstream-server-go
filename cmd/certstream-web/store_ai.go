package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const aiSchema = `
CREATE TABLE IF NOT EXISTS ai_runs (
	id                INTEGER PRIMARY KEY,
	email             TEXT NOT NULL,
	created           INTEGER NOT NULL,
	model             TEXT NOT NULL,
	question          TEXT NOT NULL,
	parent_id         INTEGER,
	spec              TEXT,
	steps             TEXT,
	prompt_tokens     INTEGER NOT NULL DEFAULT 0,
	completion_tokens INTEGER NOT NULL DEFAULT 0,
	cost_usd          REAL NOT NULL DEFAULT 0,
	millis            INTEGER NOT NULL DEFAULT 0,
	status            TEXT NOT NULL,
	error             TEXT NOT NULL DEFAULT '',
	feedback          INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ai_runs_email ON ai_runs (email, created);
CREATE INDEX IF NOT EXISTS ai_runs_created ON ai_runs (created);
`

// migrateAI adds the AI tables and the users.ai flag to older databases.
func (s *Store) migrateAI() error {
	if _, err := s.db.Exec(aiSchema); err != nil {
		return err
	}

	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM pragma_table_info('users') WHERE name = 'ai'`).Scan(&n); err != nil {
		return err
	}

	if n == 0 {
		_, err := s.db.Exec(`ALTER TABLE users ADD COLUMN ai INTEGER NOT NULL DEFAULT 0`)
		return err
	}

	return nil
}

// SetAI gives or takes away a user's access to the Ask page.
func (s *Store) SetAI(email string, on bool) error {
	res, err := s.db.Exec(`UPDATE users SET ai = ? WHERE email = ?`, on, email)
	if err != nil {
		return err
	}

	if n, _ := res.RowsAffected(); n == 0 {
		return errNoUser
	}

	return nil
}

func (s *Store) UserAI(email string) bool {
	var on bool
	_ = s.db.QueryRow(`SELECT ai FROM users WHERE email = ? AND disabled = 0`, email).Scan(&on)

	return on
}

// AIRun is one question asked on the Ask page.
type AIRun struct {
	ID       int64
	Email    string
	Model    string
	Question string
	ParentID int64
	Spec     *Dashboard
	Steps    []Step
	Usage    Usage
	Status   string // ok, error
	Error    string
}

func (s *Store) SaveRun(r *AIRun) (int64, error) {
	var spec, steps []byte
	if r.Spec != nil {
		spec, _ = json.Marshal(r.Spec)
	}

	steps, _ = json.Marshal(r.Steps)

	var parent any
	if r.ParentID > 0 {
		parent = r.ParentID
	}

	res, err := s.db.Exec(`INSERT INTO ai_runs (email, created, model, question, parent_id, spec, steps,
		prompt_tokens, completion_tokens, cost_usd, millis, status, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Email, time.Now().Unix(), r.Model, r.Question, parent, string(spec), string(steps),
		r.Usage.In, r.Usage.Out, r.Usage.CostUSD, r.Usage.Millis, r.Status, r.Error)
	if err != nil {
		return 0, err
	}

	return res.LastInsertId()
}

// Run returns one of email's runs, for a follow-up question.
func (s *Store) Run(id int64, email string) (*AIRun, error) {
	r := &AIRun{ID: id}

	var spec sql.NullString

	err := s.db.QueryRow(`SELECT email, model, question, spec, status FROM ai_runs WHERE id = ? AND email = ?`, id, email).
		Scan(&r.Email, &r.Model, &r.Question, &spec, &r.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("no such earlier question")
	}

	if err != nil {
		return nil, err
	}

	if spec.Valid && spec.String != "" {
		r.Spec = &Dashboard{}
		_ = json.Unmarshal([]byte(spec.String), r.Spec)
	}

	return r, nil
}

func (s *Store) SetFeedback(id int64, email string, v int) error {
	_, err := s.db.Exec(`UPDATE ai_runs SET feedback = ? WHERE id = ? AND email = ?`, v, id, email)
	return err
}

// startOfDay is midnight UTC today, when quotas reset.
func startOfDay() int64 {
	return time.Now().UTC().Truncate(24 * time.Hour).Unix()
}

// QuestionsToday counts email's questions since midnight UTC.
func (s *Store) QuestionsToday(email string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM ai_runs WHERE email = ? AND created >= ?`, email, startOfDay()).Scan(&n)

	return n, err
}

// SpentToday adds up the estimated cost of today's questions.
func (s *Store) SpentToday() (float64, error) {
	var v float64
	err := s.db.QueryRow(`SELECT coalesce(sum(cost_usd), 0) FROM ai_runs WHERE created >= ?`, startOfDay()).Scan(&v)

	return v, err
}

// UsageRow is one line of the ai-usage report.
type UsageRow struct {
	Key                   string
	Questions, OK, Errors int
	In, Out               int64
	CostUSD               float64
	AvgSeconds            float64
	Good, Bad             int
}

// Usage reports questions since t, grouped by model or by user.
func (s *Store) Usage(since time.Time, byUser bool) ([]UsageRow, error) {
	col := "model"
	if byUser {
		col = "email"
	}

	rows, err := s.db.Query(`SELECT `+col+`, count(*), sum(status = 'ok'), sum(status != 'ok'),
		sum(prompt_tokens), sum(completion_tokens), sum(cost_usd), avg(millis) / 1000.0,
		sum(feedback > 0), sum(feedback < 0)
		FROM ai_runs WHERE created >= ? GROUP BY `+col+` ORDER BY count(*) DESC`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []UsageRow

	for rows.Next() {
		var r UsageRow
		if err := rows.Scan(&r.Key, &r.Questions, &r.OK, &r.Errors, &r.In, &r.Out, &r.CostUSD, &r.AvgSeconds, &r.Good, &r.Bad); err != nil {
			return nil, err
		}

		out = append(out, r)
	}

	return out, rows.Err()
}
