package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed static templates
var assets embed.FS

type Server struct {
	cfg    *Config
	store  *Store
	mailer *Mailer
	ch     *CH
	tmpl   *template.Template

	limiter *limiter

	schemaMu   sync.Mutex
	schema     []byte
	schemaTime time.Time

	// agent answers questions on the Ask page; nil when it is off.
	agent *Agent

	// certs downloads full certificates for the detail view.
	certs *certFetcher
}

type ctxKey struct{}

// Sign-in links from the login form last 15 minutes; invitations longer.
const (
	loginLinkValid  = 15 * time.Minute
	inviteLinkValid = 72 * time.Hour
	cookieName      = "cw_session"
)

func newServer(cfg *Config, store *Store) (*Server, error) {
	tmpl, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}

	ch, err := newCH(cfg.ClickHouse)
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:     cfg,
		store:   store,
		mailer:  &Mailer{cfg: cfg.SMTP},
		ch:      ch,
		tmpl:    tmpl,
		limiter: newLimiter(10, 15*time.Minute),
		certs:   newCertFetcher(cfg.Certs, store),
	}

	if cfg.AI.Enabled {
		s.agent = newAgent(cfg, ch)

		// A model's queries run as this ClickHouse user, so it must only be
		// able to read the database.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := ch.checkGrants(ctx, cfg.ClickHouse.Database)

		cancel()

		switch {
		case err == nil:
		case cfg.AI.AllowBroadGrants:
			log.Printf("WARNING: %v (allowed by ai.allow_broad_grants)", err)
		default:
			log.Printf("The Ask page is OFF: %v. Use a ClickHouse user with only SELECT on the database, or set ai.allow_broad_grants for testing.", err)

			s.agent = nil
		}
	}

	return s, nil
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	static, _ := fs.Sub(assets, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheFor(http.FileServerFS(static))))

	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginSubmit)
	mux.HandleFunc("GET /auth", s.authPage)
	mux.HandleFunc("POST /auth", s.authSubmit)
	mux.HandleFunc("POST /logout", s.logout)

	mux.Handle("GET /{$}", s.page("search.html"))
	mux.Handle("GET /sql", s.page("sql.html"))
	mux.Handle("GET /ask", s.auth(http.HandlerFunc(s.askPage)))
	mux.Handle("GET /cert", s.auth(http.HandlerFunc(s.certPage)))
	mux.Handle("GET /cert.pem", s.auth(http.HandlerFunc(s.certPEM)))
	mux.Handle("GET /api/cert", s.api(s.apiCert))
	mux.Handle("GET /api/cert/raw", s.api(s.apiCertRaw))
	mux.Handle("GET /api/ask/config", s.api(s.apiAskConfig))
	mux.Handle("POST /api/ask", s.auth(http.HandlerFunc(s.apiAsk)))
	mux.Handle("POST /api/ask/feedback", s.api(s.apiAskFeedback))

	mux.Handle("GET /api/config", s.api(s.apiConfig))
	mux.Handle("POST /api/search", s.api(s.apiSearch))
	mux.Handle("POST /api/count", s.api(s.apiCount))
	mux.Handle("POST /api/summary", s.api(s.apiSummary))
	mux.Handle("POST /api/pivot", s.api(s.apiPivot))
	mux.Handle("POST /api/sql", s.api(s.apiSQL))
	mux.Handle("GET /api/schema", s.api(s.apiSchema))
	mux.Handle("POST /export", s.auth(http.HandlerFunc(s.export)))

	return s.secure(mux)
}

// secure sets security headers on every response and refuses POSTs from
// other sites.
func (s *Server) secure(next http.Handler) http.Handler {
	public, _ := url.Parse(s.cfg.PublicURL)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// Sign-in links carry their token in the URL; keep it from leaking
		// to other sites. (no-referrer would also make browsers send
		// "Origin: null" with form posts, which the check below refuses.)
		h.Set("Referrer-Policy", "same-origin")

		if r.Method == http.MethodPost {
			if o := r.Header.Get("Origin"); o != "" {
				ou, err := url.Parse(o)
				if err != nil || (ou.Host != r.Host && ou.Host != public.Host) {
					http.Error(w, "cross-site request refused", http.StatusForbidden)
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func cacheFor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=300")
		next.ServeHTTP(w, r)
	})
}

// user returns the signed-in user, or "".
func (s *Server) user(r *http.Request) string {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return ""
	}

	email, err := s.store.SessionUser(c.Value)
	if err != nil {
		if !errors.Is(err, errNoUser) {
			log.Printf("session lookup: %v", err)
		}

		return ""
	}

	return email
}

func userOf(r *http.Request) string {
	u, _ := r.Context().Value(ctxKey{}).(string)
	return u
}

// auth lets signed-in users through. Others get 401, or for pages, the
// sign-in form.
func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email := s.user(r)
		if email == "" {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Your session has ended. Reload the page to sign in again."})
				return
			}

			http.Redirect(w, r, "/login", http.StatusSeeOther)

			return
		}

		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, email)))
	})
}

func (s *Server) page(name string) http.Handler {
	return s.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.render(w, name, map[string]any{"User": userOf(r), "Path": r.URL.Path, "AI": s.aiAllowed(userOf(r))})
	}))
}

var pageTitles = map[string]string{
	"login.html":  "Sign in",
	"auth.html":   "Sign in",
	"search.html": "Search",
	"sql.html":    "SQL",
	"ask.html":    "Ask",
	"cert.html":   "Certificate",
}

func (s *Server) render(w http.ResponseWriter, name string, data map[string]any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data["Title"] = pageTitles[name]

	if err := s.tmpl.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("template %s: %v", name, err)
	}
}

// api wraps a JSON handler: it decodes nothing itself, but writes the
// returned value or error.
func (s *Server) api(fn func(r *http.Request) (any, error)) http.Handler {
	return s.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

		v, err := fn(r)
		if err != nil {
			status := http.StatusBadRequest

			var ce *chError
			if !errors.As(err, &ce) && !errors.Is(err, errBadRequest) {
				if r.Context().Err() != nil {
					return
				}

				log.Printf("%s %s: %v", userOf(r), r.URL.Path, err)

				status = http.StatusBadGateway
			}

			writeJSON(w, status, map[string]string{"error": err.Error()})

			return
		}

		writeJSON(w, http.StatusOK, v)
	}))
}

var errBadRequest = errors.New("bad request")

type badRequest struct{ msg string }

func (e badRequest) Error() string   { return e.msg }
func (e badRequest) Is(t error) bool { return t == errBadRequest }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// clientIP is the address used for rate limiting and logs.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.BehindProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}

	return host
}

// --- Sign-in ---------------------------------------------------------------

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.user(r) != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	s.render(w, "login.html", map[string]any{})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	sent := map[string]any{"Sent": true}

	if !s.limiter.allow(ip) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, "login.html", map[string]any{"Error": "Too many sign-in requests. Try again in a few minutes."})

		return
	}

	email, err := normalizeEmail(r.FormValue("email"))
	if err != nil {
		s.render(w, "login.html", map[string]any{"Error": "Enter your email address."})
		return
	}

	// The response is the same whether or not the address is invited, so
	// the form cannot be used to find out who has access.
	ok, err := s.store.activeUser(email)
	if err != nil {
		log.Printf("login %s: %v", email, err)
	}

	if !ok {
		log.Printf("sign-in link requested for %s from %s: not invited", email, ip)
		s.render(w, "login.html", sent)

		return
	}

	if n, err := s.store.recentLinks(email, time.Now().Add(-time.Hour)); err != nil || n >= 5 {
		log.Printf("sign-in link for %s from %s not sent: %d links in the last hour", email, ip, n)
		s.render(w, "login.html", sent)

		return
	}

	token, err := s.store.NewLoginToken(email, loginLinkValid)
	if err != nil {
		log.Printf("login %s: %v", email, err)
		s.render(w, "login.html", map[string]any{"Error": "Something went wrong. Try again."})

		return
	}

	link := s.cfg.PublicURL + "/auth?t=" + token

	go func() {
		err := s.mailer.sendLink(email, "Your certstream sign-in link",
			"Use this link to sign in to certstream:", link, loginLinkValid)
		if err != nil {
			log.Printf("sending sign-in link to %s: %v", email, err)
		} else {
			log.Printf("sign-in link sent to %s (requested from %s)", email, ip)
		}
	}()

	s.render(w, "login.html", sent)
}

// authPage asks for a click before using the link: mail scanners that open
// links would otherwise use it up before the user does.
func (s *Server) authPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("t")
	w.Header().Set("Cache-Control", "no-store")

	email, err := s.store.PeekLoginToken(token)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		s.render(w, "login.html", map[string]any{"Error": "That sign-in link has expired or has already been used. Ask for a new one below."})

		return
	}

	s.render(w, "auth.html", map[string]any{"Email": email, "Token": token})
}

func (s *Server) authSubmit(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if !s.limiter.allow(ip) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, "login.html", map[string]any{"Error": "Too many attempts. Try again in a few minutes."})

		return
	}

	lifetime := time.Duration(s.cfg.SessionDays) * 24 * time.Hour

	client := ip + " " + r.UserAgent()
	if len(client) > 300 {
		client = client[:300]
	}

	session, email, err := s.store.UseLoginToken(r.FormValue("t"), client, lifetime)
	if err != nil {
		if !errors.Is(err, errNoUser) {
			log.Printf("sign-in from %s: %v", ip, err)
		}

		w.WriteHeader(http.StatusBadRequest)
		s.render(w, "login.html", map[string]any{"Error": "That sign-in link has expired or has already been used. Ask for a new one below."})

		return
	}

	log.Printf("%s signed in from %s", email, ip)

	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    session,
		Path:     "/",
		MaxAge:   int(lifetime.Seconds()),
		HttpOnly: true,
		Secure:   s.cfg.secureCookie(),
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		_ = s.store.EndSession(c.Value)
	}

	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.cfg.secureCookie(), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// limiter allows each key n events per window.
type limiter struct {
	mu     sync.Mutex
	n      int
	window time.Duration
	seen   map[string][]time.Time
}

func newLimiter(n int, window time.Duration) *limiter {
	return &limiter{n: n, window: window, seen: map[string][]time.Time{}}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	cut := now.Add(-l.window)

	// Forget idle keys now and then so the map stays small.
	if len(l.seen) > 10000 {
		for k, ts := range l.seen {
			if len(ts) == 0 || ts[len(ts)-1].Before(cut) {
				delete(l.seen, k)
			}
		}
	}

	ts := l.seen[key]
	for len(ts) > 0 && ts[0].Before(cut) {
		ts = ts[1:]
	}

	if len(ts) >= l.n {
		l.seen[key] = ts
		return false
	}

	l.seen[key] = append(ts, now)

	return true
}

// --- API -------------------------------------------------------------------

func decode(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return badRequest{"invalid request: " + err.Error()}
	}

	return nil
}

// searchErr marks errors in building a search as the user's to fix.
func searchErr(err error) error {
	if err == nil {
		return nil
	}

	return badRequest{err.Error()}
}

type dimInfo struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Time  bool   `json:"time,omitempty"`
}

func (s *Server) apiConfig(r *http.Request) (any, error) {
	dims := make([]dimInfo, 0, len(dimensionOrder))
	for _, id := range dimensionOrder {
		d := dimensions[id]
		dims = append(dims, dimInfo{ID: id, Label: d.Label, Time: d.Time})
	}

	return map[string]any{
		"user":        userOf(r),
		"dims":        dims,
		"page_rows":   s.cfg.Limits.PageRows,
		"sql_rows":    s.cfg.Limits.SQLRows,
		"export_rows": s.cfg.Limits.ExportRows,
		"database":    s.cfg.ClickHouse.Database,
	}, nil
}

func (s *Server) searchRequest(r *http.Request) (*SearchRequest, error) {
	req := &SearchRequest{}
	if err := decode(r, req); err != nil {
		return nil, err
	}

	return req, nil
}

func (s *Server) apiSearch(r *http.Request) (any, error) {
	req, err := s.searchRequest(r)
	if err != nil {
		return nil, err
	}

	limit := s.cfg.Limits.PageRows
	if req.Limit > 0 {
		limit = min(req.Limit, limit)
	}

	q, err := req.rowsQuery(s.cfg.ClickHouse.Database, limit)
	if err != nil {
		return nil, searchErr(err)
	}

	t, err := s.ch.readTable(r.Context(), q.SQL, q.Params, userOf(r), limit)
	if err != nil {
		return nil, err
	}

	return map[string]any{"table": t, "searched": req.Normalized()}, nil
}

func (s *Server) apiCount(r *http.Request) (any, error) {
	req, err := s.searchRequest(r)
	if err != nil {
		return nil, err
	}

	q, err := req.countQuery(s.cfg.ClickHouse.Database)
	if err != nil {
		return nil, searchErr(err)
	}

	return s.ch.readTable(r.Context(), q.SQL, q.Params, userOf(r), 1)
}

func (s *Server) apiSummary(r *http.Request) (any, error) {
	req, err := s.searchRequest(r)
	if err != nil {
		return nil, err
	}

	q, err := req.summaryQuery(s.cfg.ClickHouse.Database)
	if err != nil {
		return nil, searchErr(err)
	}

	return s.ch.readTable(r.Context(), q.SQL, q.Params, userOf(r), 1000)
}

// Pivot is a two-way count table.
type Pivot struct {
	Rows      []string  `json:"rows"`
	Cols      []string  `json:"cols"`
	Cells     [][]int64 `json:"cells"`
	RowTotals []int64   `json:"row_totals"`
	ColTotals []int64   `json:"col_totals"`
	Total     int64     `json:"total"`
	Truncated bool      `json:"truncated,omitempty"`
}

const (
	pivotRows = 30
	pivotCols = 12
)

func (s *Server) apiPivot(r *http.Request) (any, error) {
	req, err := s.searchRequest(r)
	if err != nil {
		return nil, err
	}

	q, err := req.pivotQuery(s.cfg.ClickHouse.Database)
	if err != nil {
		return nil, searchErr(err)
	}

	t, err := s.ch.readTable(r.Context(), q.SQL, q.Params, userOf(r), 200000)
	if err != nil {
		return nil, err
	}

	type cell struct {
		r, c string
		n    int64
	}

	cells := make([]cell, 0, len(t.Data))

	for _, raw := range t.Data {
		var row []any
		if err := json.Unmarshal(raw, &row); err != nil || len(row) != 3 {
			continue
		}

		cells = append(cells, cell{cellString(row[0]), cellString(row[1]), toInt(row[2])})
	}

	p := foldPivot(len(cells), func(i int) (string, string, int64) { return cells[i].r, cells[i].c, cells[i].n },
		dimensions[req.Dim].Time, dimensions[req.ColDim].Time)
	p.Truncated = t.Truncated

	return p, nil
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case string:
		var n int64
		_ = json.Unmarshal([]byte(x), &n)

		return n
	}

	return 0
}

// foldPivot keeps the largest rows and columns (or for dates, the latest)
// and adds up the rest as "Other".
func foldPivot(n int, at func(int) (string, string, int64), rowTime, colTime bool) *Pivot {
	rowTot, colTot := map[string]int64{}, map[string]int64{}

	var total int64

	for i := range n {
		r, c, v := at(i)
		rowTot[r] += v
		colTot[c] += v
		total += v
	}

	rows := topKeys(rowTot, pivotRows, rowTime)
	cols := topKeys(colTot, pivotCols, colTime)

	ri := indexOf(rows)
	ci := indexOf(cols)

	if len(rowTot) > len(rows) {
		rows = append(rows, "Other")
	}

	if len(colTot) > len(cols) {
		cols = append(cols, "Other")
	}

	p := &Pivot{Rows: rows, Cols: cols, Total: total, RowTotals: make([]int64, len(rows)), ColTotals: make([]int64, len(cols))}
	p.Cells = make([][]int64, len(rows))

	for i := range p.Cells {
		p.Cells[i] = make([]int64, len(cols))
	}

	for i := range n {
		r, c, v := at(i)

		x, ok := ri[r]
		if !ok {
			x = len(rows) - 1
		}

		y, ok := ci[c]
		if !ok {
			y = len(cols) - 1
		}

		p.Cells[x][y] += v
		p.RowTotals[x] += v
		p.ColTotals[y] += v
	}

	return p
}

func topKeys(tot map[string]int64, n int, byValue bool) []string {
	keys := make([]string, 0, len(tot))
	for k := range tot {
		keys = append(keys, k)
	}

	if byValue {
		// The latest n, oldest first.
		sort.Strings(keys)

		if len(keys) > n {
			keys = keys[len(keys)-n:]
		}

		return keys
	}

	sort.Slice(keys, func(i, j int) bool {
		if tot[keys[i]] != tot[keys[j]] {
			return tot[keys[i]] > tot[keys[j]]
		}

		return keys[i] < keys[j]
	})

	if len(keys) > n {
		keys = keys[:n]
	}

	return keys
}

func indexOf(keys []string) map[string]int {
	m := make(map[string]int, len(keys))
	for i, k := range keys {
		m[k] = i
	}

	return m
}

// cleanSQL trims a query for running: whitespace and trailing semicolons.
func cleanSQL(sql string) string {
	sql = strings.TrimSpace(sql)
	for strings.HasSuffix(sql, ";") {
		sql = strings.TrimSpace(strings.TrimSuffix(sql, ";"))
	}

	return sql
}

func (s *Server) apiSQL(r *http.Request) (any, error) {
	var req struct {
		SQL string `json:"sql"`
	}

	if err := decode(r, &req); err != nil {
		return nil, err
	}

	sql := cleanSQL(req.SQL)
	if sql == "" {
		return nil, badRequest{"enter a query"}
	}

	log.Printf("%s ran SQL: %s", userOf(r), oneLine(sql, 500))

	return s.ch.readTable(r.Context(), sql, nil, userOf(r), s.cfg.Limits.SQLRows)
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = s[:n] + "…"
	}

	return s
}

// export downloads search or SQL results. It is a form POST so that the
// browser saves the response as a file.
func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	format := r.FormValue("format")
	if format != "xlsx" {
		format = "csv"
	}

	var (
		sql    string
		params url.Values
		name   string
	)

	if raw := r.FormValue("search"); raw != "" {
		req := &SearchRequest{}
		if err := json.Unmarshal([]byte(raw), req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}

		// An export starts at the top, not at the page last loaded.
		req.Offset = 0

		q, err := req.rowsQuery(s.cfg.ClickHouse.Database, s.cfg.Limits.ExportRows)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		sql, params = q.SQL, q.Params
		name = "certs-" + fileSafe(req.Normalized())
	} else {
		sql = cleanSQL(r.FormValue("sql"))
		if sql == "" {
			http.Error(w, "enter a query", http.StatusBadRequest)
			return
		}

		name = "query"
	}

	log.Printf("%s exported %s: %s", userOf(r), format, oneLine(sql, 300))

	if err := s.ch.export(r.Context(), w, format, name, sql, params, userOf(r), s.cfg.Limits.ExportRows); err != nil {
		// Before any output the error can still be shown as a page.
		w.Header().Del("Content-Disposition")
		http.Error(w, "Export failed: "+err.Error(), http.StatusBadRequest)
	}
}

func fileSafe(s string) string {
	var b strings.Builder

	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}

		if b.Len() >= 60 {
			break
		}
	}

	return b.String()
}

// apiSchema lists tables, columns and functions for SQL completion. It is
// cached for ten minutes.
func (s *Server) apiSchema(r *http.Request) (any, error) {
	s.schemaMu.Lock()
	defer s.schemaMu.Unlock()

	if s.schema != nil && time.Since(s.schemaTime) < 10*time.Minute {
		return json.RawMessage(s.schema), nil
	}

	ctx := r.Context()
	user := userOf(r)

	cols, err := s.ch.readTable(ctx, `SELECT database, table, name, type, comment FROM system.columns
		WHERE database NOT IN ('INFORMATION_SCHEMA', 'information_schema')
		ORDER BY database = 'system', database, table, position`, nil, user, 100000)
	if err != nil {
		return nil, err
	}

	funcs, err := s.ch.readTable(ctx, `SELECT name, is_aggregate FROM system.functions WHERE alias_to = '' ORDER BY name`, nil, user, 20000)
	if err != nil {
		funcs = &Table{}
	}

	b, err := json.Marshal(map[string]any{
		"database":  s.cfg.ClickHouse.Database,
		"columns":   cols.Data,
		"functions": funcs.Data,
	})
	if err != nil {
		return nil, err
	}

	s.schema, s.schemaTime = b, time.Now()

	return json.RawMessage(b), nil
}
