// Package web serves remora's UI and JSON API.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"hash/fnv"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DrSlifer/remora/internal/adguard"
	"github.com/DrSlifer/remora/internal/store"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Store is the part of store.Store the UI reads.
type Store interface {
	Search(ctx context.Context, f store.Filter) ([]store.Record, error)
	Labels(ctx context.Context, since time.Time) ([]store.LabelStats, error)
	TopDomains(ctx context.Context, label string, since time.Time, limit int) ([]store.DomainCount, error)
	AllLabels(ctx context.Context) ([]string, error)
}

// Status describes what remora is doing, for the page footer.
type Status struct {
	Bridges        int
	AdGuardEnabled bool
	LastPoll       time.Time
	PollErrors     uint64
	Dropped        uint64
	// MatchDeadline is how long a captured query waits for its AdGuard
	// entry before it counts as not in AdGuard's log.
	MatchDeadline time.Duration
	// AdGuardIPs are AdGuard's addresses. Queries sent anywhere else get a
	// "sent to" note.
	AdGuardIPs []string
}

// Server is the HTTP handler.
type Server struct {
	store  Store
	auth   *Auth // nil when REMORA_AUTH=none
	status func() Status
	log    *slog.Logger
	tmpl   map[string]*template.Template
	mux    *http.ServeMux
}

// New builds the server. auth may be nil to disable login.
func New(st Store, auth *Auth, status func() Status, log *slog.Logger) *Server {
	s := &Server{store: st, auth: auth, status: status, log: log, mux: http.NewServeMux()}
	s.tmpl = map[string]*template.Template{}
	funcs := template.FuncMap{
		"hue":      hue,
		"clock":    clock,
		"ms":       ms,
		"ago":      ago,
		"pct":      pct,
		"join":     strings.Join,
		"answers":  answers,
		"withq":    withQuery,
		"agState":  agState,
		"sentTo":   sentTo,
		"reason":   adguard.ReasonText,
		"rangeOpt": func() []string { return []string{"1h", "24h", "7d", "30d"} },
		"resultOpts": func() []option {
			return []option{
				{Value: "", Label: "All results"},
				{Value: store.StatusAllowed, Label: "Allowed"},
				{Value: store.StatusBlocked, Label: "Blocked"},
				{Value: store.StatusErrored, Label: "Errored"},
				{Value: store.StatusNXDomain, Label: "NXDOMAIN", Group: "Errored, by kind"},
				{Value: store.StatusServFail, Label: "SERVFAIL"},
				{Value: store.StatusRefused, Label: "REFUSED"},
				{Value: store.StatusNoAnswer, Label: "No answer", EndGroup: true},
			}
		},
		"adguardOpts": func() []option {
			return []option{
				{Value: "", Label: "All"},
				{Value: store.AdGuardMatched, Label: "Matched"},
				{Value: store.AdGuardWaiting, Label: "Waiting for AdGuard"},
				{Value: store.AdGuardMissing, Label: "Not in AdGuard"},
				{Value: store.AdGuardOnly, Label: "AdGuard only"},
			}
		},
	}
	for _, page := range []string{"queries", "containers", "login"} {
		s.tmpl[page] = template.Must(template.New("").Funcs(funcs).ParseFS(assets, "templates/layout.html", "templates/"+page+".html"))
	}
	static, _ := fs.Sub(assets, "static")
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	s.mux.HandleFunc("GET /login", s.loginPage)
	s.mux.HandleFunc("POST /login", s.loginSubmit)
	s.mux.HandleFunc("POST /logout", s.logout)
	s.mux.Handle("GET /{$}", s.protect(s.queries))
	s.mux.Handle("GET /containers", s.protect(s.containers))
	s.mux.Handle("GET /api/queries", s.protect(s.apiQueries))
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) protect(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.auth != nil && !s.auth.valid(r) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				http.Error(w, "login required", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		h(w, r)
	})
}

type pageData struct {
	Page     string
	Auth     bool
	Status   Status
	Error    string
	Next     string
	Filter   filterView
	Labels   []string
	Records  []store.Record
	OlderURL string
	Stats    []store.LabelStats
	Selected string
	Top      []store.DomainCount
	Total    store.LabelStats
}

// option is one entry in a filter dropdown. Group opens an <optgroup>
// before it; EndGroup closes one after it.
type option struct {
	Value, Label, Group string
	EndGroup            bool
}

type filterView struct {
	Label, Domain, Status, AdGuard, Range string
	Live                                  bool
}

func (s *Server) currentStatus() Status {
	if s.status == nil {
		return Status{}
	}
	return s.status()
}

func (s *Server) render(w http.ResponseWriter, page string, d pageData) {
	d.Page = page
	d.Auth = s.auth != nil
	d.Status = s.currentStatus()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl[page].ExecuteTemplate(w, "layout", d); err != nil {
		s.log.Error("render", "page", page, "err", err)
	}
}

var ranges = map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

func (s *Server) parseFilter(r *http.Request, st Status) (filterView, store.Filter) {
	q := r.URL.Query()
	fv := filterView{
		Label:   q.Get("container"),
		Domain:  strings.TrimSpace(q.Get("domain")),
		Status:  q.Get("status"),
		AdGuard: q.Get("adguard"),
		Range:   q.Get("range"),
		Live:    q.Get("live") == "1",
	}
	if !store.ValidStatus(fv.Status) {
		fv.Status = ""
	}
	if !st.AdGuardEnabled || !store.ValidAdGuard(fv.AdGuard) {
		fv.AdGuard = ""
	}
	if _, ok := ranges[fv.Range]; !ok {
		fv.Range = "24h"
	}
	now := time.Now()
	f := store.Filter{Label: fv.Label, Domain: fv.Domain, Status: fv.Status, AdGuard: fv.AdGuard,
		WaitingSince: now.Add(-st.MatchDeadline), Since: now.Add(-ranges[fv.Range]), Limit: 200}
	if b, err := strconv.ParseInt(q.Get("before"), 10, 64); err == nil {
		f.Before = b
	}
	return fv, f
}

func (s *Server) queries(w http.ResponseWriter, r *http.Request) {
	fv, f := s.parseFilter(r, s.currentStatus())
	recs, err := s.store.Search(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	labels, _ := s.store.AllLabels(r.Context())
	d := pageData{Filter: fv, Labels: labels, Records: recs}
	if len(recs) == f.Limit {
		d.OlderURL = withQuery(r.URL, "before", strconv.FormatInt(recs[len(recs)-1].ID, 10))
	}
	if f.Before > 0 {
		d.Filter.Live = false // live refresh only makes sense on the newest page
	}
	s.render(w, "queries", d)
}

func (s *Server) containers(w http.ResponseWriter, r *http.Request) {
	fv, f := s.parseFilter(r, s.currentStatus())
	stats, err := s.store.Labels(r.Context(), f.Since)
	if err != nil {
		s.fail(w, err)
		return
	}
	d := pageData{Filter: fv, Stats: stats, Selected: fv.Label}
	for _, st := range stats {
		d.Total.Total += st.Total
		d.Total.Blocked += st.Blocked
	}
	d.Top, err = s.store.TopDomains(r.Context(), fv.Label, f.Since, 25)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "containers", d)
}

type apiRecord struct {
	ID        int64     `json:"id"`
	Time      time.Time `json:"time"`
	Source    string    `json:"source"`
	Container string    `json:"container"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	ClientIP  string    `json:"client_ip"`
	Server    string    `json:"server,omitempty"`
	RCode     string    `json:"rcode,omitempty"`
	Answers   []string  `json:"answers,omitempty"`
	LatencyMs float64   `json:"latency_ms,omitempty"`
	Blocked   bool      `json:"blocked"`
	// Matched is true when AdGuard's log has this query: a captured query
	// matched to its AdGuard entry, or one only seen in AdGuard's log.
	Matched    bool   `json:"adguard_matched"`
	State      string `json:"adguard_status,omitempty"`
	Reason     string `json:"adguard_reason,omitempty"`
	ReasonText string `json:"adguard_reason_text,omitempty"`
	Rule       string `json:"adguard_rule,omitempty"`
	List       string `json:"adguard_list,omitempty"`
}

func (s *Server) apiQueries(w http.ResponseWriter, r *http.Request) {
	st := s.currentStatus()
	_, f := s.parseFilter(r, st)
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil {
		f.Limit = n
	}
	recs, err := s.store.Search(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := make([]apiRecord, 0, len(recs))
	for _, rec := range recs {
		a := apiRecord{
			ID: rec.ID, Time: rec.Time, Source: rec.Source, Container: rec.Label, Name: rec.Name, Type: rec.Type,
			ClientIP: rec.ClientIP, Server: rec.Server, RCode: rec.RCode, Answers: rec.Answers,
			LatencyMs: float64(rec.Latency.Microseconds()) / 1000, Blocked: rec.Blocked,
			Matched: rec.Source == store.SourceAdGuard || rec.AdGuard.Matched,
			Reason:  rec.AdGuard.Reason, Rule: rec.AdGuard.Rule, List: rec.AdGuard.List,
		}
		if rec.AdGuard.Reason != "" {
			a.ReasonText = adguard.ReasonText(rec.AdGuard.Reason)
		}
		if st.AdGuardEnabled {
			a.State = agState(rec, st.MatchDeadline)
		}
		out = append(out, a)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil || s.auth.valid(r) {
		http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther)
		return
	}
	s.render(w, "login", pageData{Next: safeNext(r.URL.Query().Get("next"))})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	next := safeNext(r.FormValue("next"))
	if !s.auth.check(r.FormValue("username"), r.FormValue("password")) {
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, "login", pageData{Next: next, Error: "That username and password don't match REMORA_USERNAME and REMORA_PASSWORD."})
		return
	}
	s.auth.issue(w, r)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if s.auth != nil {
		s.auth.clear(w, r)
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	s.log.Error("request failed", "err", err)
	http.Error(w, "remora could not read its database: "+err.Error(), http.StatusInternalServerError)
}

// safeNext only allows local paths, so the login form can't redirect away.
func safeNext(n string) string {
	if !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") || strings.HasPrefix(n, "/\\") {
		return "/"
	}
	return n
}

// agState says where a record stands with AdGuard's log: "adguard_only",
// "matched", "waiting" (not matched yet, still inside the match deadline)
// or "not_in_adguard".
func agState(rec store.Record, deadline time.Duration) string {
	switch {
	case rec.Source == store.SourceAdGuard:
		return "adguard_only"
	case rec.AdGuard.Matched:
		return "matched"
	case time.Since(rec.Time) < deadline:
		return "waiting"
	}
	return "not_in_adguard"
}

// sentTo returns the server's address when a query went somewhere other
// than AdGuard, and "" otherwise or when AdGuard's address isn't known.
func sentTo(server string, adguardIPs []string) string {
	if server == "" || len(adguardIPs) == 0 {
		return ""
	}
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		host = server
	}
	if slices.Contains(adguardIPs, host) {
		return ""
	}
	return host
}

// hue gives each container a stable colour.
func hue(label string) int {
	h := fnv.New32a()
	h.Write([]byte(label))
	return int(h.Sum32() % 360)
}

// answers shows at most two answers, so long record sets don't swamp a row.
func answers(a []string) string {
	if len(a) <= 2 {
		return strings.Join(a, ", ")
	}
	return strings.Join(a[:2], ", ") + " and " + strconv.Itoa(len(a)-2) + " more"
}

func clock(t time.Time) string {
	t = t.Local()
	if y, m, d := time.Now().Date(); t.Year() == y && t.Month() == m && t.Day() == d {
		return t.Format("15:04:05")
	}
	return t.Format("Jan 2 15:04:05")
}

func ms(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	if d < 10*time.Millisecond {
		return strconv.FormatFloat(float64(d.Microseconds())/1000, 'f', 1, 64) + " ms"
	}
	return strconv.FormatInt(d.Milliseconds(), 10) + " ms"
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t).Round(time.Second)
	switch {
	case d < time.Minute:
		return strconv.Itoa(int(d.Seconds())) + "s ago"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + " min ago"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d.Hours())) + " h ago"
	}
	return t.Local().Format("Jan 2")
}

func pct(part, total int) string {
	if total == 0 {
		return "0%"
	}
	p := float64(part) * 100 / float64(total)
	if p > 0 && p < 1 {
		return "<1%"
	}
	return strconv.Itoa(int(p+0.5)) + "%"
}

// withQuery returns the URL's path and query with one parameter replaced.
// An empty value removes the parameter.
func withQuery(u *url.URL, key, value string) string {
	q := u.Query()
	if value == "" {
		q.Del(key)
	} else {
		q.Set(key, value)
	}
	if key != "before" {
		q.Del("before")
	}
	if len(q) == 0 {
		return u.Path
	}
	return u.Path + "?" + q.Encode()
}
