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

	"github.com/DrSlifer/remora/internal/probe"
	"github.com/DrSlifer/remora/internal/settings"
	"github.com/DrSlifer/remora/internal/store"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Store is the part of store.Store the UI reads.
type Store interface {
	Conns(ctx context.Context, f store.Filter) ([]store.Conn, error)
	Lookups(ctx context.Context, f store.Filter) ([]store.Lookup, error)
	Requests(ctx context.Context, f store.Filter) ([]store.Request, error)
	Containers(ctx context.Context) ([]string, error)
	Projects(ctx context.Context) ([]string, error)
}

// Settings is the part of settings.Manager the UI uses.
type Settings interface {
	Get() settings.Settings
	Save(ctx context.Context, s settings.Settings) error
}

// Status describes what remora is doing, for the footer and the hooks page.
type Status struct {
	Folder       string // where the hooks are attached
	Running      int    // containers Docker reports running
	Watched      int    // containers with a folder under Folder
	RingbufFull  uint64 // events the kernel dropped because remora fell behind
	Unattributed uint64
	WriteErrors  uint64
	LastWrite    time.Time
	Hooks        []probe.HookStat
	Events       []EventCount
	// SkipInKernel is false when the kernel refused updates to the "don't
	// record" table and remora filters those containers itself.
	SkipInKernel  bool
	KernelSkipped uint64 // hook runs that ended early for "don't record" containers
	SlowParses    uint64 // packets whose headers had to be read the slower way
	RemoraSkipped uint64 // events from those containers that reached remora anyway
	HostAddrs     []string
	Listeners     []HostListener
	// Known lists the containers Docker reports running, for the settings page.
	Known []string
}

// HostListener is a TCP port a host-network container serves on.
type HostListener struct {
	Port      uint16
	Container string
}

// EventCount is how many events of one kind arrived since start.
type EventCount struct {
	Kind  string
	Count uint64
}

// Server is the HTTP handler.
type Server struct {
	store    Store
	settings Settings
	auth     *Auth // nil when REMORA_AUTH=none
	status   func() Status
	log      *slog.Logger
	tmpl     map[string]*template.Template
	mux      *http.ServeMux
}

// option is one entry in a filter dropdown.
type option struct{ Value, Label string }

// scopeOpts are the connection log's destination choices. The empty value
// (the default) shows traffic leaving Docker: the internet and the LAN.
var scopeOpts = []option{
	{"", "Leaving Docker"},
	{store.ScopeExternal, "Internet"},
	{store.ScopeLAN, "LAN"},
	{store.ScopeCGNAT, "Tailscale / CGNAT"},
	{store.ScopeLinkLocal, "Link-local"},
	{store.ScopeMulticast, "Multicast"},
	{store.ScopeBroadcast, "Broadcast"},
	{store.ScopeInternal, "Other containers"},
	{store.ScopeHost, "Docker host"},
	{store.ScopeDockerDNS, "Docker DNS"},
	{store.ScopeLocalhost, "Inside the container"},
	{store.ScopeUnlisted, "Not listed individually"},
	{"all", "Everywhere"},
}

func scopesFor(v string) []string {
	switch v {
	case "":
		return []string{store.ScopeExternal, store.ScopeLAN, store.ScopeCGNAT, store.ScopeLinkLocal, store.ScopeUnlisted}
	case "all":
		return nil
	}
	return []string{v}
}

func validScope(v string) bool {
	for _, o := range scopeOpts {
		if o.Value == v {
			return true
		}
	}
	return false
}

// New builds the server. auth may be nil to disable login.
func New(st Store, set Settings, auth *Auth, status func() Status, log *slog.Logger) *Server {
	s := &Server{store: st, settings: set, auth: auth, status: status, log: log, mux: http.NewServeMux()}
	s.tmpl = map[string]*template.Template{}
	funcs := template.FuncMap{
		"hue":       hue,
		"clock":     clock,
		"ms":        ms,
		"ago":       ago,
		"answers":   answers,
		"withq":     withQuery,
		"hostport":  func(ip string, port int) string { return net.JoinHostPort(ip, strconv.Itoa(port)) },
		"server":    serverLabel,
		"how":       howNamed,
		"scopeText": scopeText,
		"perRun":    perRun,
		"rangeOpt":  func() []string { return []string{"1h", "24h", "7d"} },
		"scopeOpts": func() []option { return scopeOpts },
		"has":       slices.Contains[[]string],
		"pickText":  pickText,
	}
	for _, page := range []string{"connections", "dns", "requests", "hooks", "settings", "login"} {
		s.tmpl[page] = template.Must(template.New("").Funcs(funcs).ParseFS(assets, "templates/layout.html", "templates/"+page+".html"))
	}
	static, _ := fs.Sub(assets, "static")
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	s.mux.HandleFunc("GET /login", s.loginPage)
	s.mux.HandleFunc("POST /login", s.loginSubmit)
	s.mux.HandleFunc("POST /logout", s.logout)
	s.mux.Handle("GET /{$}", s.protect(s.connections))
	s.mux.Handle("GET /dns", s.protect(s.dns))
	s.mux.Handle("GET /requests", s.protect(s.requests))
	s.mux.Handle("GET /hooks", s.protect(s.hooks))
	s.mux.Handle("GET /settings", s.protect(s.settingsPage))
	s.mux.Handle("POST /settings", s.protect(s.settingsSave))
	s.mux.Handle("GET /api/connections", s.protect(s.apiConnections))
	s.mux.Handle("GET /api/dns", s.protect(s.apiDNS))
	s.mux.Handle("GET /api/requests", s.protect(s.apiRequests))
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
	// Rejects form posts from other sites, which matters most with
	// REMORA_AUTH=none, where no session cookie stands in the way.
	crossOrigin.Handler(s.mux).ServeHTTP(w, r)
}

var crossOrigin = http.NewCrossOriginProtection()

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
	Page           string
	Auth           bool
	Status         Status
	Error          string
	Next           string
	Filter         filterView
	Containers     []string
	Projects       []string
	Rows           []settingsRow
	Stopped        int  // rows for containers that aren't running
	StoppedChecked bool // a stopped container has a box ticked, so open its section
	Settings       settings.Settings
	Saved          bool
	Conns          []store.Conn
	Lookups        []store.Lookup
	Requests       []store.Request
	OlderURL       string
}

type filterView struct {
	Containers   []string
	CMode        string // "only" or "hide"
	Projects     []string
	PMode        string
	Text, Scope  string
	Range        string
	Live         bool
	ShowHidden   bool
	HiddenNow    []string // containers left out by the "hidden by default" setting
	ShowHiddenAt string   // link that shows them
}

// Active reports whether any filter beyond the time range is set.
func (f filterView) Active() bool {
	return len(f.Containers) > 0 || len(f.Projects) > 0 || f.Text != "" || f.Scope != ""
}

// pickText summarises a checklist filter for its button.
func pickText(all string, picked []string, mode string) string {
	if len(picked) == 0 {
		return all
	}
	verb := "Only"
	if mode == "hide" {
		verb = "Hiding"
	}
	if len(picked) <= 2 {
		return verb + ": " + strings.Join(picked, ", ")
	}
	return verb + ": " + picked[0] + " and " + strconv.Itoa(len(picked)-1) + " more"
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

var ranges = map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}

func (s *Server) parseFilter(r *http.Request) (filterView, store.Filter) {
	q := r.URL.Query()
	clean := func(vals []string) []string {
		var out []string
		for _, v := range vals {
			if v = strings.TrimSpace(v); v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return out
	}
	mode := func(v string) string {
		if v == "hide" {
			return "hide"
		}
		return "only"
	}
	fv := filterView{
		Containers: clean(q["container"]),
		CMode:      mode(q.Get("cmode")),
		Projects:   clean(q["project"]),
		PMode:      mode(q.Get("pmode")),
		Text:       strings.TrimSpace(q.Get("q")),
		Scope:      q.Get("scope"),
		Range:      q.Get("range"),
		Live:       q.Get("live") == "1",
		ShowHidden: q.Get("showhidden") == "1",
	}
	if !validScope(fv.Scope) {
		fv.Scope = ""
	}
	if _, ok := ranges[fv.Range]; !ok {
		fv.Range = "24h"
	}
	f := store.Filter{
		Containers: fv.Containers, ExcludeContainers: fv.CMode == "hide",
		Projects: fv.Projects, ExcludeProjects: fv.PMode == "hide",
		Text: fv.Text, Scopes: scopesFor(fv.Scope), Since: time.Now().Add(-ranges[fv.Range]), Limit: 200,
	}
	// Hidden containers stay out unless asked for: by "show hidden", or by
	// picking them with "only these".
	if s.settings != nil && !fv.ShowHidden {
		for _, h := range s.settings.Get().Hidden {
			if fv.CMode == "only" && slices.Contains(fv.Containers, h) {
				continue
			}
			if fv.CMode == "only" && len(fv.Containers) > 0 {
				continue // an explicit pick already leaves it out
			}
			fv.HiddenNow = append(fv.HiddenNow, h)
		}
		f.Hide = fv.HiddenNow
		fv.ShowHiddenAt = withQuery(r.URL, "showhidden", "1")
	}
	if b, err := strconv.ParseInt(q.Get("before"), 10, 64); err == nil {
		f.Before = b
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 1000 {
		f.Limit = n
	}
	return fv, f
}

func (s *Server) page(w http.ResponseWriter, r *http.Request, name string, fill func(*pageData, store.Filter) (int, int64, error)) {
	fv, f := s.parseFilter(r)
	d := pageData{Filter: fv}
	d.Containers, _ = s.store.Containers(r.Context())
	d.Projects, _ = s.store.Projects(r.Context())
	n, lastID, err := fill(&d, f)
	if err != nil {
		s.fail(w, err)
		return
	}
	if n == f.Limit && lastID > 0 {
		d.OlderURL = withQuery(r.URL, "before", strconv.FormatInt(lastID, 10))
	}
	if f.Before > 0 {
		d.Filter.Live = false // live refresh only makes sense on the newest page
	}
	s.render(w, name, d)
}

func (s *Server) connections(w http.ResponseWriter, r *http.Request) {
	s.page(w, r, "connections", func(d *pageData, f store.Filter) (int, int64, error) {
		var err error
		d.Conns, err = s.store.Conns(r.Context(), f)
		if len(d.Conns) == 0 {
			return 0, 0, err
		}
		return len(d.Conns), d.Conns[len(d.Conns)-1].ID, err
	})
}

func (s *Server) dns(w http.ResponseWriter, r *http.Request) {
	s.page(w, r, "dns", func(d *pageData, f store.Filter) (int, int64, error) {
		var err error
		d.Lookups, err = s.store.Lookups(r.Context(), f)
		if len(d.Lookups) == 0 {
			return 0, 0, err
		}
		return len(d.Lookups), d.Lookups[len(d.Lookups)-1].ID, err
	})
}

func (s *Server) requests(w http.ResponseWriter, r *http.Request) {
	s.page(w, r, "requests", func(d *pageData, f store.Filter) (int, int64, error) {
		var err error
		d.Requests, err = s.store.Requests(r.Context(), f)
		if len(d.Requests) == 0 {
			return 0, 0, err
		}
		return len(d.Requests), d.Requests[len(d.Requests)-1].ID, err
	})
}

func (s *Server) hooks(w http.ResponseWriter, r *http.Request) {
	fv, _ := s.parseFilter(r)
	d := pageData{Filter: fv}
	if s.settings != nil {
		d.Settings = s.settings.Get()
	}
	s.render(w, "hooks", d)
}

type settingsRow struct {
	Name         string
	Hidden, Skip bool
	Running      bool
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	s.renderSettings(w, r, "")
}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, errMsg string) {
	fv, _ := s.parseFilter(r)
	set := s.settings.Get()
	st := s.currentStatus()
	names := map[string]bool{}
	for _, n := range st.Known {
		names[n] = true
	}
	logged, _ := s.store.Containers(r.Context())
	var all []string
	for _, n := range slices.Concat(st.Known, logged, set.Hidden, set.DontRecord) {
		if !slices.Contains(all, n) {
			all = append(all, n)
		}
	}
	slices.Sort(all)
	d := pageData{Filter: fv, Settings: set, Saved: r.URL.Query().Get("saved") == "1", Error: errMsg}
	for _, n := range all {
		row := settingsRow{Name: n, Hidden: slices.Contains(set.Hidden, n),
			Skip: slices.Contains(set.DontRecord, n), Running: names[n]}
		if !row.Running {
			d.Stopped++
			d.StoppedChecked = d.StoppedChecked || row.Hidden || row.Skip
		}
		d.Rows = append(d.Rows, row)
	}
	if errMsg != "" {
		w.WriteHeader(http.StatusBadRequest)
	}
	s.render(w, "settings", d)
}

func (s *Server) settingsSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	set := s.settings.Get()
	set.Hidden = r.PostForm["hide"]
	set.DontRecord = r.PostForm["skip"]
	set.RecordLocalhost = r.PostForm.Get("localhost") == "1"
	set.HostAddrs = strings.FieldsFunc(r.PostForm.Get("host_addrs"), func(c rune) bool {
		return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == '\t'
	})
	if err := s.settings.Save(r.Context(), set); err != nil {
		s.renderSettings(w, r, "Not saved: "+err.Error())
		return
	}
	http.Redirect(w, r, "/settings?saved=1", http.StatusSeeOther)
}

type apiConn struct {
	ID         int64     `json:"id"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Container  string    `json:"container"`
	Project    string    `json:"project,omitempty"`
	Proto      string    `json:"proto"`
	DstIP      string    `json:"dst_ip"`
	DstPort    int       `json:"dst_port"`
	Name       string    `json:"name,omitempty"`
	NameSource string    `json:"name_source,omitempty"`
	Scope      string    `json:"scope"`
	Peer       string    `json:"peer,omitempty"`
	Count      int       `json:"count"`
}

type apiLookup struct {
	ID        int64     `json:"id"`
	Time      time.Time `json:"time"`
	Container string    `json:"container"`
	Project   string    `json:"project,omitempty"`
	Server    string    `json:"server"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Answered  bool      `json:"answered"`
	RCode     string    `json:"rcode,omitempty"`
	Answers   []string  `json:"answers,omitempty"`
	LatencyMs float64   `json:"latency_ms,omitempty"`
}

type apiRequest struct {
	ID        int64     `json:"id"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	Container string    `json:"container"`
	Project   string    `json:"project,omitempty"`
	Method    string    `json:"method"`
	Host      string    `json:"host,omitempty"`
	Path      string    `json:"path"`
	DstIP     string    `json:"dst_ip"`
	DstPort   int       `json:"dst_port"`
	Count     int       `json:"count"`
}

func (s *Server) apiConnections(w http.ResponseWriter, r *http.Request) {
	_, f := s.parseFilter(r)
	conns, err := s.store.Conns(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := make([]apiConn, 0, len(conns))
	for _, c := range conns {
		out = append(out, apiConn{c.ID, c.First, c.Last, c.Container, c.Project, c.Proto, c.DstIP, c.DstPort,
			c.Name, c.NameSource, c.Scope, c.Peer, c.Count})
	}
	writeJSON(w, out)
}

func (s *Server) apiDNS(w http.ResponseWriter, r *http.Request) {
	_, f := s.parseFilter(r)
	ls, err := s.store.Lookups(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := make([]apiLookup, 0, len(ls))
	for _, l := range ls {
		out = append(out, apiLookup{l.ID, l.Time, l.Container, l.Project, l.Server, l.Name, l.Type, l.Answered,
			l.RCode, l.Answers, float64(l.Latency.Microseconds()) / 1000})
	}
	writeJSON(w, out)
}

func (s *Server) apiRequests(w http.ResponseWriter, r *http.Request) {
	_, f := s.parseFilter(r)
	rs, err := s.store.Requests(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := make([]apiRequest, 0, len(rs))
	for _, q := range rs {
		out = append(out, apiRequest{q.ID, q.First, q.Last, q.Container, q.Project, q.Method, q.Host, q.Path, q.DstIP, q.DstPort, q.Count})
	}
	writeJSON(w, out)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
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

// serverLabel names the DNS server a lookup went to.
func serverLabel(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "127.0.0.11" {
		return "Docker DNS"
	}
	if port == "53" {
		return host
	}
	return addr
}

// howNamed explains where a connection's name came from.
func howNamed(source string) string {
	switch source {
	case store.NameTLS:
		return "the hostname the app sent when starting TLS"
	case store.NameHTTP:
		return "the Host header of a plain HTTP request"
	case store.NameDNS:
		return "this container's earlier DNS lookup"
	case store.NameContainer:
		return "Docker's list of containers"
	case store.NameProtocol:
		return "the well-known protocol on this port"
	}
	return ""
}

func scopeText(scope string) string {
	switch scope {
	case store.ScopeExternal:
		return "internet"
	case store.ScopeLAN:
		return "LAN"
	case store.ScopeInternal:
		return "container"
	case store.ScopeHost:
		return "Docker host"
	case store.ScopeLocalhost:
		return "inside"
	case store.ScopeDockerDNS:
		return "Docker DNS"
	case store.ScopeCGNAT:
		return "Tailscale / CGNAT"
	case store.ScopeLinkLocal:
		return "link-local"
	case store.ScopeMulticast:
		return "multicast"
	case store.ScopeBroadcast:
		return "broadcast"
	case store.ScopeUnlisted:
		return "not listed"
	}
	return scope
}

// perRun is a hook's average time per run, or "" without bpf_stats.
func perRun(h probe.HookStat) string {
	if h.RunCount == 0 || h.RunTime == 0 {
		return ""
	}
	return strconv.FormatInt(int64(h.RunTime)/int64(h.RunCount), 10) + " ns"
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
