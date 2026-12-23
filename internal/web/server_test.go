package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DrSlifer/remora/internal/probe"
	"github.com/DrSlifer/remora/internal/settings"
	"github.com/DrSlifer/remora/internal/store"
)

type fakeStore struct{ last store.Filter }

func (f *fakeStore) Conns(_ context.Context, fl store.Filter) ([]store.Conn, error) {
	f.last = fl
	now := time.Now()
	return []store.Conn{
		{ID: 2, Source: store.Source{Container: "sonarr", Project: "arr"}, First: now, Last: now, Proto: "tcp",
			DstIP: "1.1.1.1", DstPort: 443, Name: "cloudflare-dns.com", NameSource: store.NameTLS, Scope: store.ScopeExternal, Count: 3},
		{ID: 1, Source: store.Source{Container: "<script>x</script>"}, First: now, Last: now, Proto: "udp",
			DstIP: "203.0.113.9", DstPort: 6881, Scope: store.ScopeExternal, Count: 40},
	}, nil
}

func (f *fakeStore) Lookups(context.Context, store.Filter) ([]store.Lookup, error) {
	return []store.Lookup{{ID: 1, Source: store.Source{Container: "sonarr"}, Time: time.Now(), Server: "127.0.0.11:53",
		Name: "api.thetvdb.com", Type: "A", Answered: true, RCode: "NOERROR", Answers: []string{"1.2.3.4"}, Latency: 3 * time.Millisecond}}, nil
}

func (f *fakeStore) Requests(context.Context, store.Filter) ([]store.Request, error) {
	return []store.Request{{ID: 1, Source: store.Source{Container: "sonarr"}, First: time.Now(), Last: time.Now(),
		Method: "GET", Host: "prowlarr:9696", Path: "/api/v1/search?apikey=***", DstIP: "172.18.0.9", DstPort: 9696, Count: 2}}, nil
}

func (f *fakeStore) Containers(context.Context) ([]string, error) {
	return []string{"qbittorrent", "sonarr"}, nil
}
func (f *fakeStore) Projects(context.Context) ([]string, error) { return []string{"arr"}, nil }

type fakeSettings struct{ s settings.Settings }

func (f *fakeSettings) Get() settings.Settings { return f.s }
func (f *fakeSettings) Save(_ context.Context, s settings.Settings) error {
	s, err := s.Normalize()
	if err == nil {
		f.s = s
	}
	return err
}

func newTestServer(auth *Auth) (*Server, *fakeStore) {
	s, st, _ := newTestServerWithSettings(auth)
	return s, st
}

func newTestServerWithSettings(auth *Auth) (*Server, *fakeStore, *fakeSettings) {
	st := &fakeStore{}
	set := &fakeSettings{}
	status := func() Status {
		return Status{Folder: "/docker-cgroup", Running: 12, Watched: 12,
			Hooks: []probe.HookStat{{Name: "egress", RunCount: 1000, RunTime: 250 * time.Microsecond}}}
	}
	return New(st, set, auth, status, slog.New(slog.NewTextHandler(io.Discard, nil))), st, set
}

func get(t *testing.T, h http.Handler, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPages(t *testing.T) {
	s, st := newTestServer(nil)
	rec := get(t, s, "/")
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "cloudflare-dns.com") || !strings.Contains(body, "Watching 12 containers through") {
		t.Fatalf("connections page: %d\n%s", rec.Code, body)
	}
	if strings.Contains(body, "<script>x</script>") {
		t.Fatal("container name not escaped")
	}
	if !slices.Equal(st.last.Scopes, []string{store.ScopeExternal, store.ScopeLAN, store.ScopeCGNAT, store.ScopeLinkLocal, store.ScopeUnlisted}) {
		t.Fatalf("default scopes = %v", st.last.Scopes)
	}
	get(t, s, "/?scope=all")
	if st.last.Scopes != nil {
		t.Fatalf("all scopes = %v", st.last.Scopes)
	}
	get(t, s, "/?scope=bogus")
	if len(st.last.Scopes) != 5 {
		t.Fatal("unknown scope should fall back to the default")
	}
	if rec := get(t, s, "/dns"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "asked Docker DNS") {
		t.Fatalf("dns page: %d", rec.Code)
	}
	if rec := get(t, s, "/requests"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "apikey=***") {
		t.Fatalf("requests page: %d", rec.Code)
	}
	if rec := get(t, s, "/hooks"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "250 ns") {
		t.Fatalf("hooks page: %d\n%s", rec.Code, rec.Body.String())
	}
	if rec := get(t, s, "/api/connections"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"name_source":"tls"`) {
		t.Fatalf("api: %d %s", rec.Code, rec.Body.String())
	}
}

func TestLoginFlow(t *testing.T) {
	auth := &Auth{Username: "admin", Password: "pw", Secret: []byte("k")}
	s, _ := newTestServer(auth)

	rec := get(t, s, "/dns")
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login?next=%2Fdns") {
		t.Fatalf("unauthenticated: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get(t, s, "/api/connections"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("api unauthenticated: %d", rec.Code)
	}
	if rec := get(t, s, "/healthz"); rec.Code != 200 {
		t.Fatalf("healthz needs no login: %d", rec.Code)
	}

	post := func(form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}
	if rec := post(url.Values{"username": {"admin"}, "password": {"nope"}, "next": {"/dns"}}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad password: %d", rec.Code)
	}
	rec = post(url.Values{"username": {"admin"}, "password": {"pw"}, "next": {"//evil.example/"}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("login redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly {
		t.Fatalf("cookies = %+v", cookies)
	}
	if rec := get(t, s, "/dns", cookies[0]); rec.Code != 200 {
		t.Fatalf("with session: %d", rec.Code)
	}

	// A tampered cookie or a changed username is rejected.
	bad := *cookies[0]
	bad.Value = strings.Replace(bad.Value, ".", "9.", 1)
	if rec := get(t, s, "/dns", &bad); rec.Code != http.StatusSeeOther {
		t.Fatalf("tampered cookie accepted: %d", rec.Code)
	}
	auth.Username = "someone-else"
	if rec := get(t, s, "/dns", cookies[0]); rec.Code != http.StatusSeeOther {
		t.Fatalf("session survived username change: %d", rec.Code)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/dns": "/dns", "": "/", "https://x": "/", "//x": "/", `/\x`: "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFiltersAndSettings(t *testing.T) {
	s, st, set := newTestServerWithSettings(nil)
	set.s.Hidden = []string{"qbittorrent"}

	body := get(t, s, "/").Body.String()
	if !slices.Equal(st.last.Hide, []string{"qbittorrent"}) || !strings.Contains(body, "hidden by your settings: qbittorrent") {
		t.Fatalf("hidden default: %+v", st.last)
	}
	get(t, s, "/?showhidden=1")
	if len(st.last.Hide) != 0 {
		t.Fatal("showhidden ignored")
	}
	get(t, s, "/?container=qbittorrent")
	if len(st.last.Hide) != 0 || !slices.Equal(st.last.Containers, []string{"qbittorrent"}) || st.last.ExcludeContainers {
		t.Fatalf("explicit pick: %+v", st.last)
	}
	get(t, s, "/?container=plex&container=sonarr&cmode=hide&project=arr&pmode=hide")
	if !st.last.ExcludeContainers || len(st.last.Containers) != 2 || !st.last.ExcludeProjects || !slices.Equal(st.last.Hide, []string{"qbittorrent"}) {
		t.Fatalf("hide mode: %+v", st.last)
	}

	if rec := get(t, s, "/settings"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `name="skip" value="sonarr"`) {
		t.Fatalf("settings page: %d", rec.Code)
	}
	post := func(form url.Values, origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/settings", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec
	}
	rec := post(url.Values{"skip": {"qbittorrent"}, "localhost": {"1"}, "host_addrs": {"192.168.1.10\n10.0.0.2"}}, "")
	if rec.Code != http.StatusSeeOther || !set.s.RecordLocalhost || !slices.Equal(set.s.DontRecord, []string{"qbittorrent"}) ||
		len(set.s.Hidden) != 0 || len(set.s.HostAddrs) != 2 {
		t.Fatalf("save: %d %+v", rec.Code, set.s)
	}
	if rec := post(url.Values{"host_addrs": {"not-an-ip"}}, ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "not an IP") {
		t.Fatalf("bad address: %d", rec.Code)
	}
	if rec := post(url.Values{"skip": {"sonarr"}}, "https://evil.example"); rec.Code != http.StatusForbidden || slices.Contains(set.s.DontRecord, "sonarr") {
		t.Fatalf("cross-site post: %d %+v", rec.Code, set.s)
	}
}
