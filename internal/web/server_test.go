package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/DrSlifer/remora/internal/store"
)

type fakeStore struct{ recs []store.Record }

func (f fakeStore) Search(context.Context, store.Filter) ([]store.Record, error) { return f.recs, nil }
func (f fakeStore) Labels(context.Context, time.Time) ([]store.LabelStats, error) {
	return []store.LabelStats{{Label: "sonarr", Total: 10, Blocked: 2, Domains: 4, LastQuery: time.Now()}}, nil
}
func (f fakeStore) TopDomains(context.Context, string, time.Time, int) ([]store.DomainCount, error) {
	return []store.DomainCount{{Name: "api.thetvdb.com", Count: 8}, {Name: "ads.example", Count: 2, Blocked: 2}}, nil
}
func (f fakeStore) AllLabels(context.Context) ([]string, error) {
	return []string{"sonarr", "unraid-host"}, nil
}

func newTestServer(auth *Auth) *Server {
	st := fakeStore{recs: []store.Record{
		{ID: 2, Time: time.Now(), Source: store.SourceCapture, Label: "sonarr", Name: "ads.example", Type: "A",
			Answered: true, RCode: "NOERROR", Answers: []string{"0.0.0.0"}, Blocked: true,
			AdGuard: store.AdGuardInfo{Matched: true, Reason: "FilteredBlackList", Rule: "||ads.example^", List: "AdGuard DNS filter"}},
		{ID: 1, Time: time.Now(), Source: store.SourceAdGuard, Label: "unraid-host", Name: "<script>x</script>.example", Type: "AAAA",
			Answered: true, RCode: "NOERROR"},
	}}
	return New(st, auth, func() Status { return Status{Bridges: 66, AdGuardEnabled: true, LastPoll: time.Now()} },
		slog.New(slog.NewTextHandler(io.Discard, nil)))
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

func TestPagesRenderWithoutAuth(t *testing.T) {
	s := newTestServer(nil)
	rec := get(t, s, "/?status=blocked&range=7d")
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "||ads.example^") || !strings.Contains(body, "Watching 66 Docker bridges") {
		t.Fatalf("queries page: %d\n%s", rec.Code, body)
	}
	if strings.Contains(body, "<script>x</script>") {
		t.Fatal("domain name not escaped")
	}
	rec = get(t, s, "/containers?container=sonarr")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Top domains for") {
		t.Fatalf("containers page: %d\n%s", rec.Code, rec.Body.String())
	}
	rec = get(t, s, "/api/queries")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"adguard_rule":"||ads.example^"`) {
		t.Fatalf("api: %d %s", rec.Code, rec.Body.String())
	}
	if rec := get(t, s, "/static/style.css"); rec.Code != 200 {
		t.Fatalf("static: %d", rec.Code)
	}
}

func TestLoginFlow(t *testing.T) {
	auth := &Auth{Username: "admin", Password: "pw", Secret: []byte("k")}
	s := newTestServer(auth)

	rec := get(t, s, "/containers")
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login?next=%2Fcontainers") {
		t.Fatalf("unauthenticated: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get(t, s, "/api/queries"); rec.Code != http.StatusUnauthorized {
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
	if rec := post(url.Values{"username": {"admin"}, "password": {"nope"}, "next": {"/containers"}}); rec.Code != http.StatusUnauthorized {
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
	if rec := get(t, s, "/containers", cookies[0]); rec.Code != 200 {
		t.Fatalf("with session: %d", rec.Code)
	}

	// A tampered cookie or a changed username is rejected.
	bad := *cookies[0]
	bad.Value = strings.Replace(bad.Value, ".", "9.", 1)
	if rec := get(t, s, "/containers", &bad); rec.Code != http.StatusSeeOther {
		t.Fatalf("tampered cookie accepted: %d", rec.Code)
	}
	auth.Username = "someone-else"
	if rec := get(t, s, "/containers", cookies[0]); rec.Code != http.StatusSeeOther {
		t.Fatalf("session survived username change: %d", rec.Code)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/containers": "/containers", "": "/", "https://x": "/", "//x": "/", `/\x`: "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAdGuardStatesAndSentTo(t *testing.T) {
	now := time.Now()
	st := fakeStore{recs: []store.Record{
		{ID: 4, Time: now, Source: store.SourceCapture, Label: "syncthing", Name: "fresh.example", Type: "A",
			Server: "10.0.1.2:53", Answered: true, RCode: "NOERROR"},
		{ID: 3, Time: now.Add(-5 * time.Minute), Source: store.SourceCapture, Label: "syncthing", Name: "old.example", Type: "A",
			Server: "1.1.1.1:53", Answered: true, RCode: "NXDOMAIN"},
		{ID: 2, Time: now.Add(-5 * time.Minute), Source: store.SourceCapture, Label: "sonarr", Name: "ok.example", Type: "A",
			Server: "10.0.1.2:53", Answered: true, RCode: "NOERROR",
			AdGuard: store.AdGuardInfo{Matched: true, Reason: "NotFilteredNotFound"}},
	}}
	status := Status{AdGuardEnabled: true, LastPoll: now, MatchDeadline: 45 * time.Second, AdGuardIPs: []string{"10.0.1.2"}}
	s := New(st, nil, func() Status { return status }, slog.New(slog.NewTextHandler(io.Discard, nil)))

	body := get(t, s, "/").Body.String()
	for _, want := range []string{"waiting for AdGuard", "not in AdGuard", "sent to 1.1.1.1", `title="allowed, no rule matched"`,
		`<option value="nxdomain"`, `name="adguard"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Count(body, "sent to") != 1 || strings.Count(body, "not in AdGuard</span>") != 1 {
		t.Errorf("wrong number of notes:\n%s", body)
	}

	api := get(t, s, "/api/queries").Body.String()
	for _, want := range []string{`"adguard_status":"waiting"`, `"adguard_status":"not_in_adguard"`,
		`"adguard_status":"matched"`, `"adguard_matched":true`, `"adguard_reason_text":"allowed, no rule matched"`} {
		if !strings.Contains(api, want) {
			t.Errorf("api lacks %s:\n%s", want, api)
		}
	}

	// Without AdGuard there is no AdGuard filter and no AdGuard notes.
	status = Status{}
	body = get(t, s, "/?adguard=missing").Body.String()
	if strings.Contains(body, "AdGuard</span>") || strings.Contains(body, `name="adguard"`) || strings.Contains(body, "sent to") {
		t.Errorf("AdGuard UI shown with AdGuard disabled:\n%s", body)
	}
}

func TestParseFilter(t *testing.T) {
	s := newTestServer(nil)
	st := Status{AdGuardEnabled: true, MatchDeadline: 45 * time.Second}
	_, f := s.parseFilter(httptest.NewRequest("GET", "/?status=nxdomain&adguard=waiting", nil), st)
	if f.Status != store.StatusNXDomain || f.AdGuard != store.AdGuardWaiting {
		t.Fatalf("filter = %+v", f)
	}
	if d := time.Since(f.WaitingSince); d < 44*time.Second || d > 46*time.Second {
		t.Fatalf("WaitingSince %v ago", d)
	}
	_, f = s.parseFilter(httptest.NewRequest("GET", "/?status=bogus&adguard=bogus", nil), st)
	if f.Status != "" || f.AdGuard != "" {
		t.Fatalf("bogus values kept: %+v", f)
	}
	_, f = s.parseFilter(httptest.NewRequest("GET", "/?adguard=missing", nil), Status{})
	if f.AdGuard != "" {
		t.Fatal("AdGuard filter applied with AdGuard disabled")
	}
}
