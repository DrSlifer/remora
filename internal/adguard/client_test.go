package adguard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeAGH serves n log entries one second apart, newest first, honouring
// limit and older_than the way AdGuard Home does.
func fakeAGH(t *testing.T, base time.Time, n int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "u" || p != "p" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/control/querylog":
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			var older time.Time
			if s := r.URL.Query().Get("older_than"); s != "" {
				older, _ = time.Parse(time.RFC3339Nano, s)
			}
			var data []map[string]any
			for i := n - 1; i >= 0 && len(data) < limit; i-- {
				ts := base.Add(time.Duration(i) * time.Second)
				if !older.IsZero() && !ts.Before(older) {
					continue
				}
				data = append(data, map[string]any{
					"time": ts.Format(time.RFC3339Nano), "client": "10.0.1.10",
					"question": map[string]string{"name": fmt.Sprintf("q%d.example", i), "type": "A"},
					"reason":   "FilteredBlackList",
					"rules":    []map[string]any{{"filter_list_id": 1, "text": "||q.example^"}},
					"answer":   []map[string]any{{"type": "A", "value": "0.0.0.0", "ttl": 10}},
				})
			}
			json.NewEncoder(w).Encode(map[string]any{"data": data})
		case "/control/filtering/status":
			json.NewEncoder(w).Encode(map[string]any{"filters": []map[string]any{{"id": 1, "name": "AdGuard DNS filter"}}})
		case "/control/status":
			json.NewEncoder(w).Encode(map[string]any{"version": "v1.0.2"})
		}
	}))
}

func TestSincePagesAndOrders(t *testing.T) {
	base := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	srv := fakeAGH(t, base, 1200)
	defer srv.Close()
	c := New(srv.URL, "u", "p")
	ctx := context.Background()

	// Everything after entry 99: entries 100..1199, across three pages.
	got, err := c.Since(ctx, base.Add(99*time.Second), 10000)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1100 || got[0].Name != "q100.example" || got[len(got)-1].Name != "q1199.example" {
		t.Fatalf("got %d entries, first %q last %q", len(got), got[0].Name, got[len(got)-1].Name)
	}
	e := got[0]
	if !e.Blocked() || e.Rules[0].ListID != 1 || e.Answers[0] != "0.0.0.0" || e.Client != "10.0.1.10" {
		t.Fatalf("entry = %+v", e)
	}
	if n := c.ListName(ctx, 1); n != "AdGuard DNS filter" {
		t.Fatalf("list name = %q", n)
	}
	if n := c.ListName(ctx, 0); n != "Custom filtering rules" {
		t.Fatalf("list 0 = %q", n)
	}
	if v, err := c.Version(ctx); err != nil || v != "v1.0.2" {
		t.Fatalf("version = %q %v", v, err)
	}
}

func TestBadCredentials(t *testing.T) {
	srv := fakeAGH(t, time.Now(), 1)
	defer srv.Close()
	if _, err := New(srv.URL, "u", "wrong").Version(context.Background()); err == nil {
		t.Fatal("want auth error")
	}
}

func TestConnectionRefusedHint(t *testing.T) {
	srv := fakeAGH(t, time.Now(), 1)
	url := srv.URL
	srv.Close() // nothing listens on this port now
	_, err := New(url, "u", "p").Version(context.Background())
	if err == nil || !strings.Contains(err.Error(), "must include the port") {
		t.Fatalf("want port hint, got %v", err)
	}
}
