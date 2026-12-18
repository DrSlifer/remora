package store

import (
	"context"
	"testing"
	"time"
)

func TestStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	now := time.Now()
	id, err := s.Insert(ctx, Record{Time: now, Source: SourceCapture, Label: "sonarr", Container: "sonarr",
		ClientIP: "172.18.0.5", Server: "10.0.1.2:53", Proto: "udp", Name: "api.thetvdb.com", Type: "A",
		Answered: true, RCode: "NOERROR", Answers: []string{"1.2.3.4", "5.6.7.8"}, Latency: 3 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Insert(ctx, Record{Time: now.Add(time.Second), Source: SourceCapture, Label: "plex",
		Name: "ads_tracker.example", Type: "A", Blocked: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Insert(ctx, Record{Time: now.Add(-40 * 24 * time.Hour), Source: SourceAdGuard, Label: HostLabel,
		Name: "old.example", Type: "A"})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.SetAdGuard(ctx, id, AdGuardInfo{Matched: true, Reason: "NotFilteredNotFound", Upstream: "quad9"}, false); err != nil {
		t.Fatal(err)
	}

	all, err := s.Search(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || all[0].Label != HostLabel { // newest ID first
		t.Fatalf("search all = %d records, first %q", len(all), all[0].Label)
	}

	got, err := s.Search(ctx, Filter{Label: "sonarr"})
	if err != nil || len(got) != 1 {
		t.Fatalf("label filter: %v %d", err, len(got))
	}
	r := got[0]
	if !r.AdGuard.Matched || r.AdGuard.Upstream != "quad9" || len(r.Answers) != 2 || r.Latency != 3*time.Millisecond {
		t.Fatalf("record = %+v", r)
	}

	blocked, _ := s.Search(ctx, Filter{Status: "blocked"})
	if len(blocked) != 1 || blocked[0].Label != "plex" {
		t.Fatalf("blocked filter = %+v", blocked)
	}
	// "_" must be literal, not a LIKE wildcard.
	under, _ := s.Search(ctx, Filter{Domain: "ads_t"})
	if len(under) != 1 {
		t.Fatalf("domain filter with underscore = %d", len(under))
	}
	if none, _ := s.Search(ctx, Filter{Domain: "adsXt"}); len(none) != 0 {
		t.Fatal("underscore treated as wildcard")
	}

	labels, err := s.Labels(ctx, now.Add(-time.Hour))
	if err != nil || len(labels) != 2 {
		t.Fatalf("labels = %+v %v", labels, err)
	}

	n, err := s.Prune(ctx, now.Add(-30*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("prune = %d %v", n, err)
	}

	if err := s.SetMeta(ctx, "k", "v1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta(ctx, "k", "v2"); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.GetMeta(ctx, "k"); v != "v2" {
		t.Fatalf("meta = %q", v)
	}
}
