package store

import (
	"context"
	"testing"
	"time"
)

func TestWriteAndFilter(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now().Truncate(time.Millisecond)
	old := now.Add(-8 * 24 * time.Hour)
	sonarr := Source{Container: "sonarr", ContainerID: "s", Project: "arr"}
	err = s.Write(ctx, Batch{
		Conns: []Conn{
			{Source: sonarr, First: now, Last: now, Proto: "tcp", DstIP: "1.1.1.1", DstPort: 443, Name: "cloudflare-dns.com", NameSource: NameTLS, Scope: ScopeExternal, Count: 2},
			{Source: sonarr, First: now, Last: now, Proto: "tcp", DstIP: "172.18.0.9", DstPort: 9696, Name: "prowlarr", NameSource: NameContainer, Scope: ScopeInternal, Peer: "prowlarr", Count: 1},
			{Source: Source{Container: "plex"}, First: old, Last: old, Proto: "udp", DstIP: "8.8.8.8", DstPort: 53, Scope: ScopeExternal, Count: 1},
		},
		Lookups:  []Lookup{{Source: sonarr, Time: now, Server: "127.0.0.11:53", Name: "100%_sure.example", Type: "A", Answered: true, RCode: "NOERROR", Answers: []string{"1.2.3.4", "5.6.7.8"}, Latency: 1500 * time.Microsecond}},
		Requests: []Request{{Source: sonarr, First: now, Last: now, Method: "GET", Host: "prowlarr:9696", Path: "/api?apikey=***", DstIP: "172.18.0.9", DstPort: 9696, Count: 4}},
	})
	if err != nil {
		t.Fatal(err)
	}

	all, err := s.Conns(ctx, Filter{})
	if err != nil || len(all) != 3 || all[0].Container != "plex" {
		t.Fatalf("all = %+v %v", all, err)
	}
	ext, _ := s.Conns(ctx, Filter{Scopes: []string{ScopeExternal}, Since: now.Add(-time.Hour)})
	if len(ext) != 1 || ext[0].Name != "cloudflare-dns.com" || ext[0].Count != 2 || ext[0].Project != "arr" || !ext[0].Last.Equal(now) {
		t.Fatalf("external = %+v", ext)
	}
	byText, _ := s.Conns(ctx, Filter{Text: "PROWL"})
	if len(byText) != 1 || byText[0].Peer != "prowlarr" {
		t.Fatalf("text = %+v", byText)
	}
	// LIKE wildcards in the search box are literal.
	ls, _ := s.Lookups(ctx, Filter{Text: "100%_"})
	if len(ls) != 1 || ls[0].Latency != 1500*time.Microsecond || len(ls[0].Answers) != 2 {
		t.Fatalf("lookups = %+v", ls)
	}
	if ls, _ := s.Lookups(ctx, Filter{Text: "100%x"}); len(ls) != 0 {
		t.Fatal("% matched as a wildcard")
	}
	rs, _ := s.Requests(ctx, Filter{Containers: []string{"sonarr"}})
	if len(rs) != 1 || rs[0].Count != 4 {
		t.Fatalf("requests = %+v", rs)
	}
	if cs, _ := s.Conns(ctx, Filter{Containers: []string{"sonarr"}, ExcludeContainers: true}); len(cs) != 1 || cs[0].Container != "plex" {
		t.Fatalf("exclude = %+v", cs)
	}
	if cs, _ := s.Conns(ctx, Filter{Projects: []string{"arr"}, Hide: []string{"plex"}}); len(cs) != 2 {
		t.Fatalf("project = %+v", cs)
	}
	if cs, _ := s.Conns(ctx, Filter{Hide: []string{"sonarr"}}); len(cs) != 1 {
		t.Fatalf("hide = %+v", cs)
	}
	if ps, _ := s.Projects(ctx); len(ps) != 1 || ps[0] != "arr" {
		t.Fatalf("projects = %v", ps)
	}
	names, _ := s.Containers(ctx)
	if len(names) != 2 || names[0] != "plex" || names[1] != "sonarr" {
		t.Fatalf("containers = %v", names)
	}
	n, err := s.Prune(ctx, now.Add(-7*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("prune = %d %v", n, err)
	}
}
