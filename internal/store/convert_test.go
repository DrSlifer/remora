package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// The first v2 layout, as released in aefa0eb and 325b4c1.
const v2aSchema = `
CREATE TABLE connections (id INTEGER PRIMARY KEY, ts_first INTEGER NOT NULL, ts_last INTEGER NOT NULL,
	container TEXT NOT NULL, container_id TEXT NOT NULL DEFAULT '', project TEXT NOT NULL DEFAULT '',
	proto TEXT NOT NULL, dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, name TEXT NOT NULL DEFAULT '',
	name_source TEXT NOT NULL DEFAULT '', scope TEXT NOT NULL, peer TEXT NOT NULL DEFAULT '', count INTEGER NOT NULL);
CREATE INDEX connections_ts ON connections(ts_last);
CREATE INDEX connections_container_ts ON connections(container, ts_last);
CREATE TABLE dns (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, container TEXT NOT NULL, container_id TEXT NOT NULL DEFAULT '',
	project TEXT NOT NULL DEFAULT '', server TEXT NOT NULL DEFAULT '', qname TEXT NOT NULL, qtype TEXT NOT NULL,
	answered INTEGER NOT NULL DEFAULT 0, rcode TEXT NOT NULL DEFAULT '', answers TEXT NOT NULL DEFAULT '', latency_us INTEGER NOT NULL DEFAULT 0);
CREATE INDEX dns_ts ON dns(ts);
CREATE INDEX dns_container_ts ON dns(container, ts);
CREATE TABLE requests (id INTEGER PRIMARY KEY, ts_first INTEGER NOT NULL, ts_last INTEGER NOT NULL, container TEXT NOT NULL,
	container_id TEXT NOT NULL DEFAULT '', project TEXT NOT NULL DEFAULT '', method TEXT NOT NULL, host TEXT NOT NULL DEFAULT '',
	path TEXT NOT NULL, dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, count INTEGER NOT NULL);
CREATE INDEX requests_ts ON requests(ts_last);
CREATE INDEX requests_container_ts ON requests(container, ts_last);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO meta VALUES ('session_secret', 'keep-me');
INSERT INTO connections VALUES
	(1, 1000, 1000, 'seerr', 'aaaa', 'seerr', 'tcp', '140.82.112.5', 443, 'api.github.com', 'tls', 'external', '', 1),
	(2, 2000, 2000, 'plex', 'bbbb', 'plex', 'udp', '172.16.36.255', 32414, '', '', 'lan', '', 6),
	(3, 3000, 3000, 'seerr', 'aaaa', 'seerr', 'tcp', '172.18.0.9', 8989, 'sonarr', 'container', 'internal', 'sonarr', 2);
INSERT INTO dns VALUES (1, 1500, 'seerr', 'aaaa', 'seerr', '127.0.0.11:53', 'api.github.com', 'A', 1, 'NOERROR', '140.82.112.5', 900);
INSERT INTO requests VALUES (1, 3000, 3100, 'seerr', 'aaaa', 'seerr', 'GET', 'sonarr:8989', '/api?apikey=***', '172.18.0.9', 8989, 4);
`

func TestConvertFirstLayout(t *testing.T) {
	dir := t.TempDir()
	old, err := sql.Open("sqlite", "file:"+filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(v2aSchema); err != nil {
		t.Fatal(err)
	}
	old.Close()

	var logged bool
	s, err := OpenLog(dir, func(string, ...any) { logged = true })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if !logged {
		t.Error("conversion not reported")
	}
	cs, err := s.Conns(ctx, Filter{})
	if err != nil || len(cs) != 3 {
		t.Fatalf("conns = %+v %v", cs, err)
	}
	if c := cs[2]; c.Container != "seerr" || c.ContainerID != "aaaa" || c.Project != "seerr" || c.Proto != "tcp" ||
		c.Name != "api.github.com" || c.NameSource != NameTLS || c.Scope != ScopeExternal || c.ID != 1 {
		t.Errorf("converted row = %+v", c)
	}
	if c := cs[1]; c.Proto != "udp" || c.Scope != ScopeLAN || c.Count != 6 {
		t.Errorf("converted udp row = %+v", c)
	}
	if c := cs[0]; c.Peer != "sonarr" || c.NameSource != NameContainer || c.Scope != ScopeInternal {
		t.Errorf("converted internal row = %+v", c)
	}
	if ls, _ := s.Lookups(ctx, Filter{Containers: []string{"seerr"}}); len(ls) != 1 || ls[0].Answers[0] != "140.82.112.5" {
		t.Errorf("lookups = %+v", ls)
	}
	if rs, _ := s.Requests(ctx, Filter{Projects: []string{"seerr"}}); len(rs) != 1 || rs[0].Count != 4 {
		t.Errorf("requests = %+v", rs)
	}
	if v, _ := s.GetMeta(ctx, "session_secret"); v != "keep-me" {
		t.Error("meta lost")
	}
	// New rows keep working, and reopening doesn't convert again.
	if err := s.Write(ctx, Batch{Conns: []Conn{{Source: Source{Container: "seerr", ContainerID: "aaaa", Project: "seerr"}, Proto: "tcp", DstIP: "1.1.1.1", DstPort: 443, Scope: ScopeExternal, Count: 1}}}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	logged = false
	s2, err := OpenLog(dir, func(string, ...any) { logged = true })
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if logged {
		t.Error("converted twice")
	}
	if names, _ := s2.Containers(ctx); len(names) != 2 {
		t.Errorf("containers = %v", names)
	}
}
