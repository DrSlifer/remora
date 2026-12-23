// Package store keeps remora's connection log, DNS lookups and HTTP
// requests in SQLite.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Scope says where a connection went.
const (
	ScopeExternal  = "external"   // a public address
	ScopeLAN       = "lan"        // a private address that isn't a container
	ScopeInternal  = "internal"   // another container
	ScopeHost      = "host"       // the Docker host (bridge gateway, or loopback from a host-network container)
	ScopeLocalhost = "localhost"  // the container's own network namespace
	ScopeDockerDNS = "docker-dns" // Docker's resolver at 127.0.0.11
	ScopeCGNAT     = "cgnat"      // 100.64.0.0/10: Tailscale and carrier-grade NAT
	ScopeLinkLocal = "link-local" // 169.254.0.0/16, fe80::/10
	ScopeMulticast = "multicast"
	ScopeBroadcast = "broadcast"
)

// Name sources, best first.
const (
	NameTLS       = "tls"       // TLS ClientHello server name
	NameHTTP      = "http"      // HTTP Host header
	NameDNS       = "dns"       // the container's earlier DNS answer
	NameContainer = "container" // the destination is a container
	NameProtocol  = "protocol"  // the well-known protocol of a multicast or broadcast port
)

// Source identifies the container an entry belongs to.
type Source struct {
	Container   string // remora.name label, or the container name
	ContainerID string
	Project     string // com.docker.compose.project
}

// Conn is a group of identical connections seen within a few seconds.
type Conn struct {
	ID int64
	Source
	First, Last time.Time
	Proto       string // tcp or udp
	DstIP       string
	DstPort     int
	Name        string
	NameSource  string
	Scope       string
	Peer        string // destination container, for ScopeInternal
	Count       int
}

// Lookup is one DNS query and its reply.
type Lookup struct {
	ID int64
	Source
	Time     time.Time
	Server   string // ip:port the app asked
	Name     string
	Type     string
	Answered bool
	RCode    string
	Answers  []string
	Latency  time.Duration
}

// Request is a group of identical plain-HTTP requests.
type Request struct {
	ID int64
	Source
	First, Last time.Time
	Method      string
	Host        string
	Path        string // query values already masked
	DstIP       string
	DstPort     int
	Count       int
}

// Store is the SQLite database.
type Store struct {
	w *sql.DB // single writer connection
	r *sql.DB // readers
}

const schema = `
CREATE TABLE IF NOT EXISTS connections (
	id           INTEGER PRIMARY KEY,
	ts_first     INTEGER NOT NULL,
	ts_last      INTEGER NOT NULL,
	container    TEXT NOT NULL,
	container_id TEXT NOT NULL DEFAULT '',
	project      TEXT NOT NULL DEFAULT '',
	proto        TEXT NOT NULL,
	dst_ip       TEXT NOT NULL,
	dst_port     INTEGER NOT NULL,
	name         TEXT NOT NULL DEFAULT '',
	name_source  TEXT NOT NULL DEFAULT '',
	scope        TEXT NOT NULL,
	peer         TEXT NOT NULL DEFAULT '',
	count        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS connections_ts ON connections(ts_last);
CREATE INDEX IF NOT EXISTS connections_container_ts ON connections(container, ts_last);
CREATE TABLE IF NOT EXISTS dns (
	id           INTEGER PRIMARY KEY,
	ts           INTEGER NOT NULL,
	container    TEXT NOT NULL,
	container_id TEXT NOT NULL DEFAULT '',
	project      TEXT NOT NULL DEFAULT '',
	server       TEXT NOT NULL DEFAULT '',
	qname        TEXT NOT NULL,
	qtype        TEXT NOT NULL,
	answered     INTEGER NOT NULL DEFAULT 0,
	rcode        TEXT NOT NULL DEFAULT '',
	answers      TEXT NOT NULL DEFAULT '',
	latency_us   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS dns_ts ON dns(ts);
CREATE INDEX IF NOT EXISTS dns_container_ts ON dns(container, ts);
CREATE TABLE IF NOT EXISTS requests (
	id           INTEGER PRIMARY KEY,
	ts_first     INTEGER NOT NULL,
	ts_last      INTEGER NOT NULL,
	container    TEXT NOT NULL,
	container_id TEXT NOT NULL DEFAULT '',
	project      TEXT NOT NULL DEFAULT '',
	method       TEXT NOT NULL,
	host         TEXT NOT NULL DEFAULT '',
	path         TEXT NOT NULL,
	dst_ip       TEXT NOT NULL,
	dst_port     INTEGER NOT NULL,
	count        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS requests_ts ON requests(ts_last);
CREATE INDEX IF NOT EXISTS requests_container_ts ON requests(container, ts_last);
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// FileName is the database file in the data folder. v1 used remora.db,
// which v2 leaves alone.
const FileName = "remora2.db"

// Open opens (creating if needed) the database in dir.
func Open(dir string) (*Store, error) {
	path := filepath.Join(dir, FileName)
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)"
	w, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	if _, err := w.Exec(schema); err != nil {
		w.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	r, err := sql.Open("sqlite", dsn+"&mode=ro")
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(4)
	return &Store{w: w, r: r}, nil
}

// Close closes the database.
func (s *Store) Close() error {
	return errors.Join(s.r.Close(), s.w.Close())
}

func ms(t time.Time) int64     { return t.UnixMilli() }
func fromMS(v int64) time.Time { return time.UnixMilli(v) }

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Batch is everything the collector flushes at once.
type Batch struct {
	Conns    []Conn
	Lookups  []Lookup
	Requests []Request
}

// Write stores a batch in one transaction.
func (s *Store) Write(ctx context.Context, b Batch) error {
	if len(b.Conns)+len(b.Lookups)+len(b.Requests) == 0 {
		return nil
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, c := range b.Conns {
		if _, err := tx.ExecContext(ctx, `INSERT INTO connections
			(ts_first, ts_last, container, container_id, project, proto, dst_ip, dst_port, name, name_source, scope, peer, count)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			ms(c.First), ms(c.Last), c.Container, c.ContainerID, c.Project, c.Proto, c.DstIP, c.DstPort,
			c.Name, c.NameSource, c.Scope, c.Peer, c.Count); err != nil {
			return err
		}
	}
	for _, l := range b.Lookups {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dns
			(ts, container, container_id, project, server, qname, qtype, answered, rcode, answers, latency_us)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			ms(l.Time), l.Container, l.ContainerID, l.Project, l.Server, l.Name, l.Type, b2i(l.Answered), l.RCode,
			strings.Join(l.Answers, " "), l.Latency.Microseconds()); err != nil {
			return err
		}
	}
	for _, r := range b.Requests {
		if _, err := tx.ExecContext(ctx, `INSERT INTO requests
			(ts_first, ts_last, container, container_id, project, method, host, path, dst_ip, dst_port, count)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			ms(r.First), ms(r.Last), r.Container, r.ContainerID, r.Project, r.Method, r.Host, r.Path, r.DstIP, r.DstPort, r.Count); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Filter selects log entries. Zero fields match everything.
type Filter struct {
	Containers        []string // only these containers, or with ExcludeContainers, all but these
	ExcludeContainers bool
	Projects          []string // the same for compose projects
	ExcludeProjects   bool
	Hide              []string // containers left out in any case (hidden by default)
	Text              string   // substring of the name, host, path or IP
	Scopes            []string // connections only
	Since             time.Time
	Before            int64 // entries with a smaller ID, for paging
	Limit             int
}

func (f Filter) limit() int {
	if f.Limit <= 0 || f.Limit > 1000 {
		return 200
	}
	return f.Limit
}

type where struct {
	parts []string
	args  []any
}

func (w *where) add(cond string, args ...any) {
	w.parts = append(w.parts, cond)
	w.args = append(w.args, args...)
}

// sel adds "col IN (...)" or "col NOT IN (...)".
func (w *where) sel(col string, vals []string, exclude bool) {
	if len(vals) == 0 {
		return
	}
	op := " IN "
	if exclude {
		op = " NOT IN "
	}
	w.add(col+op+"(?"+strings.Repeat(",?", len(vals)-1)+")", toAny(vals)...)
}

func (w *where) common(f Filter) {
	w.sel("container", f.Containers, f.ExcludeContainers)
	w.sel("project", f.Projects, f.ExcludeProjects)
	w.sel("container", f.Hide, true)
}

func (w *where) sql() string {
	if len(w.parts) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(w.parts, " AND ")
}

func like(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(strings.ToLower(s)) + "%"
}

// Conns returns connection log entries, newest first.
func (s *Store) Conns(ctx context.Context, f Filter) ([]Conn, error) {
	var w where
	w.common(f)
	if f.Text != "" {
		p := like(f.Text)
		w.add(`(name LIKE ? ESCAPE '\' OR dst_ip LIKE ? ESCAPE '\' OR peer LIKE ? ESCAPE '\')`, p, p, p)
	}
	if len(f.Scopes) > 0 {
		w.add("scope IN (?"+strings.Repeat(",?", len(f.Scopes)-1)+")", toAny(f.Scopes)...)
	}
	if !f.Since.IsZero() {
		w.add("ts_last >= ?", ms(f.Since))
	}
	if f.Before > 0 {
		w.add("id < ?", f.Before)
	}
	rows, err := s.r.QueryContext(ctx, `SELECT id, ts_first, ts_last, container, container_id, project, proto,
		dst_ip, dst_port, name, name_source, scope, peer, count FROM connections`+w.sql()+
		` ORDER BY id DESC LIMIT ?`, append(w.args, f.limit())...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Conn
	for rows.Next() {
		var c Conn
		var first, last int64
		if err := rows.Scan(&c.ID, &first, &last, &c.Container, &c.ContainerID, &c.Project, &c.Proto,
			&c.DstIP, &c.DstPort, &c.Name, &c.NameSource, &c.Scope, &c.Peer, &c.Count); err != nil {
			return nil, err
		}
		c.First, c.Last = fromMS(first), fromMS(last)
		out = append(out, c)
	}
	return out, rows.Err()
}

// Lookups returns DNS lookups, newest first.
func (s *Store) Lookups(ctx context.Context, f Filter) ([]Lookup, error) {
	var w where
	w.common(f)
	if f.Text != "" {
		p := like(f.Text)
		w.add(`(qname LIKE ? ESCAPE '\' OR answers LIKE ? ESCAPE '\')`, p, p)
	}
	if !f.Since.IsZero() {
		w.add("ts >= ?", ms(f.Since))
	}
	if f.Before > 0 {
		w.add("id < ?", f.Before)
	}
	rows, err := s.r.QueryContext(ctx, `SELECT id, ts, container, container_id, project, server, qname, qtype,
		answered, rcode, answers, latency_us FROM dns`+w.sql()+` ORDER BY id DESC LIMIT ?`, append(w.args, f.limit())...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Lookup
	for rows.Next() {
		var l Lookup
		var ts, lat int64
		var answered int
		var answers string
		if err := rows.Scan(&l.ID, &ts, &l.Container, &l.ContainerID, &l.Project, &l.Server, &l.Name, &l.Type,
			&answered, &l.RCode, &answers, &lat); err != nil {
			return nil, err
		}
		l.Time, l.Answered, l.Latency = fromMS(ts), answered == 1, time.Duration(lat)*time.Microsecond
		if answers != "" {
			l.Answers = strings.Split(answers, " ")
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// Requests returns plain-HTTP requests, newest first.
func (s *Store) Requests(ctx context.Context, f Filter) ([]Request, error) {
	var w where
	w.common(f)
	if f.Text != "" {
		p := like(f.Text)
		w.add(`(host LIKE ? ESCAPE '\' OR path LIKE ? ESCAPE '\' OR dst_ip LIKE ? ESCAPE '\')`, p, p, p)
	}
	if !f.Since.IsZero() {
		w.add("ts_last >= ?", ms(f.Since))
	}
	if f.Before > 0 {
		w.add("id < ?", f.Before)
	}
	rows, err := s.r.QueryContext(ctx, `SELECT id, ts_first, ts_last, container, container_id, project, method,
		host, path, dst_ip, dst_port, count FROM requests`+w.sql()+` ORDER BY id DESC LIMIT ?`, append(w.args, f.limit())...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Request
	for rows.Next() {
		var r Request
		var first, last int64
		if err := rows.Scan(&r.ID, &first, &last, &r.Container, &r.ContainerID, &r.Project, &r.Method,
			&r.Host, &r.Path, &r.DstIP, &r.DstPort, &r.Count); err != nil {
			return nil, err
		}
		r.First, r.Last = fromMS(first), fromMS(last)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Containers returns every container name in the log, sorted.
func (s *Store) Containers(ctx context.Context) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT container FROM connections
		UNION SELECT container FROM dns UNION SELECT container FROM requests ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Projects returns every compose project in the log, sorted.
func (s *Store) Projects(ctx context.Context) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT project FROM connections WHERE project <> ''
		UNION SELECT project FROM dns WHERE project <> '' UNION SELECT project FROM requests WHERE project <> '' ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Prune deletes entries older than before and returns how many went.
func (s *Store) Prune(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	for _, q := range []string{
		"DELETE FROM connections WHERE ts_last < ?",
		"DELETE FROM dns WHERE ts < ?",
		"DELETE FROM requests WHERE ts_last < ?",
	} {
		res, err := s.w.ExecContext(ctx, q, ms(before))
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// GetMeta returns a stored setting, or "".
func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.r.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetMeta stores a setting.
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.w.ExecContext(ctx, "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value)
	return err
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
