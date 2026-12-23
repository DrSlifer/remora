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
	"sync"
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
	// ScopeUnlisted rows count new destinations a container sent to past
	// its budget (10 a second, bursts of 200); they have no address.
	ScopeUnlisted = "unlisted"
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

	mu   sync.Mutex
	refs map[Source]int64 // containers table IDs
}

// Rows refer to their container by number; the containers table holds each
// name, ID and project once. Protocol, destination type and name source are
// stored as small numbers. Measured on rows shaped like a busy server's
// traffic, this is 58% smaller than storing the text in every row.
const schema = `
CREATE TABLE IF NOT EXISTS containers (
	id           INTEGER PRIMARY KEY,
	name         TEXT NOT NULL,
	container_id TEXT NOT NULL DEFAULT '',
	project      TEXT NOT NULL DEFAULT '',
	UNIQUE (name, container_id, project)
);
CREATE TABLE IF NOT EXISTS connections (
	id          INTEGER PRIMARY KEY,
	ts_first    INTEGER NOT NULL,
	ts_last     INTEGER NOT NULL,
	src         INTEGER NOT NULL,
	proto       INTEGER NOT NULL,
	dst_ip      TEXT NOT NULL,
	dst_port    INTEGER NOT NULL,
	name        TEXT NOT NULL DEFAULT '',
	name_source INTEGER NOT NULL DEFAULT 0,
	scope       INTEGER NOT NULL,
	peer        TEXT NOT NULL DEFAULT '',
	count       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS connections_ts ON connections(ts_last);
CREATE INDEX IF NOT EXISTS connections_src_ts ON connections(src, ts_last);
CREATE TABLE IF NOT EXISTS dns (
	id         INTEGER PRIMARY KEY,
	ts         INTEGER NOT NULL,
	src        INTEGER NOT NULL,
	server     TEXT NOT NULL DEFAULT '',
	qname      TEXT NOT NULL,
	qtype      TEXT NOT NULL,
	answered   INTEGER NOT NULL DEFAULT 0,
	rcode      TEXT NOT NULL DEFAULT '',
	answers    TEXT NOT NULL DEFAULT '',
	latency_us INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS dns_ts ON dns(ts);
CREATE INDEX IF NOT EXISTS dns_src_ts ON dns(src, ts);
CREATE TABLE IF NOT EXISTS requests (
	id       INTEGER PRIMARY KEY,
	ts_first INTEGER NOT NULL,
	ts_last  INTEGER NOT NULL,
	src      INTEGER NOT NULL,
	method   TEXT NOT NULL,
	host     TEXT NOT NULL DEFAULT '',
	path     TEXT NOT NULL,
	dst_ip   TEXT NOT NULL,
	dst_port INTEGER NOT NULL,
	count    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS requests_ts ON requests(ts_last);
CREATE INDEX IF NOT EXISTS requests_src_ts ON requests(src, ts_last);
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// Codes for the small-number columns. Append only: stored rows use them.
var (
	scopeCodes = []string{"", ScopeExternal, ScopeLAN, ScopeInternal, ScopeHost, ScopeLocalhost, ScopeDockerDNS,
		ScopeCGNAT, ScopeLinkLocal, ScopeMulticast, ScopeBroadcast, ScopeUnlisted}
	nameCodes = []string{"", NameTLS, NameHTTP, NameDNS, NameContainer, NameProtocol}
)

func code(codes []string, v string) int {
	for i, c := range codes {
		if c == v {
			return i
		}
	}
	return 0
}

func decode(codes []string, i int) string {
	if i < 0 || i >= len(codes) {
		return ""
	}
	return codes[i]
}

func protoCode(p string) int {
	if p == "udp" {
		return 17
	}
	return 6
}

func protoName(c int) string {
	if c == 17 {
		return "udp"
	}
	return "tcp"
}

// FileName is the database file in the data folder. v1 used remora.db,
// which v2 leaves alone.
const FileName = "remora2.db"

// Open opens (creating if needed) the database in dir, converting the
// first v2 layout if it finds it.
func Open(dir string) (*Store, error) {
	return OpenLog(dir, nil)
}

// OpenLog is Open with a function to report a conversion.
func OpenLog(dir string, logf func(msg string, args ...any)) (*Store, error) {
	path := filepath.Join(dir, FileName)
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)"
	w, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	converted, err := convertV2a(w)
	if err != nil {
		w.Close()
		return nil, fmt.Errorf("converting %s: %w", path, err)
	}
	if _, err := w.Exec(schema); err != nil {
		w.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if converted > 0 {
		if logf != nil {
			logf("converted the database to store each container once; compacting it", "rows", converted)
		}
		if _, err := w.Exec("VACUUM"); err != nil && logf != nil {
			logf("compacting the database failed; it still works, just larger", "err", err)
		}
	}
	r, err := sql.Open("sqlite", dsn+"&mode=ro")
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(4)
	return &Store{w: w, r: r, refs: map[Source]int64{}}, nil
}

// convertV2a moves rows from the first v2 layout (container name, ID and
// project in every row, text codes) to the current one. It returns how many
// rows it moved, 0 when there was nothing to convert.
func convertV2a(db *sql.DB) (int64, error) {
	var old int
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('connections') WHERE name = 'container'`).Scan(&old); err != nil || old == 0 {
		return 0, err
	}
	caseOf := func(col string, codes []string) string {
		var b strings.Builder
		b.WriteString("CASE " + col)
		for i, c := range codes {
			if c != "" {
				fmt.Fprintf(&b, " WHEN '%s' THEN %d", c, i)
			}
		}
		b.WriteString(" ELSE 0 END")
		return b.String()
	}
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	stmts := []string{
		`DROP INDEX IF EXISTS connections_ts`, `DROP INDEX IF EXISTS connections_container_ts`,
		`DROP INDEX IF EXISTS dns_ts`, `DROP INDEX IF EXISTS dns_container_ts`,
		`DROP INDEX IF EXISTS requests_ts`, `DROP INDEX IF EXISTS requests_container_ts`,
		`ALTER TABLE connections RENAME TO old_connections`,
		`ALTER TABLE dns RENAME TO old_dns`,
		`ALTER TABLE requests RENAME TO old_requests`,
		schema,
		`INSERT OR IGNORE INTO containers (name, container_id, project)
			SELECT container, container_id, project FROM old_connections
			UNION SELECT container, container_id, project FROM old_dns
			UNION SELECT container, container_id, project FROM old_requests`,
		`INSERT INTO connections (id, ts_first, ts_last, src, proto, dst_ip, dst_port, name, name_source, scope, peer, count)
			SELECT o.id, o.ts_first, o.ts_last, k.id, CASE o.proto WHEN 'udp' THEN 17 ELSE 6 END, o.dst_ip, o.dst_port,
				o.name, ` + caseOf("o.name_source", nameCodes) + `, ` + caseOf("o.scope", scopeCodes) + `, o.peer, o.count
			FROM old_connections o JOIN containers k
				ON k.name = o.container AND k.container_id = o.container_id AND k.project = o.project`,
		`INSERT INTO dns (id, ts, src, server, qname, qtype, answered, rcode, answers, latency_us)
			SELECT o.id, o.ts, k.id, o.server, o.qname, o.qtype, o.answered, o.rcode, o.answers, o.latency_us
			FROM old_dns o JOIN containers k
				ON k.name = o.container AND k.container_id = o.container_id AND k.project = o.project`,
		`INSERT INTO requests (id, ts_first, ts_last, src, method, host, path, dst_ip, dst_port, count)
			SELECT o.id, o.ts_first, o.ts_last, k.id, o.method, o.host, o.path, o.dst_ip, o.dst_port, o.count
			FROM old_requests o JOIN containers k
				ON k.name = o.container AND k.container_id = o.container_id AND k.project = o.project`,
	}
	for _, q := range stmts {
		if _, err := tx.Exec(q); err != nil {
			return 0, fmt.Errorf("%w (in %.60s)", err, strings.TrimSpace(q))
		}
	}
	var n int64
	for _, t := range []string{"connections", "dns", "requests"} {
		var c int64
		if err := tx.QueryRow("SELECT count(*) FROM " + t).Scan(&c); err != nil {
			return 0, err
		}
		n += c
	}
	for _, t := range []string{"old_connections", "old_dns", "old_requests"} {
		if _, err := tx.Exec("DROP TABLE " + t); err != nil {
			return 0, err
		}
	}
	return max(n, 1), tx.Commit()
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

// ref returns the containers table ID for src, adding a row if needed.
func (s *Store) ref(ctx context.Context, tx *sql.Tx, src Source) (int64, error) {
	if id, ok := s.refs[src]; ok {
		return id, nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO containers (name, container_id, project) VALUES (?, ?, ?)`,
		src.Container, src.ContainerID, src.Project); err != nil {
		return 0, err
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM containers WHERE name = ? AND container_id = ? AND project = ?`,
		src.Container, src.ContainerID, src.Project).Scan(&id); err != nil {
		return 0, err
	}
	s.refs[src] = id
	return id, nil
}

// Write stores a batch in one transaction.
func (s *Store) Write(ctx context.Context, b Batch) error {
	if len(b.Conns)+len(b.Lookups)+len(b.Requests) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	newRefs := map[Source]bool{}
	ref := func(src Source) (int64, error) {
		if _, ok := s.refs[src]; !ok {
			newRefs[src] = true
		}
		return s.ref(ctx, tx, src)
	}
	for _, c := range b.Conns {
		id, err := ref(c.Source)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO connections
			(ts_first, ts_last, src, proto, dst_ip, dst_port, name, name_source, scope, peer, count)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			ms(c.First), ms(c.Last), id, protoCode(c.Proto), c.DstIP, c.DstPort,
			c.Name, code(nameCodes, c.NameSource), code(scopeCodes, c.Scope), c.Peer, c.Count); err != nil {
			return err
		}
	}
	for _, l := range b.Lookups {
		id, err := ref(l.Source)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO dns
			(ts, src, server, qname, qtype, answered, rcode, answers, latency_us)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			ms(l.Time), id, l.Server, l.Name, l.Type, b2i(l.Answered), l.RCode,
			strings.Join(l.Answers, " "), l.Latency.Microseconds()); err != nil {
			return err
		}
	}
	for _, r := range b.Requests {
		id, err := ref(r.Source)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO requests
			(ts_first, ts_last, src, method, host, path, dst_ip, dst_port, count)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			ms(r.First), ms(r.Last), id, r.Method, r.Host, r.Path, r.DstIP, r.DstPort, r.Count); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		for src := range newRefs { // the rows behind these IDs were rolled back
			delete(s.refs, src)
		}
		return err
	}
	return nil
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
func (w *where) sel(col string, vals []any, exclude bool) {
	if len(vals) == 0 {
		return
	}
	op := " IN "
	if exclude {
		op = " NOT IN "
	}
	w.add(col+op+"(?"+strings.Repeat(",?", len(vals)-1)+")", vals...)
}

// common adds the container, project and hidden filters; the query joins
// the containers table as k.
func (w *where) common(f Filter) {
	w.sel("k.name", toAny(f.Containers), f.ExcludeContainers)
	w.sel("k.project", toAny(f.Projects), f.ExcludeProjects)
	w.sel("k.name", toAny(f.Hide), true)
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
		w.add(`(c.name LIKE ? ESCAPE '\' OR c.dst_ip LIKE ? ESCAPE '\' OR c.peer LIKE ? ESCAPE '\')`, p, p, p)
	}
	if len(f.Scopes) > 0 {
		codes := make([]any, len(f.Scopes))
		for i, sc := range f.Scopes {
			codes[i] = code(scopeCodes, sc)
		}
		w.sel("c.scope", codes, false)
	}
	if !f.Since.IsZero() {
		w.add("c.ts_last >= ?", ms(f.Since))
	}
	if f.Before > 0 {
		w.add("c.id < ?", f.Before)
	}
	rows, err := s.r.QueryContext(ctx, `SELECT c.id, c.ts_first, c.ts_last, k.name, k.container_id, k.project, c.proto,
		c.dst_ip, c.dst_port, c.name, c.name_source, c.scope, c.peer, c.count
		FROM connections c JOIN containers k ON k.id = c.src`+w.sql()+
		` ORDER BY c.id DESC LIMIT ?`, append(w.args, f.limit())...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Conn
	for rows.Next() {
		var c Conn
		var first, last int64
		var proto, ns, scope int
		if err := rows.Scan(&c.ID, &first, &last, &c.Container, &c.ContainerID, &c.Project, &proto,
			&c.DstIP, &c.DstPort, &c.Name, &ns, &scope, &c.Peer, &c.Count); err != nil {
			return nil, err
		}
		c.First, c.Last = fromMS(first), fromMS(last)
		c.Proto, c.NameSource, c.Scope = protoName(proto), decode(nameCodes, ns), decode(scopeCodes, scope)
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
		w.add(`(d.qname LIKE ? ESCAPE '\' OR d.answers LIKE ? ESCAPE '\')`, p, p)
	}
	if !f.Since.IsZero() {
		w.add("d.ts >= ?", ms(f.Since))
	}
	if f.Before > 0 {
		w.add("d.id < ?", f.Before)
	}
	rows, err := s.r.QueryContext(ctx, `SELECT d.id, d.ts, k.name, k.container_id, k.project, d.server, d.qname, d.qtype,
		d.answered, d.rcode, d.answers, d.latency_us
		FROM dns d JOIN containers k ON k.id = d.src`+w.sql()+` ORDER BY d.id DESC LIMIT ?`, append(w.args, f.limit())...)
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
		w.add(`(r.host LIKE ? ESCAPE '\' OR r.path LIKE ? ESCAPE '\' OR r.dst_ip LIKE ? ESCAPE '\')`, p, p, p)
	}
	if !f.Since.IsZero() {
		w.add("r.ts_last >= ?", ms(f.Since))
	}
	if f.Before > 0 {
		w.add("r.id < ?", f.Before)
	}
	rows, err := s.r.QueryContext(ctx, `SELECT r.id, r.ts_first, r.ts_last, k.name, k.container_id, k.project, r.method,
		r.host, r.path, r.dst_ip, r.dst_port, r.count
		FROM requests r JOIN containers k ON k.id = r.src`+w.sql()+` ORDER BY r.id DESC LIMIT ?`, append(w.args, f.limit())...)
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

func (s *Store) strings(ctx context.Context, q string) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Containers returns every container name in the log, sorted.
func (s *Store) Containers(ctx context.Context) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT name FROM containers ORDER BY 1`)
}

// Projects returns every compose project in the log, sorted.
func (s *Store) Projects(ctx context.Context) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT project FROM containers WHERE project <> '' ORDER BY 1`)
}

// Prune deletes entries older than before, and containers left with no
// entries, and returns how many entries went.
func (s *Store) Prune(ctx context.Context, before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	if total > 0 {
		if _, err := s.w.ExecContext(ctx, `DELETE FROM containers WHERE
			id NOT IN (SELECT src FROM connections) AND id NOT IN (SELECT src FROM dns) AND id NOT IN (SELECT src FROM requests)`); err != nil {
			return total, err
		}
		s.refs = map[Source]int64{}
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
