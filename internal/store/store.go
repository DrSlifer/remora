// Package store keeps attributed DNS queries in SQLite.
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

// Source says where a record came from.
const (
	SourceCapture = "capture" // seen on a Docker bridge
	SourceAdGuard = "adguard" // only seen in AdGuard's log
)

// HostLabel is the label for AdGuard entries from this host that no captured
// query explains: the Unraid OS itself or host-network containers.
const HostLabel = "unraid-host"

// Record is one DNS query.
type Record struct {
	ID          int64
	Time        time.Time
	Source      string
	Label       string
	Container   string
	ContainerID string
	Network     string
	ClientIP    string
	Server      string
	Proto       string
	Name        string
	Type        string
	Answered    bool
	RCode       string
	Answers     []string
	Latency     time.Duration
	Blocked     bool
	AdGuard     AdGuardInfo
}

// AdGuardInfo is what AdGuard's query log said about a query.
type AdGuardInfo struct {
	Matched  bool
	Reason   string
	Rule     string
	List     string
	Cached   bool
	Upstream string
}

// Store is the SQLite database.
type Store struct {
	w *sql.DB // single writer connection
	r *sql.DB // readers
}

const schema = `
CREATE TABLE IF NOT EXISTS queries (
	id           INTEGER PRIMARY KEY,
	ts           INTEGER NOT NULL,
	source       TEXT NOT NULL,
	label        TEXT NOT NULL,
	container    TEXT NOT NULL DEFAULT '',
	container_id TEXT NOT NULL DEFAULT '',
	network      TEXT NOT NULL DEFAULT '',
	client_ip    TEXT NOT NULL DEFAULT '',
	server       TEXT NOT NULL DEFAULT '',
	proto        TEXT NOT NULL DEFAULT '',
	qname        TEXT NOT NULL,
	qtype        TEXT NOT NULL,
	answered     INTEGER NOT NULL DEFAULT 0,
	rcode        TEXT NOT NULL DEFAULT '',
	answers      TEXT NOT NULL DEFAULT '',
	latency_us   INTEGER NOT NULL DEFAULT 0,
	blocked      INTEGER NOT NULL DEFAULT 0,
	ag_matched   INTEGER NOT NULL DEFAULT 0,
	ag_reason    TEXT NOT NULL DEFAULT '',
	ag_rule      TEXT NOT NULL DEFAULT '',
	ag_list      TEXT NOT NULL DEFAULT '',
	ag_cached    INTEGER NOT NULL DEFAULT 0,
	ag_upstream  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS queries_ts ON queries(ts);
CREATE INDEX IF NOT EXISTS queries_label_ts ON queries(label, ts);
CREATE INDEX IF NOT EXISTS queries_qname ON queries(qname);
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`

// Open opens (creating if needed) remora.db in dir.
func Open(dir string) (*Store, error) {
	path := filepath.Join(dir, "remora.db")
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_pragma=temp_store(MEMORY)"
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

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Insert stores a record and returns its ID.
func (s *Store) Insert(ctx context.Context, r Record) (int64, error) {
	res, err := s.w.ExecContext(ctx, `INSERT INTO queries
		(ts, source, label, container, container_id, network, client_ip, server, proto, qname, qtype,
		 answered, rcode, answers, latency_us, blocked,
		 ag_matched, ag_reason, ag_rule, ag_list, ag_cached, ag_upstream)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Time.UnixNano(), r.Source, r.Label, r.Container, r.ContainerID, r.Network, r.ClientIP, r.Server, r.Proto,
		r.Name, r.Type, b2i(r.Answered), r.RCode, strings.Join(r.Answers, ","), r.Latency.Microseconds(), b2i(r.Blocked),
		b2i(r.AdGuard.Matched), r.AdGuard.Reason, r.AdGuard.Rule, r.AdGuard.List, b2i(r.AdGuard.Cached), r.AdGuard.Upstream)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetAdGuard records AdGuard's verdict for a captured query.
func (s *Store) SetAdGuard(ctx context.Context, id int64, ag AdGuardInfo, blocked bool) error {
	_, err := s.w.ExecContext(ctx, `UPDATE queries SET ag_matched=1, ag_reason=?, ag_rule=?, ag_list=?,
		ag_cached=?, ag_upstream=?, blocked=? WHERE id=?`,
		ag.Reason, ag.Rule, ag.List, b2i(ag.Cached), ag.Upstream, b2i(blocked), id)
	return err
}

// Prune deletes records older than before and returns how many it removed.
func (s *Store) Prune(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.w.ExecContext(ctx, `DELETE FROM queries WHERE ts < ?`, before.UnixNano())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetMeta returns a stored value, or "" if unset.
func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.w.QueryRowContext(ctx, `SELECT value FROM meta WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetMeta stores a value.
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// Result filters. Blocked wins over everything else, so a query AdGuard
// blocked with NXDOMAIN counts as blocked, not errored.
const (
	StatusAllowed  = "allowed" // answered NOERROR, not blocked
	StatusBlocked  = "blocked"
	StatusErrored  = "errored" // any error code or no answer
	StatusNXDomain = "nxdomain"
	StatusServFail = "servfail"
	StatusRefused  = "refused"
	StatusNoAnswer = "noanswer"
)

// AdGuard match filters.
const (
	AdGuardMatched = "matched" // captured and found in AdGuard's log
	AdGuardWaiting = "waiting" // captured, AdGuard's log not matched yet
	AdGuardMissing = "missing" // captured, never found in AdGuard's log
	AdGuardOnly    = "only"    // only seen in AdGuard's log
)

// statusSQL maps each result filter to its WHERE clause.
var statusSQL = map[string]string{
	StatusAllowed:  "blocked = 0 AND answered = 1 AND rcode = 'NOERROR'",
	StatusBlocked:  "blocked = 1",
	StatusErrored:  "blocked = 0 AND (answered = 0 OR rcode <> 'NOERROR')",
	StatusNXDomain: "blocked = 0 AND answered = 1 AND rcode = 'NXDOMAIN'",
	StatusServFail: "blocked = 0 AND answered = 1 AND rcode = 'SERVFAIL'",
	StatusRefused:  "blocked = 0 AND answered = 1 AND rcode = 'REFUSED'",
	StatusNoAnswer: "blocked = 0 AND answered = 0",
}

// ValidStatus reports whether s is a known result filter.
func ValidStatus(s string) bool { _, ok := statusSQL[s]; return ok }

// ValidAdGuard reports whether s is a known AdGuard match filter.
func ValidAdGuard(s string) bool {
	switch s {
	case AdGuardMatched, AdGuardWaiting, AdGuardMissing, AdGuardOnly:
		return true
	}
	return false
}

// Filter selects records.
type Filter struct {
	Label  string // exact label; "" for all
	Domain string // substring of the name; "" for all
	Status string // "" or one of the Status* values
	// AdGuard is "" or one of the AdGuard* values.
	AdGuard string
	// WaitingSince is when a captured query that AdGuard hasn't matched yet
	// stops counting as "waiting" and starts counting as "not in AdGuard".
	// Captures newer than this are still waiting.
	WaitingSince time.Time
	Since        time.Time
	Before       int64 // only records with ID below this; 0 for none
	Limit        int
}

// Search returns records newest first.
func (s *Store) Search(ctx context.Context, f Filter) ([]Record, error) {
	var where []string
	var args []any
	if f.Label != "" {
		where = append(where, "label = ?")
		args = append(args, f.Label)
	}
	if f.Domain != "" {
		where = append(where, "qname LIKE ? ESCAPE '\\'")
		args = append(args, "%"+likeEscape(strings.ToLower(f.Domain))+"%")
	}
	if c, ok := statusSQL[f.Status]; ok {
		where = append(where, c)
	}
	switch f.AdGuard {
	case AdGuardMatched:
		where = append(where, "source = 'capture' AND ag_matched = 1")
	case AdGuardWaiting:
		where = append(where, "source = 'capture' AND ag_matched = 0 AND ts >= ?")
		args = append(args, f.WaitingSince.UnixNano())
	case AdGuardMissing:
		where = append(where, "source = 'capture' AND ag_matched = 0 AND ts < ?")
		args = append(args, f.WaitingSince.UnixNano())
	case AdGuardOnly:
		where = append(where, "source = 'adguard'")
	}
	if !f.Since.IsZero() {
		where = append(where, "ts >= ?")
		args = append(args, f.Since.UnixNano())
	}
	if f.Before > 0 {
		where = append(where, "id < ?")
		args = append(args, f.Before)
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	q := `SELECT id, ts, source, label, container, container_id, network, client_ip, server, proto, qname, qtype,
		answered, rcode, answers, latency_us, blocked, ag_matched, ag_reason, ag_rule, ag_list, ag_cached, ag_upstream
		FROM queries`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, f.Limit)

	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var r Record
		var ts, latency int64
		var answered, blocked, matched, cached int
		var answers string
		if err := rows.Scan(&r.ID, &ts, &r.Source, &r.Label, &r.Container, &r.ContainerID, &r.Network, &r.ClientIP,
			&r.Server, &r.Proto, &r.Name, &r.Type, &answered, &r.RCode, &answers, &latency, &blocked,
			&matched, &r.AdGuard.Reason, &r.AdGuard.Rule, &r.AdGuard.List, &cached, &r.AdGuard.Upstream); err != nil {
			return nil, err
		}
		r.Time = time.Unix(0, ts)
		r.Latency = time.Duration(latency) * time.Microsecond
		r.Answered, r.Blocked, r.AdGuard.Matched, r.AdGuard.Cached = answered == 1, blocked == 1, matched == 1, cached == 1
		if answers != "" {
			r.Answers = strings.Split(answers, ",")
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// LabelStats summarises one label's queries.
type LabelStats struct {
	Label     string
	Total     int
	Blocked   int
	Domains   int
	LastQuery time.Time
}

// Labels returns per-label counts since a time, busiest first.
func (s *Store) Labels(ctx context.Context, since time.Time) ([]LabelStats, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT label, COUNT(*), SUM(blocked), COUNT(DISTINCT qname), MAX(ts)
		FROM queries WHERE ts >= ? GROUP BY label ORDER BY COUNT(*) DESC`, since.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabelStats
	for rows.Next() {
		var l LabelStats
		var last int64
		if err := rows.Scan(&l.Label, &l.Total, &l.Blocked, &l.Domains, &last); err != nil {
			return nil, err
		}
		l.LastQuery = time.Unix(0, last)
		out = append(out, l)
	}
	return out, rows.Err()
}

// DomainCount is a domain and how often it was queried.
type DomainCount struct {
	Name    string
	Count   int
	Blocked int
}

// TopDomains returns the most-queried names for a label ("" for all).
func (s *Store) TopDomains(ctx context.Context, label string, since time.Time, limit int) ([]DomainCount, error) {
	q := `SELECT qname, COUNT(*), SUM(blocked) FROM queries WHERE ts >= ?`
	args := []any{since.UnixNano()}
	if label != "" {
		q += ` AND label = ?`
		args = append(args, label)
	}
	q += ` GROUP BY qname ORDER BY COUNT(*) DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DomainCount
	for rows.Next() {
		var d DomainCount
		if err := rows.Scan(&d.Name, &d.Count, &d.Blocked); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// AllLabels returns every label in the database, sorted, for filter menus.
func (s *Store) AllLabels(ctx context.Context) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT DISTINCT label FROM queries ORDER BY label`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}
