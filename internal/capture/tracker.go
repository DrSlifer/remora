package capture

import (
	"net/netip"
	"sync"
	"time"
)

// Query is a DNS query a container sent, with its response if one was seen.
type Query struct {
	Time     time.Time
	Bridge   string // interface the query was captured on, e.g. br-1a2b3c4d5e6f
	Client   netip.AddrPort
	Server   netip.AddrPort
	Proto    Proto
	ID       uint16
	Name     string
	Type     string
	Answered bool
	RCode    string
	Answers  []string
	Latency  time.Duration
}

type pendingKey struct {
	proto  Proto
	client netip.AddrPort
	id     uint16
}

// Tracker pairs queries with responses. A query with no response after
// Timeout is emitted unanswered.
type Tracker struct {
	Timeout time.Duration
	Emit    func(Query)

	mu      sync.Mutex
	pending map[pendingKey]*Query
}

// NewTracker returns a Tracker that calls emit for each finished query.
func NewTracker(timeout time.Duration, emit func(Query)) *Tracker {
	return &Tracker{Timeout: timeout, Emit: emit, pending: map[pendingKey]*Query{}}
}

// Query records a query sent by a container.
func (t *Tracker) Query(at time.Time, bridge string, m Message) {
	k := pendingKey{m.Proto, m.Src, m.ID}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, dup := t.pending[k]; dup {
		return // retransmission of a query still in flight
	}
	t.pending[k] = &Query{
		Time: at, Bridge: bridge, Client: m.Src, Server: m.Dst,
		Proto: m.Proto, ID: m.ID, Name: m.Name, Type: m.Type,
	}
}

// Response records a response delivered to a container.
func (t *Tracker) Response(at time.Time, m Message) {
	k := pendingKey{m.Proto, m.Dst, m.ID}
	t.mu.Lock()
	q, ok := t.pending[k]
	if ok && q.Name == m.Name && q.Type == m.Type {
		delete(t.pending, k)
	} else {
		ok = false
	}
	t.mu.Unlock()
	if !ok {
		return
	}
	q.Answered, q.RCode, q.Answers = true, m.RCode, m.Answers
	q.Latency = at.Sub(q.Time)
	t.Emit(*q)
}

// Expire emits queries that have waited longer than Timeout.
func (t *Tracker) Expire(now time.Time) {
	var done []Query
	t.mu.Lock()
	for k, q := range t.pending {
		if now.Sub(q.Time) >= t.Timeout {
			done = append(done, *q)
			delete(t.pending, k)
		}
	}
	t.mu.Unlock()
	for _, q := range done {
		t.Emit(q)
	}
}

// Flush emits every pending query, answered or not. Used at shutdown.
func (t *Tracker) Flush() { t.Expire(time.Now().Add(t.Timeout + time.Hour)) }
