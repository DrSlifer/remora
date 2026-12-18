// Package correlate attributes captured queries to containers, stores them,
// and matches them against AdGuard Home's query log.
package correlate

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DrSlifer/remora/internal/adguard"
	"github.com/DrSlifer/remora/internal/capture"
	"github.com/DrSlifer/remora/internal/docker"
	"github.com/DrSlifer/remora/internal/store"
)

// UnknownLabel is used for a captured query whose source IP belongs to no
// known container.
const UnknownLabel = "unknown"

// Store is the part of store.Store the correlator writes to.
type Store interface {
	Insert(ctx context.Context, r store.Record) (int64, error)
	SetAdGuard(ctx context.Context, id int64, ag store.AdGuardInfo, blocked bool) error
}

// Owners resolves IPs to containers.
type Owners interface {
	Lookup(ctx context.Context, ip netip.Addr) (docker.Owner, bool)
	Peek(ip netip.Addr) (docker.Owner, bool)
}

// AdGuard is the part of adguard.Client the correlator reads from.
type AdGuard interface {
	Since(ctx context.Context, after time.Time, maxEntries int) ([]adguard.Entry, error)
	ListName(ctx context.Context, id int64) string
}

// Stats counts correlator outcomes, for the UI and logs.
type Stats struct {
	Captured   atomic.Uint64 // captured queries stored
	Dropped    atomic.Uint64 // captured queries dropped because the queue was full
	Matched    atomic.Uint64 // captured queries matched to an AdGuard entry
	HostOnly   atomic.Uint64 // AdGuard entries from this host with no captured query
	ByIP       atomic.Uint64 // AdGuard entries attributed by client IP (macvlan)
	PollErrors atomic.Uint64
	LastPoll   atomic.Int64 // unix nanos of the last successful AdGuard poll
}

// Config holds the correlator's dependencies and tuning.
type Config struct {
	Store   Store
	Owners  Owners
	AdGuard AdGuard // nil disables AdGuard matching
	HostIPs func() map[netip.Addr]bool
	Log     *slog.Logger

	PollInterval time.Duration
	Window       time.Duration // max clock difference for a match
	// Hold is how long an AdGuard entry waits for its captured query before
	// it is stored as HostLabel. It must exceed the tracker's timeout, since
	// unanswered queries are only emitted after that.
	Hold time.Duration
	// Overlap re-reads this much of AdGuard's log on each poll, because
	// entries are appended when a query finishes but stamped with its start.
	Overlap time.Duration
}

// Correlator owns the matching state. Feed captured queries with Add.
type Correlator struct {
	Config
	Stats Stats

	in chan capture.Query

	// Everything below is touched only by the Run goroutine.
	pending  map[string][]*pendingCapture // name|type -> captures awaiting AdGuard
	waiting  []waitingEntry               // host AdGuard entries awaiting a capture
	seen     map[seenKey]time.Time        // AdGuard entries already handled
	cursor   time.Time                    // newest AdGuard entry time handled
	offsets  []time.Duration              // recent (AdGuard time - capture time)
	offsetMu sync.Mutex
}

type pendingCapture struct {
	id      int64
	at      time.Time // capture time
	added   time.Time
	matched bool
}

type waitingEntry struct {
	e     adguard.Entry
	added time.Time
}

type seenKey struct {
	t            int64
	client, name string
	typ          string
}

// New returns a correlator. Call Run to start it.
func New(c Config) *Correlator {
	if c.PollInterval == 0 {
		c.PollInterval = 10 * time.Second
	}
	if c.Window == 0 {
		c.Window = 2 * time.Second
	}
	if c.Hold == 0 {
		c.Hold = 10 * time.Second
	}
	if c.Overlap == 0 {
		c.Overlap = 15 * time.Second
	}
	return &Correlator{
		Config:  c,
		in:      make(chan capture.Query, 10000),
		pending: map[string][]*pendingCapture{},
		seen:    map[seenKey]time.Time{},
	}
}

// Add queues a captured query. It never blocks the capture loop: when the
// queue is full the query is counted as dropped.
func (c *Correlator) Add(q capture.Query) {
	select {
	case c.in <- q:
	default:
		c.Stats.Dropped.Add(1)
	}
}

// Run processes captured queries and polls AdGuard until ctx is done.
func (c *Correlator) Run(ctx context.Context) {
	// Only AdGuard entries from after startup are relevant: older ones have
	// no captured queries to match.
	c.cursor = time.Now().Add(-c.Window)

	var pollC <-chan time.Time
	if c.AdGuard != nil {
		t := time.NewTicker(c.PollInterval)
		defer t.Stop()
		pollC = t.C
	}
	sweep := time.NewTicker(time.Second)
	defer sweep.Stop()
	for {
		select {
		case <-ctx.Done():
			c.drain()
			return
		case q := <-c.in:
			c.handleCapture(ctx, q)
		case <-pollC:
			c.poll(ctx)
		case now := <-sweep.C:
			c.sweep(ctx, now)
		}
	}
}

// drain stores queued captures at shutdown.
func (c *Correlator) drain() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		select {
		case q := <-c.in:
			c.handleCapture(ctx, q)
		default:
			return
		}
	}
}

func key(name, typ string) string { return name + "|" + typ }

// LooksBlocked reports whether answers are the null addresses AdGuard and
// most blockers return for blocked names.
func LooksBlocked(answers []string) bool {
	if len(answers) == 0 {
		return false
	}
	for _, a := range answers {
		if a != "0.0.0.0" && a != "::" {
			return false
		}
	}
	return true
}

func (c *Correlator) handleCapture(ctx context.Context, q capture.Query) {
	r := store.Record{
		Time: q.Time, Source: store.SourceCapture, Label: UnknownLabel,
		ClientIP: q.Client.Addr().String(), Server: q.Server.String(), Proto: q.Proto.String(),
		Name: q.Name, Type: q.Type, Answered: q.Answered, RCode: q.RCode, Answers: q.Answers,
		Latency: q.Latency, Blocked: LooksBlocked(q.Answers),
	}
	if o, ok := c.Owners.Lookup(ctx, q.Client.Addr()); ok {
		r.Label, r.Container, r.ContainerID, r.Network = o.Label, o.Name, o.ContainerID, o.Network
	}
	id, err := c.Store.Insert(ctx, r)
	if err != nil {
		c.Log.Error("store query", "err", err)
		return
	}
	c.Stats.Captured.Add(1)
	if c.AdGuard == nil {
		return
	}
	p := &pendingCapture{id: id, at: q.Time, added: time.Now()}
	// The AdGuard entry may already be waiting (slow or unanswered query).
	if i := c.bestWaiting(q.Name, q.Type, q.Time); i >= 0 {
		w := c.waiting[i]
		c.waiting = slices.Delete(c.waiting, i, i+1)
		p.matched = true
		c.apply(ctx, p, w.e)
		return
	}
	k := key(q.Name, q.Type)
	c.pending[k] = append(c.pending[k], p)
}

func (c *Correlator) bestWaiting(name, typ string, at time.Time) int {
	best, bestD := -1, c.Window+1
	off := c.offset()
	for i, w := range c.waiting {
		if w.e.Name != name || w.e.Type != typ {
			continue
		}
		if d := absDur(w.e.Time.Add(-off).Sub(at)); d <= c.Window && d < bestD {
			best, bestD = i, d
		}
	}
	return best
}

func (c *Correlator) poll(ctx context.Context) {
	entries, err := c.AdGuard.Since(ctx, c.cursor.Add(-c.Overlap), 20000)
	if err != nil {
		c.Stats.PollErrors.Add(1)
		c.Log.Warn("adguard poll failed", "err", err)
		return
	}
	c.Stats.LastPoll.Store(time.Now().UnixNano())
	hosts := c.HostIPs()
	now := time.Now()
	for _, e := range entries {
		sk := seenKey{e.Time.UnixNano(), e.Client, e.Name, e.Type}
		if _, dup := c.seen[sk]; dup {
			continue
		}
		c.seen[sk] = now
		if e.Time.After(c.cursor) {
			c.cursor = e.Time
		}
		ip, err := netip.ParseAddr(e.Client)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		switch {
		case hosts[ip]:
			if p := c.bestPending(e); p != nil {
				p.matched = true
				c.apply(ctx, p, e)
			} else {
				c.waiting = append(c.waiting, waitingEntry{e: e, added: now})
			}
		default:
			if o, ok := c.Owners.Peek(ip); ok {
				c.storeAdGuardOnly(ctx, e, o.Label, o)
				c.Stats.ByIP.Add(1)
			}
		}
	}
	// Forget seen entries that can no longer be re-read.
	for k := range c.seen {
		if time.Unix(0, k.t).Before(c.cursor.Add(-2 * c.Overlap)) {
			delete(c.seen, k)
		}
	}
}

func (c *Correlator) bestPending(e adguard.Entry) *pendingCapture {
	var best *pendingCapture
	bestD := c.Window + 1
	off := c.offset()
	for _, p := range c.pending[key(e.Name, e.Type)] {
		if p.matched {
			continue
		}
		if d := absDur(e.Time.Add(-off).Sub(p.at)); d <= c.Window && d < bestD {
			best, bestD = p, d
		}
	}
	return best
}

func (c *Correlator) apply(ctx context.Context, p *pendingCapture, e adguard.Entry) {
	c.recordOffset(e.Time.Sub(p.at))
	if err := c.Store.SetAdGuard(ctx, p.id, c.info(ctx, e), e.Blocked()); err != nil {
		c.Log.Error("store adguard match", "err", err)
		return
	}
	c.Stats.Matched.Add(1)
}

func (c *Correlator) info(ctx context.Context, e adguard.Entry) store.AdGuardInfo {
	ag := store.AdGuardInfo{Matched: true, Reason: e.Reason, Cached: e.Cached, Upstream: e.Upstream}
	switch {
	case e.Service != "":
		ag.Rule, ag.List = e.Service, "Blocked services"
	case len(e.Rules) > 0:
		ag.Rule, ag.List = e.Rules[0].Text, c.AdGuard.ListName(ctx, e.Rules[0].ListID)
	}
	return ag
}

func (c *Correlator) storeAdGuardOnly(ctx context.Context, e adguard.Entry, label string, o docker.Owner) {
	r := store.Record{
		Time: e.Time, Source: store.SourceAdGuard, Label: label,
		Container: o.Name, ContainerID: o.ContainerID, Network: o.Network,
		ClientIP: e.Client, Name: e.Name, Type: e.Type,
		Answered: e.Status != "", RCode: e.Status, Answers: e.Answers,
		Blocked: e.Blocked(), AdGuard: c.info(ctx, e),
	}
	if _, err := c.Store.Insert(ctx, r); err != nil {
		c.Log.Error("store adguard entry", "err", err)
	}
}

func (c *Correlator) sweep(ctx context.Context, now time.Time) {
	// AdGuard entries from this host that no capture explained.
	kept := c.waiting[:0]
	for _, w := range c.waiting {
		if now.Sub(w.added) < c.Hold {
			kept = append(kept, w)
			continue
		}
		c.storeAdGuardOnly(ctx, w.e, store.HostLabel, docker.Owner{})
		c.Stats.HostOnly.Add(1)
	}
	c.waiting = kept

	// Captures that AdGuard never logged (another resolver, or AdGuard down)
	// stay stored without a verdict.
	expire := c.MatchDeadline()
	for k, ps := range c.pending {
		ps = slices.DeleteFunc(ps, func(p *pendingCapture) bool { return p.matched || now.Sub(p.added) > expire })
		if len(ps) == 0 {
			delete(c.pending, k)
		} else {
			c.pending[k] = ps
		}
	}
}

// recordOffset tracks the clock difference between AdGuard and this host so
// the match window stays centred when the clocks disagree.
// MatchDeadline is how long a captured query waits for its AdGuard entry.
// After that it is stored as not in AdGuard's log.
func (c *Correlator) MatchDeadline() time.Duration {
	return c.Hold + 2*c.PollInterval + c.Overlap
}

func (c *Correlator) recordOffset(d time.Duration) {
	c.offsetMu.Lock()
	defer c.offsetMu.Unlock()
	c.offsets = append(c.offsets, d)
	if len(c.offsets) > 101 {
		c.offsets = c.offsets[len(c.offsets)-101:]
	}
}

func (c *Correlator) offset() time.Duration {
	c.offsetMu.Lock()
	defer c.offsetMu.Unlock()
	if len(c.offsets) < 11 {
		return 0
	}
	s := slices.Clone(c.offsets)
	slices.Sort(s)
	return s[len(s)/2]
}

// Offset returns the current clock offset estimate (AdGuard minus host).
func (c *Correlator) Offset() time.Duration { return c.offset() }

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
