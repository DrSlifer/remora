// Package collect turns kernel events into named connections, DNS lookups
// and HTTP requests, and writes them to the store in batches.
package collect

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/DrSlifer/remora/internal/cgroups"
	"github.com/DrSlifer/remora/internal/dnsmsg"
	"github.com/DrSlifer/remora/internal/docker"
	"github.com/DrSlifer/remora/internal/probe"
	"github.com/DrSlifer/remora/internal/sniff"
	"github.com/DrSlifer/remora/internal/store"
)

// Cgroups maps cgroup IDs to container IDs.
type Cgroups interface {
	Lookup(cgroup uint64) (string, bool)
}

// Docker describes containers.
type Docker interface {
	ByID(ctx context.Context, id string) (docker.Owner, bool)
	Peek(ip netip.Addr) (docker.Owner, bool)
	IsGateway(ip netip.Addr) bool
}

// Sink receives batches.
type Sink interface {
	Write(ctx context.Context, b store.Batch) error
}

// Labels for events that can't be tied to a running container.
const (
	UnknownLabel  = "unknown container"
	BuildKitLabel = "docker build"
)

// Stats are counters for the stats page. Safe to read from any goroutine.
type Stats struct {
	Events       [6]atomic.Uint64 // by probe.Kind
	Unattributed atomic.Uint64    // events whose cgroup matched no container
	Unparsed     atomic.Uint64    // DNS, TLS or HTTP payloads that didn't parse
	WriteErrors  atomic.Uint64
	LastWrite    atomic.Int64 // unix nanoseconds
}

// Collector is single-threaded: Run owns all state.
type Collector struct {
	Cgroups Cgroups
	Docker  Docker
	Sink    Sink
	Log     *slog.Logger

	// RecordLocalhost keeps connections inside a container's own network
	// namespace (to 127.0.0.1, or to its own IP). Off by default.
	RecordLocalhost bool

	ConnWait   time.Duration // how long a TCP connection waits for its TLS or HTTP name
	DNSTimeout time.Duration // how long a query waits for its reply
	Window     time.Duration // how often batches are written

	Stats Stats

	now       func() time.Time
	pending   map[uint64]*pendingConn // by socket cookie
	queries   map[queryKey]*pendingQuery
	names     map[string]map[netip.Addr]learned // by container ID
	lastPrune time.Time
	// Events from a container remora doesn't know yet wait here, in order,
	// for up to DeferFor while the container lists catch up.
	deferred   []deferredEvent
	deferredCg map[uint64]int
	conns      map[connKey]*store.Conn
	requests   map[reqKey]*store.Request
	lookups    []store.Lookup
}

type deferredEvent struct {
	ev    probe.Event
	since time.Time
}

// DeferFor is how long events from an unrecognised cgroup wait for the
// container to show up before they're recorded as UnknownLabel.
const DeferFor = 3 * time.Second

const maxDeferred = 8192

type pendingConn struct {
	c  store.Conn
	at time.Time
	id string // source container ID, for the DNS name cache
}

type queryKey struct {
	cookie uint64
	id     uint16
}

type pendingQuery struct {
	l store.Lookup
}

type learned struct {
	name    string
	expires time.Time
}

type connKey struct {
	src                           store.Source
	proto, ip                     string
	port                          int
	name, nameSource, scope, peer string
}

type reqKey struct {
	src                    store.Source
	method, host, path, ip string
	port                   int
}

func (c *Collector) init() {
	if c.ConnWait == 0 {
		c.ConnWait = 3 * time.Second
	}
	if c.DNSTimeout == 0 {
		c.DNSTimeout = 5 * time.Second
	}
	if c.Window == 0 {
		c.Window = 10 * time.Second
	}
	if c.now == nil {
		c.now = time.Now
	}
	c.pending = map[uint64]*pendingConn{}
	c.queries = map[queryKey]*pendingQuery{}
	c.names = map[string]map[netip.Addr]learned{}
	c.conns = map[connKey]*store.Conn{}
	c.requests = map[reqKey]*store.Request{}
	c.deferredCg = map[uint64]int{}
}

// Run handles events until ctx is done or events closes, then writes what
// it has.
func (c *Collector) Run(ctx context.Context, events <-chan probe.Event) {
	c.init()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	lastFlush := c.now()
	for {
		select {
		case <-ctx.Done():
			c.retryDeferred(context.Background(), time.Time{})
			c.expire(time.Time{})
			c.flush(context.Background())
			return
		case ev, ok := <-events:
			if !ok {
				c.retryDeferred(ctx, time.Time{})
				c.expire(time.Time{})
				c.flush(context.Background())
				return
			}
			c.handle(ctx, ev)
		case <-tick.C:
			now := c.now()
			c.retryDeferred(ctx, now)
			c.expire(now)
			if now.Sub(lastFlush) >= c.Window {
				c.flush(ctx)
				lastFlush = now
			}
		}
	}
}

func (c *Collector) handle(ctx context.Context, ev probe.Event) {
	if int(ev.Kind) < len(c.Stats.Events) {
		c.Stats.Events[ev.Kind].Add(1)
	}
	if c.deferredCg[ev.Cgroup] > 0 { // keep this cgroup's events in order
		c.deferEvent(ev)
		return
	}
	src, owner, id, ok := c.resolve(ctx, ev.Cgroup)
	if !ok && len(c.deferred) < maxDeferred {
		c.deferEvent(ev)
		return
	}
	if !ok {
		c.Stats.Unattributed.Add(1)
	}
	c.process(ev, src, owner, id)
}

func (c *Collector) deferEvent(ev probe.Event) {
	c.deferred = append(c.deferred, deferredEvent{ev: ev, since: c.now()})
	c.deferredCg[ev.Cgroup]++
}

// retryDeferred handles waiting events whose container is now known, and
// those that waited DeferFor, in arrival order. A zero now handles all.
func (c *Collector) retryDeferred(ctx context.Context, now time.Time) {
	if len(c.deferred) == 0 {
		return
	}
	type res struct {
		src   store.Source
		owner docker.Owner
		id    string
		ok    bool
	}
	tried := map[uint64]res{}
	keep := c.deferred[:0]
	for _, d := range c.deferred {
		r, done := tried[d.ev.Cgroup]
		if !done {
			r.src, r.owner, r.id, r.ok = c.resolve(ctx, d.ev.Cgroup)
			tried[d.ev.Cgroup] = r
		}
		if !r.ok && !now.IsZero() && now.Sub(d.since) < DeferFor {
			keep = append(keep, d)
			continue
		}
		if !r.ok {
			c.Stats.Unattributed.Add(1)
		}
		c.deferredCg[d.ev.Cgroup]--
		if c.deferredCg[d.ev.Cgroup] <= 0 {
			delete(c.deferredCg, d.ev.Cgroup)
		}
		c.process(d.ev, r.src, r.owner, r.id)
	}
	clear(c.deferred[len(keep):])
	c.deferred = keep
}

func (c *Collector) process(ev probe.Event, src store.Source, owner docker.Owner, id string) {
	switch ev.Kind {
	case probe.Connect:
		c.onConnect(ev, src, owner, id)
	case probe.TLS:
		sni, _, ok := sniff.ClientHello(ev.Data)
		if !ok {
			c.Stats.Unparsed.Add(1)
		}
		c.onName(ev, src, owner, id, sni, store.NameTLS)
	case probe.HTTP:
		req, ok := sniff.HTTPRequest(ev.Data)
		if !ok {
			c.Stats.Unparsed.Add(1)
			return
		}
		c.addRequest(store.Request{Source: src, First: ev.Time, Last: ev.Time, Method: req.Method, Host: req.Host,
			Path: req.Path, DstIP: ev.Dst.Addr().String(), DstPort: int(ev.Dst.Port()), Count: 1})
		c.onName(ev, src, owner, id, hostOnly(req.Host), store.NameHTTP)
	case probe.DNSQuery:
		m, err := dnsmsg.Parse(ev.Data)
		if err != nil || m.Response {
			c.Stats.Unparsed.Add(1)
			return
		}
		c.queries[queryKey{ev.Cookie, m.ID}] = &pendingQuery{l: store.Lookup{
			Source: src, Time: ev.Time, Server: ev.Dst.String(), Name: m.Name, Type: m.Type}}
	case probe.DNSReply:
		m, err := dnsmsg.Parse(ev.Data)
		if err != nil || !m.Response {
			c.Stats.Unparsed.Add(1)
			return
		}
		if id != "" && m.RCode == "NOERROR" {
			c.learn(id, m, ev.Time)
		}
		k := queryKey{ev.Cookie, m.ID}
		q, ok := c.queries[k]
		if !ok || q.l.Name != m.Name {
			return // the query was lost or belongs to another socket
		}
		delete(c.queries, k)
		q.l.Answered, q.l.RCode, q.l.Answers = true, m.RCode, m.Answers
		q.l.Latency = ev.Time.Sub(q.l.Time)
		c.lookups = append(c.lookups, q.l)
	}
}

// resolve names the container behind a cgroup ID. When it can't, it still
// returns the UnknownLabel source to record the event under.
func (c *Collector) resolve(ctx context.Context, cgroup uint64) (store.Source, docker.Owner, string, bool) {
	id, ok := c.Cgroups.Lookup(cgroup)
	if !ok {
		return store.Source{Container: UnknownLabel}, docker.Owner{}, "", false
	}
	if id == cgroups.BuildKit {
		return store.Source{Container: BuildKitLabel}, docker.Owner{}, "", true
	}
	o, ok := c.Docker.ByID(ctx, id)
	if !ok {
		return store.Source{Container: UnknownLabel + " " + id[:min(12, len(id))], ContainerID: id}, docker.Owner{ContainerID: id}, id, false
	}
	return store.Source{Container: o.Label, ContainerID: id, Project: o.Project}, o, id, true
}

func (c *Collector) onConnect(ev probe.Event, src store.Source, owner docker.Owner, id string) {
	conn, keep := c.classify(src, owner, ev)
	if !keep {
		return
	}
	if ev.Proto == probe.UDP {
		c.nameFromDNS(&conn, id)
		conn.Count = max(int(ev.Count), 1)
		c.addConn(conn)
		return
	}
	if old, ok := c.pending[ev.Cookie]; ok {
		c.finish(old)
	}
	conn.Count = 1
	c.pending[ev.Cookie] = &pendingConn{c: conn, at: ev.Time, id: id}
}

// onName applies a TLS or HTTP name to the connection it arrived on. A
// connection that remora never saw open (it predates remora, or waited
// longer than ConnWait) is recorded from this event instead.
func (c *Collector) onName(ev probe.Event, src store.Source, owner docker.Owner, id, name, source string) {
	if p, ok := c.pending[ev.Cookie]; ok {
		if name != "" && better(source, p.c.NameSource) {
			p.c.Name, p.c.NameSource = name, source
		}
		if source == store.NameTLS {
			c.finish(p) // nothing better than the TLS name will come
			delete(c.pending, ev.Cookie)
		}
		return
	}
	if source == store.NameHTTP {
		return // later requests on a keep-alive connection
	}
	conn, keep := c.classify(src, owner, ev)
	if !keep {
		return
	}
	if name != "" {
		conn.Name, conn.NameSource = name, source
	}
	conn.Count = 1
	c.nameFromDNS(&conn, id)
	c.addConn(conn)
}

// better reports whether name source a beats b.
func better(a, b string) bool {
	rank := map[string]int{store.NameTLS: 4, store.NameHTTP: 3, store.NameDNS: 2, store.NameContainer: 1}
	return rank[a] > rank[b]
}

func (c *Collector) finish(p *pendingConn) {
	if p.c.Name == "" {
		c.nameFromDNS(&p.c, p.id)
	}
	c.addConn(p.c)
}

// classify fills in where a connection went. It returns false for traffic
// inside the container that RecordLocalhost says to skip.
func (c *Collector) classify(src store.Source, owner docker.Owner, ev probe.Event) (store.Conn, bool) {
	dst := ev.Dst.Addr().Unmap()
	conn := store.Conn{Source: src, First: ev.Time, Last: ev.Time, Proto: protoName(ev.Proto),
		DstIP: dst.String(), DstPort: int(ev.Dst.Port())}
	switch {
	case dst == dockerDNS && ev.Dst.Port() == 53:
		conn.Scope = store.ScopeDockerDNS
		conn.Name, conn.NameSource = "Docker DNS", store.NameContainer
	case dst.IsLoopback() || dst.IsUnspecified():
		if owner.HostNetwork() {
			conn.Scope = store.ScopeHost
		} else {
			conn.Scope = store.ScopeLocalhost
		}
	default:
		if peer, ok := c.Docker.Peek(dst); ok {
			if peer.ContainerID == owner.ContainerID && owner.ContainerID != "" {
				conn.Scope = store.ScopeLocalhost
			} else {
				conn.Scope, conn.Peer = store.ScopeInternal, peer.Label
				conn.Name, conn.NameSource = peer.Label, store.NameContainer
			}
		} else if c.Docker.IsGateway(dst) {
			conn.Scope = store.ScopeHost
		} else if dst.IsPrivate() || dst.IsLinkLocalUnicast() || cgnat.Contains(dst) {
			conn.Scope = store.ScopeLAN
		} else {
			conn.Scope = store.ScopeExternal
		}
	}
	if conn.Scope == store.ScopeLocalhost && !c.RecordLocalhost {
		return conn, false
	}
	return conn, true
}

var (
	dockerDNS = netip.MustParseAddr("127.0.0.11")
	cgnat     = netip.MustParsePrefix("100.64.0.0/10") // Tailscale and carrier NAT
)

func protoName(p uint8) string {
	if p == probe.UDP {
		return "udp"
	}
	return "tcp"
}

// hostOnly strips the port from a Host header, and returns "" for an IP.
func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	return h
}

func (c *Collector) nameFromDNS(conn *store.Conn, id string) {
	if conn.Name != "" || id == "" {
		return
	}
	ip, err := netip.ParseAddr(conn.DstIP)
	if err != nil {
		return
	}
	if l, ok := c.names[id][ip]; ok && c.now().Before(l.expires) {
		conn.Name, conn.NameSource = l.name, store.NameDNS
	}
}

// learn remembers which name each answered address came from, for naming
// the container's later connections. TTLs are clamped to 1 minute .. 2 hours.
func (c *Collector) learn(id string, m dnsmsg.Message, at time.Time) {
	if len(m.Addrs) == 0 {
		return
	}
	ttl := time.Duration(m.TTL) * time.Second
	ttl = min(max(ttl, time.Minute), 2*time.Hour)
	byIP := c.names[id]
	if byIP == nil {
		byIP = map[netip.Addr]learned{}
		c.names[id] = byIP
	}
	for _, a := range m.Addrs {
		byIP[a] = learned{name: m.Name, expires: at.Add(ttl)}
	}
}

func (c *Collector) addConn(conn store.Conn) {
	k := connKey{conn.Source, conn.Proto, conn.DstIP, conn.DstPort, conn.Name, conn.NameSource, conn.Scope, conn.Peer}
	if have, ok := c.conns[k]; ok {
		have.Count += conn.Count
		if conn.First.Before(have.First) {
			have.First = conn.First
		}
		if conn.Last.After(have.Last) {
			have.Last = conn.Last
		}
		return
	}
	c.conns[k] = &conn
}

func (c *Collector) addRequest(r store.Request) {
	k := reqKey{r.Source, r.Method, r.Host, r.Path, r.DstIP, r.DstPort}
	if have, ok := c.requests[k]; ok {
		have.Count += r.Count
		have.Last = r.Last
		return
	}
	c.requests[k] = &r
}

// expire finishes connections that waited long enough for a name, records
// unanswered queries, and forgets expired DNS names. A zero now expires
// everything.
func (c *Collector) expire(now time.Time) {
	for cookie, p := range c.pending {
		if now.IsZero() || now.Sub(p.at) >= c.ConnWait {
			c.finish(p)
			delete(c.pending, cookie)
		}
	}
	for k, q := range c.queries {
		if now.IsZero() || now.Sub(q.l.Time) >= c.DNSTimeout {
			c.lookups = append(c.lookups, q.l)
			delete(c.queries, k)
		}
	}
	if now.IsZero() || now.Sub(c.lastPrune) >= time.Minute {
		c.lastPrune = now
		for id, byIP := range c.names {
			for ip, l := range byIP {
				if !now.IsZero() && now.Before(l.expires) {
					continue
				}
				delete(byIP, ip)
			}
			if len(byIP) == 0 {
				delete(c.names, id)
			}
		}
	}
}

func (c *Collector) flush(ctx context.Context) {
	var b store.Batch
	for _, conn := range c.conns {
		b.Conns = append(b.Conns, *conn)
	}
	for _, r := range c.requests {
		b.Requests = append(b.Requests, *r)
	}
	b.Lookups = c.lookups
	c.conns = map[connKey]*store.Conn{}
	c.requests = map[reqKey]*store.Request{}
	c.lookups = nil
	if err := c.Sink.Write(ctx, b); err != nil {
		c.Stats.WriteErrors.Add(1)
		c.Log.Warn("writing to the database failed; this batch is lost",
			"connections", len(b.Conns), "lookups", len(b.Lookups), "requests", len(b.Requests), "err", err)
		return
	}
	c.Stats.LastWrite.Store(c.now().UnixNano())
}

// PortLabel formats ip:port for display, bracketing IPv6.
func PortLabel(ip string, port int) string {
	return net.JoinHostPort(ip, strconv.Itoa(port))
}
