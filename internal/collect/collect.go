// Package collect turns kernel events into named connections, DNS lookups
// and HTTP requests, and writes them to the store in batches.
package collect

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/DrSlifer/remora/internal/cgroups"
	"github.com/DrSlifer/remora/internal/dnsmsg"
	"github.com/DrSlifer/remora/internal/docker"
	"github.com/DrSlifer/remora/internal/probe"
	"github.com/DrSlifer/remora/internal/settings"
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
	IsBroadcast(ip netip.Addr) bool
	PublishedPort(proto string, port uint16) (docker.Owner, bool)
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
	Events       [7]atomic.Uint64 // by probe.Kind (kernel events only)
	Unattributed atomic.Uint64    // events whose cgroup matched no container
	Skipped      atomic.Uint64    // events from "don't record" containers that reached remora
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

	// Settings returns the settings page's current values. Nil means
	// defaults.
	Settings func() settings.Settings

	ConnWait   time.Duration // how long a TCP connection waits for its TLS or HTTP name
	DNSTimeout time.Duration // how long a query waits for its reply
	Window     time.Duration // how often batches are written

	Stats Stats

	hostView atomic.Pointer[HostView]

	now       func() time.Time
	hostAddrs map[netip.Addr]time.Time // the Docker host's addresses, learned
	listeners map[uint16]listener      // TCP ports host-network containers serve on
	pending   map[uint64]*pendingConn  // by socket cookie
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

type listener struct {
	owner docker.Owner
	seen  time.Time
}

// HostView is what remora has learned about the Docker host, for the hooks
// page.
type HostView struct {
	Addrs     []netip.Addr
	Listeners []Listener
}

// Listener is a TCP port a host-network container serves on.
type Listener struct {
	Port      uint16
	Container string
}

// Host returns what remora has learned about the Docker host so far.
func (c *Collector) Host() HostView {
	if v := c.hostView.Load(); v != nil {
		return *v
	}
	return HostView{}
}

// hostForget is how long a learned host address or listener lasts without
// being seen again.
const hostForget = 24 * time.Hour

// pendingConn is a TCP connection waiting up to ConnWait for its TLS or
// HTTP name. It is classified when it finishes, so facts learned in the
// meantime (such as which container serves the port) still apply.
type pendingConn struct {
	ev           probe.Event
	src          store.Source
	owner        docker.Owner
	id           string // source container ID, for the DNS name cache
	at           time.Time
	name, source string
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
	c.hostAddrs = map[netip.Addr]time.Time{}
	c.listeners = map[uint16]listener{}
}

func (c *Collector) settings() settings.Settings {
	if c.Settings == nil {
		return settings.Settings{}
	}
	return c.Settings()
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
	// The kernel skips these containers already; this catches events from
	// before a settings change reached it, or a kernel that refused the update.
	if c.settings().Skips(src.Container, owner.Name) {
		c.Stats.Skipped.Add(1)
		return
	}
	if owner.HostNetwork() {
		c.learnHost(ev, owner)
	}
	switch ev.Kind {
	case probe.Unlisted:
		c.addConn(store.Conn{Source: src, First: ev.Time, Last: ev.Time, Proto: protoName(ev.Proto),
			Scope: store.ScopeUnlisted, Count: int(ev.Count)})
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
	if ev.Proto == probe.UDP {
		conn, keep := c.classify(src, owner, ev)
		if !keep {
			return
		}
		c.nameFromDNS(&conn, id)
		conn.Count = max(int(ev.Count), 1)
		c.addConn(conn)
		return
	}
	if old, ok := c.pending[ev.Cookie]; ok {
		c.finish(old)
	}
	c.pending[ev.Cookie] = &pendingConn{ev: ev, src: src, owner: owner, id: id, at: ev.Time}
}

// onName applies a TLS or HTTP name to the connection it arrived on. A
// connection that remora never saw open (it predates remora, or waited
// longer than ConnWait) is recorded from this event instead.
func (c *Collector) onName(ev probe.Event, src store.Source, owner docker.Owner, id, name, source string) {
	if p, ok := c.pending[ev.Cookie]; ok {
		if name != "" && better(source, p.source) {
			p.name, p.source = name, source
		}
		return
	}
	if source == store.NameHTTP {
		return // later requests on a keep-alive connection
	}
	c.finish(&pendingConn{ev: ev, src: src, owner: owner, id: id, name: name, source: source})
}

// better reports whether name source a beats b.
func better(a, b string) bool {
	rank := map[string]int{store.NameTLS: 4, store.NameHTTP: 3, store.NameDNS: 2, store.NameContainer: 1}
	return rank[a] > rank[b]
}

func (c *Collector) finish(p *pendingConn) {
	conn, keep := c.classify(p.src, p.owner, p.ev)
	if !keep {
		return
	}
	if p.name != "" && better(p.source, conn.NameSource) {
		conn.Name, conn.NameSource = p.name, p.source
	}
	conn.Count = 1
	c.nameFromDNS(&conn, p.id)
	c.addConn(conn)
}

// classify fills in where a connection went. It returns false for traffic
// inside the container that the localhost setting says to skip.
func (c *Collector) classify(src store.Source, owner docker.Owner, ev probe.Event) (store.Conn, bool) {
	dst := ev.Dst.Addr().Unmap()
	port := ev.Dst.Port()
	proto := protoName(ev.Proto)
	conn := store.Conn{Source: src, First: ev.Time, Last: ev.Time, Proto: proto,
		DstIP: dst.String(), DstPort: int(port)}
	toContainer := func(peer docker.Owner) {
		if peer.ContainerID == owner.ContainerID && owner.ContainerID != "" {
			conn.Scope = store.ScopeLocalhost
			return
		}
		conn.Scope, conn.Peer = store.ScopeInternal, peer.Label
		conn.Name, conn.NameSource = peer.Label, store.NameContainer
	}
	switch {
	case dst == dockerDNS && port == 53:
		conn.Scope = store.ScopeDockerDNS
		conn.Name, conn.NameSource = "Docker DNS", store.NameContainer
	case dst.IsLoopback() || dst.IsUnspecified():
		if !owner.HostNetwork() {
			conn.Scope = store.ScopeLocalhost
		} else if l, ok := c.listener(proto, port); ok {
			toContainer(l)
		} else {
			conn.Scope = store.ScopeHost
		}
	case dst.IsMulticast():
		conn.Scope = store.ScopeMulticast
		c.protocolName(&conn, port)
	case c.isBroadcast(dst, ev.Proto):
		conn.Scope = store.ScopeBroadcast
		c.protocolName(&conn, port)
	default:
		if peer, ok := c.Docker.Peek(dst); ok {
			toContainer(peer)
		} else if c.isHost(dst) {
			if peer, ok := c.Docker.PublishedPort(proto, port); ok {
				toContainer(peer)
			} else if l, ok := c.listener(proto, port); ok {
				toContainer(l)
			} else {
				conn.Scope = store.ScopeHost
			}
		} else if cgnat.Contains(dst) {
			conn.Scope = store.ScopeCGNAT
		} else if dst.IsLinkLocalUnicast() {
			conn.Scope = store.ScopeLinkLocal
		} else if dst.IsPrivate() {
			conn.Scope = store.ScopeLAN
		} else {
			conn.Scope = store.ScopeExternal
		}
	}
	if conn.Scope == store.ScopeLocalhost && !c.settings().RecordLocalhost {
		return conn, false
	}
	return conn, true
}

var broadcastAll = netip.MustParseAddr("255.255.255.255")

// isBroadcast: the limited broadcast address, a Docker network's broadcast
// address, or UDP to a private IPv4 address ending in .255 (a guess, but
// UDP to a real machine at .255 is rare).
func (c *Collector) isBroadcast(dst netip.Addr, proto uint8) bool {
	if dst == broadcastAll || c.Docker.IsBroadcast(dst) {
		return true
	}
	return proto == probe.UDP && dst.Is4() && dst.IsPrivate() && dst.As4()[3] == 255
}

func (c *Collector) isHost(ip netip.Addr) bool {
	if c.Docker.IsGateway(ip) {
		return true
	}
	if _, ok := c.hostAddrs[ip]; ok {
		return true
	}
	return slices.Contains(c.settings().HostAddrList(), ip)
}

func (c *Collector) listener(proto string, port uint16) (docker.Owner, bool) {
	if proto != "tcp" {
		return docker.Owner{}, false
	}
	l, ok := c.listeners[port]
	return l.owner, ok
}

// learnHost picks up the Docker host's addresses and the ports host-network
// containers serve on, from a host-network container's packets.
func (c *Collector) learnHost(ev probe.Event, owner docker.Owner) {
	changed := false
	addHost := func(a netip.Addr) {
		if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
			return
		}
		if _, ok := c.hostAddrs[a]; !ok {
			changed = true
		}
		c.hostAddrs[a] = ev.Time
	}
	switch ev.Kind {
	case probe.DNSQuery, probe.TLS, probe.HTTP:
		addHost(ev.Src)
	case probe.DNSReply:
		addHost(ev.Src) // the local address the reply arrived on
	case probe.Serve:
		addHost(ev.Dst.Addr())
		if ev.Proto == probe.TCP {
			if l, ok := c.listeners[ev.Dst.Port()]; !ok || l.owner.ContainerID != owner.ContainerID {
				changed = true
			}
			c.listeners[ev.Dst.Port()] = listener{owner: owner, seen: ev.Time}
		}
	}
	if changed {
		c.publishHost()
	}
}

func (c *Collector) publishHost() {
	var v HostView
	for a := range c.hostAddrs {
		v.Addrs = append(v.Addrs, a)
	}
	slices.SortFunc(v.Addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	for p, l := range c.listeners {
		v.Listeners = append(v.Listeners, Listener{Port: p, Container: l.owner.Label})
	}
	slices.SortFunc(v.Listeners, func(a, b Listener) int { return int(a.Port) - int(b.Port) })
	c.hostView.Store(&v)
}

// protocols names multicast and broadcast traffic by its UDP port.
var protocols = map[uint16]string{
	67: "DHCP", 68: "DHCP", 137: "NetBIOS name service", 138: "NetBIOS datagrams",
	1900: "SSDP", 3702: "WS-Discovery", 5353: "mDNS", 5355: "LLMNR", 6771: "BitTorrent local peer discovery",
	32410: "Plex GDM discovery", 32412: "Plex GDM discovery", 32413: "Plex GDM discovery", 32414: "Plex GDM discovery",
}

func (c *Collector) protocolName(conn *store.Conn, port uint16) {
	if name, ok := protocols[port]; ok {
		conn.Name, conn.NameSource = name, store.NameProtocol
	}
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
	if !now.IsZero() && now.Sub(c.lastPrune) >= time.Minute {
		changed := false
		for a, seen := range c.hostAddrs {
			if now.Sub(seen) > hostForget {
				delete(c.hostAddrs, a)
				changed = true
			}
		}
		for p, l := range c.listeners {
			if now.Sub(l.seen) > hostForget {
				delete(c.listeners, p)
				changed = true
			}
		}
		if changed {
			c.publishHost()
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
