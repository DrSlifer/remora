package docker

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// LabelKey is the container label that overrides the displayed name.
const LabelKey = "remora.name"

// ProjectKey is the label Docker Compose puts on every container it starts.
const ProjectKey = "com.docker.compose.project"

// Owner describes a container.
type Owner struct {
	ContainerID string
	Name        string // container name
	Label       string // remora.name label, or Name
	Project     string // compose project, or ""
	Image       string
	// NetworkMode is "host", "container:<id>", or a network name.
	NetworkMode string
	Network     string // for IP lookups: the network the IP is on
	Running     bool
}

// HostNetwork reports whether the container uses the host's network.
func (o Owner) HostNetwork() bool { return o.NetworkMode == "host" }

// SharedWith returns the ID of the container whose network this one joined
// with network_mode: container:<id>, or "".
func (o Owner) SharedWith() string {
	id, _ := strings.CutPrefix(o.NetworkMode, "container:")
	if id == o.NetworkMode {
		return ""
	}
	return id
}

type ownerEntry struct {
	Owner
	gone time.Time // zero while the container still exists
}

// Source is the part of Client the index needs.
type Source interface {
	Containers(ctx context.Context) ([]Container, error)
	BridgeNetworks(ctx context.Context) ([]Network, error)
	Events(ctx context.Context, fn func(Event)) error
}

// Index maps container IDs and IPs to containers, and knows the host's
// gateway address on each bridge. Containers that go away stay resolvable
// for Grace, so late events from them still get a name.
type Index struct {
	src   Source
	log   *slog.Logger
	Grace time.Duration

	mu         sync.RWMutex
	byIP       map[netip.Addr]ownerEntry
	byID       map[string]ownerEntry
	gateways   map[netip.Addr]bool
	broadcasts map[netip.Addr]bool // broadcast address of each IPv4 bridge subnet
	published  map[Port]Owner
	running    int

	refresh     chan struct{}
	lastOnMiss  time.Time
	missLimiter sync.Mutex
}

// NewIndex returns an empty index. Call Run to fill and maintain it.
func NewIndex(src Source, log *slog.Logger) *Index {
	return &Index{
		src: src, log: log, Grace: 10 * time.Minute,
		byIP: map[netip.Addr]ownerEntry{}, byID: map[string]ownerEntry{}, gateways: map[netip.Addr]bool{},
		broadcasts: map[netip.Addr]bool{}, published: map[Port]Owner{},
		refresh: make(chan struct{}, 1),
	}
}

// Running returns how many containers were running at the last sync.
func (x *Index) Running() int {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.running
}

// IsGateway reports whether ip is the host's address on a Docker bridge.
func (x *Index) IsGateway(ip netip.Addr) bool {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.gateways[ip.Unmap()]
}

// IsBroadcast reports whether ip is the broadcast address of a Docker
// network.
func (x *Index) IsBroadcast(ip netip.Addr) bool {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.broadcasts[ip.Unmap()]
}

// PublishedPort returns the running container that publishes port on the
// host.
func (x *Index) PublishedPort(proto string, port uint16) (Owner, bool) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	o, ok := x.published[Port{Proto: proto, Public: port}]
	return o, ok
}

// Owners returns every known container, stopped ones included.
func (x *Index) Owners() []Owner {
	x.mu.RLock()
	defer x.mu.RUnlock()
	out := make([]Owner, 0, len(x.byID))
	for _, e := range x.byID {
		out = append(out, e.Owner)
	}
	return out
}

// ByID returns the container with this ID, running or stopped. On a miss it
// resyncs (at most every 500 ms) and tries again, which covers a container whose start
// event hasn't been processed yet.
func (x *Index) ByID(ctx context.Context, id string) (Owner, bool) {
	get := func() (Owner, bool) {
		x.mu.RLock()
		defer x.mu.RUnlock()
		e, ok := x.byID[id]
		return e.Owner, ok
	}
	if o, ok := get(); ok {
		return o, true
	}
	if !x.resyncOnMiss(ctx) {
		return Owner{}, false
	}
	return get()
}

// Lookup returns the container holding ip, resyncing on a miss like ByID.
func (x *Index) Lookup(ctx context.Context, ip netip.Addr) (Owner, bool) {
	if o, ok := x.Peek(ip); ok {
		return o, true
	}
	if !x.resyncOnMiss(ctx) {
		return Owner{}, false
	}
	return x.Peek(ip)
}

// Peek is Lookup without the resync.
func (x *Index) Peek(ip netip.Addr) (Owner, bool) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	e, ok := x.byIP[ip.Unmap()]
	return e.Owner, ok
}

func (x *Index) resyncOnMiss(ctx context.Context) bool {
	x.missLimiter.Lock()
	if time.Since(x.lastOnMiss) < 500*time.Millisecond {
		x.missLimiter.Unlock()
		return false
	}
	x.lastOnMiss = time.Now()
	x.missLimiter.Unlock()
	if err := x.Sync(ctx); err != nil {
		x.log.Warn("docker resync failed", "err", err)
		return false
	}
	return true
}

// Sync reloads containers and networks from Docker.
func (x *Index) Sync(ctx context.Context) error {
	nets, err := x.src.BridgeNetworks(ctx)
	if err != nil {
		return err
	}
	cts, err := x.src.Containers(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	gateways := map[netip.Addr]bool{}
	broadcasts := map[netip.Addr]bool{}
	for _, n := range nets {
		for _, g := range n.Gateways {
			gateways[g] = true
		}
		for _, p := range n.Subnets {
			if b, ok := broadcastOf(p); ok {
				broadcasts[b] = true
			}
		}
	}
	published := map[Port]Owner{}
	ips := map[netip.Addr]Owner{}
	ids := map[string]Owner{}
	running := 0
	for _, c := range cts {
		isRunning := c.State == "running" || c.State == ""
		if isRunning {
			running++
		}
		o := Owner{ContainerID: c.ID, Name: c.Name, Label: c.Labels[LabelKey], Project: c.Labels[ProjectKey],
			Image: c.Image, NetworkMode: c.NetworkMode, Running: isRunning}
		if o.Label == "" {
			o.Label = c.Name
		}
		ids[c.ID] = o
		if isRunning {
			for _, pt := range c.Ports {
				published[pt] = o
			}
		}
		for netName, ep := range c.Networks {
			on := o
			on.Network = netName
			for _, a := range []netip.Addr{ep.IPv4, ep.IPv6} {
				if a.IsValid() {
					ips[a.Unmap()] = on
				}
			}
		}
	}

	x.mu.Lock()
	defer x.mu.Unlock()
	age(x.byIP, ips, now, x.Grace)
	age(x.byID, ids, now, x.Grace)
	for ip, o := range ips {
		x.byIP[ip] = ownerEntry{Owner: o}
	}
	for id, o := range ids {
		x.byID[id] = ownerEntry{Owner: o}
	}
	x.gateways = gateways
	x.broadcasts = broadcasts
	x.published = published
	x.running = running
	return nil
}

// age marks entries missing from current as gone, and deletes them once
// they have been gone longer than grace.
func age[K comparable](m map[K]ownerEntry, current map[K]Owner, now time.Time, grace time.Duration) {
	for k, e := range m {
		if _, still := current[k]; still {
			continue
		}
		switch {
		case e.gone.IsZero():
			e.gone = now
			m[k] = e
		case now.Sub(e.gone) > grace:
			delete(m, k)
		}
	}
}

// Run keeps the index current: it resyncs on Docker events (debounced),
// every minute, and reconnects the event stream when it drops. onChange, if
// set, is called after each resync triggered by an event.
func (x *Index) Run(ctx context.Context, onChange func()) {
	go x.watchEvents(ctx)
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	debounce := time.NewTimer(0)
	defer debounce.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-x.refresh:
			debounce.Reset(300 * time.Millisecond)
		case <-debounce.C:
			if err := x.Sync(ctx); err != nil && ctx.Err() == nil {
				x.log.Warn("docker sync failed", "err", err)
			}
			if onChange != nil {
				onChange()
			}
		case <-tick.C:
			if err := x.Sync(ctx); err != nil && ctx.Err() == nil {
				x.log.Warn("docker sync failed", "err", err)
			}
		}
	}
}

func (x *Index) watchEvents(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := x.src.Events(ctx, func(Event) {
			select {
			case x.refresh <- struct{}{}:
			default:
			}
		})
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		x.log.Warn("docker event stream ended; reconnecting", "err", err, "in", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		select { // events may have been missed while disconnected
		case x.refresh <- struct{}{}:
		default:
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

// broadcastOf returns the broadcast address of an IPv4 subnet.
func broadcastOf(p netip.Prefix) (netip.Addr, bool) {
	if !p.Addr().Is4() || p.Bits() >= 31 {
		return netip.Addr{}, false
	}
	a := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3]) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}
