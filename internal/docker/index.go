package docker

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

// LabelKey is the container label that overrides the displayed name.
const LabelKey = "remora.name"

// Owner identifies the container that held an IP.
type Owner struct {
	ContainerID string
	Name        string // container name
	Label       string // remora.name label, or Name
	Network     string
}

type ownerEntry struct {
	Owner
	gone time.Time // zero while the container still has the IP
}

// Source is the part of Client the index needs.
type Source interface {
	Containers(ctx context.Context) ([]Container, error)
	BridgeNetworks(ctx context.Context) ([]Network, error)
	Events(ctx context.Context, fn func(Event)) error
}

// Index maps container IPs to containers and knows which interfaces are
// Docker bridges. When a container goes away its IPs stay resolvable for
// Grace, so queries captured just before it stopped are still attributed.
type Index struct {
	src   Source
	log   *slog.Logger
	Grace time.Duration

	mu      sync.RWMutex
	byIP    map[netip.Addr]ownerEntry
	bridges map[string]string // interface -> network name
	ready   bool

	refresh     chan struct{}
	lastOnMiss  time.Time
	missLimiter sync.Mutex
}

// NewIndex returns an empty index. Call Run to fill and maintain it.
func NewIndex(src Source, log *slog.Logger) *Index {
	return &Index{
		src: src, log: log, Grace: 2 * time.Minute,
		byIP: map[netip.Addr]ownerEntry{}, bridges: map[string]string{},
		refresh: make(chan struct{}, 1),
	}
}

// IsBridge reports whether name is a Docker bridge interface.
func (x *Index) IsBridge(name string) bool {
	x.mu.RLock()
	defer x.mu.RUnlock()
	_, ok := x.bridges[name]
	return ok
}

// BridgeCount returns how many Docker bridges are known.
func (x *Index) BridgeCount() int {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return len(x.bridges)
}

// Ready reports whether the index has loaded at least once.
func (x *Index) Ready() bool {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.ready
}

// Lookup returns the container that holds ip. On a miss it triggers a
// resync (at most every 2 seconds) and tries once more, which covers a
// container that queried before its start event was processed.
func (x *Index) Lookup(ctx context.Context, ip netip.Addr) (Owner, bool) {
	if o, ok := x.lookup(ip); ok {
		return o, true
	}
	x.missLimiter.Lock()
	if time.Since(x.lastOnMiss) < 2*time.Second {
		x.missLimiter.Unlock()
		return Owner{}, false
	}
	x.lastOnMiss = time.Now()
	x.missLimiter.Unlock()
	if err := x.Sync(ctx); err != nil {
		x.log.Warn("docker resync failed", "err", err)
	}
	return x.lookup(ip)
}

// Peek is Lookup without the resync on a miss, for addresses that are
// usually not containers (other LAN clients in AdGuard's log).
func (x *Index) Peek(ip netip.Addr) (Owner, bool) { return x.lookup(ip) }

func (x *Index) lookup(ip netip.Addr) (Owner, bool) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	e, ok := x.byIP[ip.Unmap()]
	return e.Owner, ok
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
	bridges := make(map[string]string, len(nets))
	for _, n := range nets {
		bridges[n.Interface] = n.Name
	}
	current := map[netip.Addr]Owner{}
	for _, c := range cts {
		label := c.Labels[LabelKey]
		if label == "" {
			label = c.Name
		}
		for netName, ep := range c.Networks {
			o := Owner{ContainerID: c.ID, Name: c.Name, Label: label, Network: netName}
			for _, a := range []netip.Addr{ep.IPv4, ep.IPv6} {
				if a.IsValid() {
					current[a.Unmap()] = o
				}
			}
		}
	}

	x.mu.Lock()
	defer x.mu.Unlock()
	for ip, e := range x.byIP {
		if _, still := current[ip]; still {
			continue
		}
		switch {
		case e.gone.IsZero():
			e.gone = now
			x.byIP[ip] = e
		case now.Sub(e.gone) > x.Grace:
			delete(x.byIP, ip)
		}
	}
	for ip, o := range current {
		x.byIP[ip] = ownerEntry{Owner: o}
	}
	x.bridges = bridges
	x.ready = true
	return nil
}

// Run keeps the index current: it resyncs on Docker events (debounced),
// every minute, and reconnects the event stream when it drops.
func (x *Index) Run(ctx context.Context) {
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
