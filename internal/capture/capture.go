package capture

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Bridges reports whether an interface name is a Docker bridge.
type Bridges interface {
	IsBridge(name string) bool
}

// Stats counts what the capture loop has seen.
type Stats struct {
	Frames   atomic.Uint64
	Queries  atomic.Uint64
	Skipped  atomic.Uint64
	ReadErrs atomic.Uint64
}

// Run reads frames until ctx is done, feeding queries and responses seen on
// Docker bridges into the tracker.
//
// A container's query is received by the host on its bridge (PACKET_HOST),
// still carrying the container's address. The matching response leaves the
// host on the same bridge (PACKET_OUTGOING). Copies on veth interfaces and on
// the uplink (after NAT) are ignored.
func Run(ctx context.Context, sock *Socket, bridges Bridges, tr *Tracker, stats *Stats, log *slog.Logger) {
	names := newIfNames()
	buf := make([]byte, 1<<16)
	lastExpire := time.Now()
	for ctx.Err() == nil {
		f, ok, err := sock.Read(buf)
		if now := time.Now(); now.Sub(lastExpire) >= time.Second {
			tr.Expire(now)
			lastExpire = now
		}
		if err != nil {
			stats.ReadErrs.Add(1)
			log.Warn("capture read failed", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !ok {
			continue
		}
		stats.Frames.Add(1)
		if f.PktType != PacketHost && f.PktType != PacketOutgoing {
			continue
		}
		name := names.get(f.IfIndex)
		if name == "" || !bridges.IsBridge(name) {
			continue
		}
		msgs, err := ParseFrame(f.Data)
		if err != nil {
			stats.Skipped.Add(1)
			continue
		}
		for _, m := range msgs {
			switch {
			case f.PktType == PacketHost && !m.Response && m.Dst.Port() == 53:
				stats.Queries.Add(1)
				tr.Query(f.Time, name, m)
			case f.PktType == PacketOutgoing && m.Response && m.Src.Port() == 53:
				tr.Response(f.Time, m)
			}
		}
	}
	tr.Flush()
}

// ifNames caches interface index to name. Indexes are not reused while an
// interface exists, but a deleted bridge's index can come back for a new
// interface, so entries expire.
type ifNames struct {
	mu sync.Mutex
	m  map[int]ifName
}

type ifName struct {
	name string
	at   time.Time
}

func newIfNames() *ifNames { return &ifNames{m: map[int]ifName{}} }

func (c *ifNames) get(idx int) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[idx]; ok && time.Since(e.at) < time.Minute {
		return e.name
	}
	ifc, err := net.InterfaceByIndex(idx)
	if err != nil {
		delete(c.m, idx)
		return ""
	}
	c.m[idx] = ifName{ifc.Name, time.Now()}
	return ifc.Name
}
