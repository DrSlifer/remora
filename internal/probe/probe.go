package probe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// Kind is the type of a kernel event.
type Kind uint32

// Must match enum ev_type in remora.h.
const (
	Connect  Kind = 1 // connect() or UDP send: destination before NAT
	DNSQuery Kind = 2 // outgoing UDP to port 53
	DNSReply Kind = 3 // incoming UDP from port 53
	TLS      Kind = 4 // first TLS ClientHello on a TCP socket
	HTTP     Kind = 5 // outgoing TCP payload starting with an HTTP method
	Serve    Kind = 6 // a SYN arrived at a listening socket: a server port

	// Unlisted is not a kernel event: remora makes it from the budget
	// counters. Count is how many new destinations went past the
	// container's budget since the last one.
	Unlisted Kind = 100
)

func (k Kind) String() string {
	switch k {
	case Connect:
		return "connect"
	case DNSQuery:
		return "dns-query"
	case DNSReply:
		return "dns-reply"
	case TLS:
		return "tls"
	case HTTP:
		return "http"
	case Serve:
		return "serve"
	case Unlisted:
		return "unlisted"
	}
	return fmt.Sprintf("kind%d", uint32(k))
}

// Protocol numbers.
const (
	TCP uint8 = 6
	UDP uint8 = 17
)

// Event is one kernel event.
type Event struct {
	Kind   Kind
	Time   time.Time
	Cgroup uint64 // cgroup v2 ID of the sending (or receiving) socket
	Cookie uint64 // socket cookie, the same for every event on one socket
	// Dst is the destination the app asked for. For DNSReply it is the
	// server that answered; for Serve, the local address and port.
	Dst netip.AddrPort
	// Src is the packet's source address for DNSQuery, TLS and HTTP (the
	// container's own address, or the host's for host-network containers),
	// the local address for DNSReply, and the remote peer for Serve.
	Src   netip.Addr
	Proto uint8
	Count uint32 // Connect over UDP: sends since the last event for this destination
	Data  []byte // payload for DNS, TLS and HTTP events (may be truncated)
	Total uint32 // payload size in the packet
}

// Hook names, in the order Stats reports them.
var hookNames = []string{"connect4", "connect6", "sendmsg4", "sendmsg6", "egress", "ingress"}

// Probe is a set of attached programs and the reader for their events.
type Probe struct {
	objs  remoraObjects
	links []link.Link
	rd    *ringbuf.Reader
	boot  time.Time // wall-clock time of monotonic zero, for event timestamps
}

// Open loads the programs and attaches them to the cgroup folder at dir.
// Attaching uses BPF links only, so the kernel detaches everything when the
// process exits, however it exits. Needs CAP_BPF and CAP_NET_ADMIN.
func Open(dir string) (*Probe, error) {
	_ = rlimit.RemoveMemlock() // only matters before Linux 5.11

	p := &Probe{}
	if err := loadRemoraObjects(&p.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("the kernel rejected remora's eBPF programs: %+v", ve)
		}
		if errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("loading eBPF programs: %w (add BPF and NET_ADMIN to the container's cap_add)", err)
		}
		return nil, fmt.Errorf("loading eBPF programs: %w", err)
	}

	cg, err := os.Open(dir)
	if err != nil {
		p.Close()
		return nil, err
	}
	defer cg.Close() // links keep their own reference to the cgroup

	attach := []struct {
		prog *ebpf.Program
		typ  ebpf.AttachType
	}{
		{p.objs.Connect4, ebpf.AttachCGroupInet4Connect},
		{p.objs.Connect6, ebpf.AttachCGroupInet6Connect},
		{p.objs.Sendmsg4, ebpf.AttachCGroupUDP4Sendmsg},
		{p.objs.Sendmsg6, ebpf.AttachCGroupUDP6Sendmsg},
		{p.objs.Egress, ebpf.AttachCGroupInetEgress},
		{p.objs.Ingress, ebpf.AttachCGroupInetIngress},
	}
	for i, a := range attach {
		// AttachRawLink never falls back to the older BPF_PROG_ATTACH, whose
		// attachments outlive the process.
		l, err := link.AttachRawLink(link.RawLinkOptions{Target: int(cg.Fd()), Program: a.prog, Attach: a.typ})
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("attaching %s to %s: %w", hookNames[i], dir, err)
		}
		p.links = append(p.links, l)
	}

	p.rd, err = ringbuf.NewReader(p.objs.Events)
	if err != nil {
		p.Close()
		return nil, err
	}

	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		p.Close()
		return nil, err
	}
	p.boot = time.Now().Add(-time.Duration(ts.Nano()))
	return p, nil
}

// Close detaches the programs and frees everything. A blocked Read returns
// ringbuf.ErrClosed.
func (p *Probe) Close() error {
	for _, l := range p.links {
		l.Close()
	}
	p.links = nil
	if p.rd != nil {
		p.rd.Close()
	}
	return p.objs.Close()
}

// ErrClosed is returned by Read after Close.
var ErrClosed = ringbuf.ErrClosed

// Read blocks until the next event.
func (p *Probe) Read() (Event, error) {
	for {
		rec, err := p.rd.Read()
		if err != nil {
			return Event{}, err
		}
		if ev, ok := p.decode(rec.RawSample); ok {
			return ev, nil
		}
	}
}

const connSize = 72 // sizeof(struct conn_ev)

func (p *Probe) decode(b []byte) (Event, bool) {
	if len(b) < connSize {
		return Event{}, false
	}
	var h remoraConnEv
	if err := binary.Read(bytes.NewReader(b[:connSize]), binary.LittleEndian, &h); err != nil {
		return Event{}, false
	}
	ev := Event{
		Kind:   Kind(h.Type),
		Time:   p.boot.Add(time.Duration(h.Ts)),
		Cgroup: h.Cgroup,
		Cookie: h.Cookie,
		Dst:    netip.AddrPortFrom(netip.AddrFrom16(h.Daddr).Unmap(), h.Dport),
		Src:    netip.AddrFrom16(h.Saddr).Unmap(),
		Proto:  h.Proto,
		Count:  h.Count,
	}
	if ev.Kind == Connect || ev.Kind == Serve {
		return ev, true
	}
	if len(b) < connSize+8 {
		return Event{}, false
	}
	n := binary.LittleEndian.Uint32(b[connSize:])
	ev.Total = binary.LittleEndian.Uint32(b[connSize+4:])
	data := b[connSize+8:]
	if int(n) > len(data) {
		return Event{}, false
	}
	ev.Data = bytes.Clone(data[:n]) // the ring buffer slot is reused
	return ev, true
}

// HookStat is one program's counters. RunTime and RunCount stay zero unless
// kernel.bpf_stats_enabled=1.
type HookStat struct {
	Name     string
	RunCount uint64
	RunTime  time.Duration
}

// Stats returns each hook's run count and total run time.
func (p *Probe) Stats() []HookStat {
	progs := []*ebpf.Program{p.objs.Connect4, p.objs.Connect6, p.objs.Sendmsg4, p.objs.Sendmsg6, p.objs.Egress, p.objs.Ingress}
	out := make([]HookStat, 0, len(progs))
	for i, prog := range progs {
		s := HookStat{Name: hookNames[i]}
		if st, err := prog.Stats(); err == nil {
			s.RunCount, s.RunTime = st.RunCount, st.Runtime
		}
		out = append(out, s)
	}
	return out
}

func (p *Probe) counter(i uint32) uint64 {
	var per []uint64
	if err := p.objs.Counters.Lookup(i, &per); err != nil {
		return 0
	}
	var n uint64
	for _, v := range per {
		n += v
	}
	return n
}

// RingbufFull returns how many events the kernel dropped because remora
// fell behind.
func (p *Probe) RingbufFull() uint64 { return p.counter(0) }

// Skipped returns how many hook runs ended early because the container is
// on the "don't record" list.
func (p *Probe) Skipped() uint64 { return p.counter(1) }

// SlowParses returns how many packets had headers outside the packet's
// linear area, so the hooks read them the slower way.
func (p *Probe) SlowParses() uint64 { return p.counter(2) }

// Over is how many new destinations a container sent to past its budget,
// since remora started.
type Over struct{ TCP, UDP uint64 }

// Overflow returns the budget counters by cgroup ID.
func (p *Probe) Overflow() map[uint64]Over {
	out := map[uint64]Over{}
	var k uint64
	var v remoraBudget
	it := p.objs.Budgets.Iterate()
	for it.Next(&k, &v) {
		if v.OverTcp > 0 || v.OverUdp > 0 {
			out[k] = Over{TCP: v.OverTcp, UDP: v.OverUdp}
		}
	}
	return out
}

// SetSkip makes the hooks ignore exactly these cgroup IDs. It works after
// remora has dropped its capabilities on Linux 6.5 and newer, where only
// creating maps and loading programs need CAP_BPF.
func (p *Probe) SetSkip(ids map[uint64]bool) error {
	var stale []uint64
	var k uint64
	var v uint8
	it := p.objs.Skip.Iterate()
	for it.Next(&k, &v) {
		if !ids[k] {
			stale = append(stale, k)
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, k := range stale {
		if err := p.objs.Skip.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	for id := range ids {
		if err := p.objs.Skip.Put(id, uint8(1)); err != nil {
			return err
		}
	}
	return nil
}
