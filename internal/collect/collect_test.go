package collect

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/DrSlifer/remora/internal/docker"
	"github.com/DrSlifer/remora/internal/probe"
	"github.com/DrSlifer/remora/internal/settings"
	"github.com/DrSlifer/remora/internal/store"
)

type fakeCgroups map[uint64]string

func (f fakeCgroups) Lookup(id uint64) (string, bool) { v, ok := f[id]; return v, ok }

type fakeDocker struct {
	byID map[string]docker.Owner
	byIP map[netip.Addr]docker.Owner
	gw   netip.Addr
	pub  map[uint16]docker.Owner
}

func (f fakeDocker) ByID(_ context.Context, id string) (docker.Owner, bool) {
	o, ok := f.byID[id]
	return o, ok
}
func (f fakeDocker) Peek(ip netip.Addr) (docker.Owner, bool) { o, ok := f.byIP[ip]; return o, ok }
func (f fakeDocker) IsGateway(ip netip.Addr) bool            { return ip == f.gw }
func (f fakeDocker) IsBroadcast(ip netip.Addr) bool          { return ip.String() == "172.18.255.255" }
func (f fakeDocker) PublishedPort(proto string, port uint16) (docker.Owner, bool) {
	o, ok := f.pub[port]
	return o, ok && proto == "tcp"
}

type fakeSink struct{ batches []store.Batch }

func (f *fakeSink) Write(_ context.Context, b store.Batch) error {
	f.batches = append(f.batches, b)
	return nil
}

func (f *fakeSink) all() (b store.Batch) {
	for _, x := range f.batches {
		b.Conns = append(b.Conns, x.Conns...)
		b.Lookups = append(b.Lookups, x.Lookups...)
		b.Requests = append(b.Requests, x.Requests...)
	}
	return b
}

func dnsMsg(t *testing.T, id uint16, name string, response bool, rcode dnsmessage.RCode, a ...string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: response, RCode: rcode})
	b.StartQuestions()
	n := dnsmessage.MustNewName(name + ".")
	b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	for _, s := range a {
		b.AResource(dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 300},
			dnsmessage.AResource{A: netip.MustParseAddr(s).As4()})
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func hello(t *testing.T, name string) []byte {
	c, s := net.Pipe()
	defer s.Close()
	go tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake()
	buf := make([]byte, 4096)
	n, err := s.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	return buf[:n]
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestCollector(t *testing.T) {
	sonarr := docker.Owner{ContainerID: "s", Label: "sonarr", Project: "arr", NetworkMode: "arr"}
	ha := docker.Owner{ContainerID: "h", Label: "homeassistant", NetworkMode: "host"}
	prowlarr := docker.Owner{ContainerID: "p", Label: "prowlarr"}
	sink := &fakeSink{}
	c := &Collector{
		Cgroups: fakeCgroups{1: "s", 2: "h"},
		Docker: fakeDocker{
			byID: map[string]docker.Owner{"s": sonarr, "h": ha},
			byIP: map[netip.Addr]docker.Owner{netip.MustParseAddr("172.18.0.9"): prowlarr},
			gw:   netip.MustParseAddr("172.18.0.1"),
		},
		Sink: sink, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	t0 := time.Unix(1_800_000_000, 0)
	clock := t0
	c.now = func() time.Time { return clock }
	c.init()
	ctx := context.Background()
	ev := func(k probe.Kind, cg, cookie uint64, dst string, proto uint8, data []byte) {
		c.handle(ctx, probe.Event{Kind: k, Time: clock, Cgroup: cg, Cookie: cookie, Dst: ap(dst), Proto: proto, Count: 1, Data: data})
	}

	// sonarr looks up api.example.com through Docker's resolver.
	ev(probe.Connect, 1, 10, "127.0.0.11:53", probe.UDP, nil)
	ev(probe.DNSQuery, 1, 10, "127.0.0.11:53", probe.UDP, dnsMsg(t, 7, "api.example.com", false, 0))
	clock = clock.Add(3 * time.Millisecond)
	ev(probe.DNSReply, 1, 10, "127.0.0.11:53", probe.UDP, dnsMsg(t, 7, "api.example.com", true, 0, "93.184.216.34"))
	// ...then connects to the answer without TLS (named from DNS),
	ev(probe.Connect, 1, 11, "93.184.216.34:8080", probe.TCP, nil)
	// connects to a hard-coded IP with TLS (named from SNI),
	ev(probe.Connect, 1, 12, "1.1.1.1:443", probe.TCP, nil)
	ev(probe.TLS, 1, 12, "1.1.1.1:443", probe.TCP, hello(t, "cloudflare-dns.com"))
	// calls prowlarr's API over plain HTTP,
	ev(probe.Connect, 1, 13, "172.18.0.9:9696", probe.TCP, nil)
	ev(probe.HTTP, 1, 13, "172.18.0.9:9696", probe.TCP, []byte("GET /api/v1/search?apikey=SECRET HTTP/1.1\r\nHost: prowlarr:9696\r\n\r\n"))
	// talks to itself on localhost (skipped by default), and to the host.
	ev(probe.Connect, 1, 14, "127.0.0.1:5432", probe.TCP, nil)
	ev(probe.Connect, 1, 15, "172.18.0.1:8123", probe.TCP, nil)
	// homeassistant (host network) asks a missing name with no reply, and
	// reaches a host service on localhost.
	ev(probe.DNSQuery, 2, 20, "192.168.1.2:53", probe.UDP, dnsMsg(t, 9, "nx.example", false, 0))
	ev(probe.Connect, 2, 21, "127.0.0.1:1883", probe.TCP, nil)
	// An event from a cgroup remora can't place.
	ev(probe.Connect, 99, 30, "8.8.8.8:53", probe.UDP, nil)

	clock = clock.Add(10 * time.Second)
	c.retryDeferred(ctx, clock)
	c.expire(clock)
	c.flush(ctx)
	b := sink.all()

	got := map[string]store.Conn{}
	for _, cn := range b.Conns {
		got[cn.Container+" "+PortLabel(cn.DstIP, cn.DstPort)] = cn
	}
	check := func(key, name, source, scope string) {
		t.Helper()
		cn, ok := got[key]
		if !ok {
			t.Errorf("missing %s; have %v", key, got)
			return
		}
		if cn.Name != name || cn.NameSource != source || cn.Scope != scope {
			t.Errorf("%s = name %q (%s) scope %s; want %q (%s) %s", key, cn.Name, cn.NameSource, cn.Scope, name, source, scope)
		}
	}
	check("sonarr 127.0.0.11:53", "Docker DNS", store.NameContainer, store.ScopeDockerDNS)
	check("sonarr 93.184.216.34:8080", "api.example.com", store.NameDNS, store.ScopeExternal)
	check("sonarr 1.1.1.1:443", "cloudflare-dns.com", store.NameTLS, store.ScopeExternal)
	check("sonarr 172.18.0.9:9696", "prowlarr", store.NameHTTP, store.ScopeInternal)
	check("sonarr 172.18.0.1:8123", "", "", store.ScopeHost)
	check("homeassistant 127.0.0.1:1883", "", "", store.ScopeHost)
	check(UnknownLabel+" 8.8.8.8:53", "", "", store.ScopeExternal)
	if _, ok := got["sonarr 127.0.0.1:5432"]; ok {
		t.Error("same-container localhost recorded while RecordLocalhost is off")
	}
	if got["sonarr 172.18.0.9:9696"].Peer != "prowlarr" || got["sonarr 1.1.1.1:443"].Project != "arr" {
		t.Error("peer or project missing")
	}

	if len(b.Lookups) != 2 {
		t.Fatalf("lookups = %+v", b.Lookups)
	}
	for _, l := range b.Lookups {
		switch l.Name {
		case "api.example.com":
			if !l.Answered || l.Latency != 3*time.Millisecond || l.Answers[0] != "93.184.216.34" || l.Server != "127.0.0.11:53" {
				t.Errorf("answered lookup = %+v", l)
			}
		case "nx.example":
			if l.Answered || l.Container != "homeassistant" {
				t.Errorf("unanswered lookup = %+v", l)
			}
		}
	}
	if len(b.Requests) != 1 || b.Requests[0].Path != "/api/v1/search?apikey=***" || b.Requests[0].Host != "prowlarr:9696" {
		t.Fatalf("requests = %+v", b.Requests)
	}
	if c.Stats.Unattributed.Load() != 1 {
		t.Errorf("unattributed = %d", c.Stats.Unattributed.Load())
	}
}

func TestRepeatedConnectionsAreGrouped(t *testing.T) {
	sink := &fakeSink{}
	c := &Collector{Cgroups: fakeCgroups{1: "s"}, Docker: fakeDocker{byID: map[string]docker.Owner{"s": {ContainerID: "s", Label: "sonarr"}}},
		Sink: sink, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Settings: func() settings.Settings { return settings.Settings{RecordLocalhost: true} }}
	clock := time.Unix(1_800_000_000, 0)
	c.now = func() time.Time { return clock }
	c.init()
	for i := range 50 {
		c.handle(context.Background(), probe.Event{Kind: probe.Connect, Time: clock, Cgroup: 1, Cookie: uint64(i), Dst: ap("127.0.0.1:5432"), Proto: probe.TCP})
		clock = clock.Add(10 * time.Millisecond)
	}
	c.expire(time.Time{})
	c.flush(context.Background())
	b := sink.all()
	if len(b.Conns) != 1 || b.Conns[0].Count != 50 || b.Conns[0].Scope != store.ScopeLocalhost {
		t.Fatalf("conns = %+v", b.Conns)
	}
}

// A container whose first events arrive before remora knows it is named once
// it shows up, with its events kept in order.
func TestLateContainerIsNamed(t *testing.T) {
	sink := &fakeSink{}
	cg := fakeCgroups{}
	dk := fakeDocker{byID: map[string]docker.Owner{}}
	c := &Collector{Cgroups: cg, Docker: dk, Sink: sink, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	clock := time.Unix(1_800_000_000, 0)
	c.now = func() time.Time { return clock }
	c.init()
	ctx := context.Background()
	c.handle(ctx, probe.Event{Kind: probe.Connect, Time: clock, Cgroup: 5, Cookie: 1, Dst: ap("1.1.1.1:443"), Proto: probe.TCP})
	cg[5] = "n" // the cgroup folder appears, then Docker lists the container
	dk.byID["n"] = docker.Owner{ContainerID: "n", Label: "newcomer"}
	c.handle(ctx, probe.Event{Kind: probe.TLS, Time: clock, Cgroup: 5, Cookie: 1, Dst: ap("1.1.1.1:443"), Proto: probe.TCP, Data: hello(t, "one.one.one.one")})
	if len(c.deferred) != 2 {
		t.Fatalf("deferred = %d, want both events held in order", len(c.deferred))
	}
	clock = clock.Add(time.Second)
	c.retryDeferred(ctx, clock)
	c.expire(time.Time{})
	c.flush(ctx)
	b := sink.all()
	if len(b.Conns) != 1 || b.Conns[0].Container != "newcomer" || b.Conns[0].Name != "one.one.one.one" {
		t.Fatalf("conns = %+v", b.Conns)
	}

	// A cgroup that never resolves is recorded as unknown after DeferFor.
	c.handle(ctx, probe.Event{Kind: probe.Connect, Time: clock, Cgroup: 9, Cookie: 2, Dst: ap("8.8.8.8:53"), Proto: probe.UDP})
	c.retryDeferred(ctx, clock.Add(time.Second))
	if len(c.deferred) != 1 {
		t.Fatal("gave up too early")
	}
	c.retryDeferred(ctx, clock.Add(DeferFor+time.Second))
	c.flush(ctx)
	b = sink.all()
	if len(c.deferred) != 0 || b.Conns[len(b.Conns)-1].Container != UnknownLabel || c.Stats.Unattributed.Load() != 1 {
		t.Fatalf("unknown handling: deferred=%d conns=%+v", len(c.deferred), b.Conns)
	}
}

func TestAddressTypesAndDockerHost(t *testing.T) {
	plex := docker.Owner{ContainerID: "p", Label: "plex", NetworkMode: "host"}
	seerr := docker.Owner{ContainerID: "s", Label: "seerr", NetworkMode: "seerr"}
	sonarr := docker.Owner{ContainerID: "n", Label: "sonarr", NetworkMode: "arr"}
	qbit := docker.Owner{ContainerID: "q", Label: "qbittorrent", Name: "qbittorrent", NetworkMode: "vpn"}
	sink := &fakeSink{}
	set := settings.Settings{DontRecord: []string{"qbittorrent"}, HostAddrs: []string{"192.168.50.4"}}
	c := &Collector{
		Cgroups: fakeCgroups{1: "p", 2: "s", 3: "q"},
		Docker: fakeDocker{byID: map[string]docker.Owner{"p": plex, "s": seerr, "q": qbit},
			pub: map[uint16]docker.Owner{8989: sonarr}},
		Sink: sink, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Settings: func() settings.Settings { return set },
	}
	clock := time.Unix(1_800_000_000, 0)
	c.now = func() time.Time { return clock }
	c.init()
	ctx := context.Background()
	ev := func(e probe.Event) { e.Time = clock; c.handle(ctx, e) }

	// seerr connects before remora knows 192.168.1.10 is the host.
	ev(probe.Event{Kind: probe.Connect, Cgroup: 2, Cookie: 1, Dst: ap("192.168.1.10:32400"), Proto: probe.TCP})
	// Plex (host network) serves a connection on 192.168.1.10:32400: remora
	// learns the host's address and who listens on the port.
	ev(probe.Event{Kind: probe.Serve, Cgroup: 1, Cookie: 2, Dst: ap("192.168.1.10:32400"), Src: netip.MustParseAddr("192.168.1.50"), Proto: probe.TCP})
	ev(probe.Event{Kind: probe.Connect, Cgroup: 2, Cookie: 3, Dst: ap("192.168.1.10:32400"), Proto: probe.TCP})
	// A published port of a bridge container, through a manually added host address.
	ev(probe.Event{Kind: probe.Connect, Cgroup: 2, Cookie: 4, Dst: ap("192.168.50.4:8989"), Proto: probe.TCP})
	// Plex's discovery broadcasts and mDNS, and other address types.
	ev(probe.Event{Kind: probe.Connect, Cgroup: 1, Cookie: 5, Dst: ap("172.16.36.255:32414"), Proto: probe.UDP, Count: 6})
	ev(probe.Event{Kind: probe.Connect, Cgroup: 1, Cookie: 6, Dst: ap("172.18.255.255:9999"), Proto: probe.UDP, Count: 1})
	ev(probe.Event{Kind: probe.Connect, Cgroup: 1, Cookie: 7, Dst: ap("224.0.0.251:5353"), Proto: probe.UDP, Count: 1})
	ev(probe.Event{Kind: probe.Connect, Cgroup: 2, Cookie: 8, Dst: ap("100.101.102.103:443"), Proto: probe.TCP})
	ev(probe.Event{Kind: probe.Connect, Cgroup: 2, Cookie: 9, Dst: ap("169.254.169.254:80"), Proto: probe.TCP})
	ev(probe.Event{Kind: probe.Connect, Cgroup: 2, Cookie: 10, Dst: ap("192.168.1.255:80"), Proto: probe.TCP}) // TCP: not a broadcast
	// qbittorrent is on the "don't record" list.
	ev(probe.Event{Kind: probe.Connect, Cgroup: 3, Cookie: 11, Dst: ap("203.0.113.7:6881"), Proto: probe.UDP, Count: 1})

	c.expire(time.Time{})
	c.flush(ctx)
	got := map[string][]store.Conn{}
	for _, cn := range sink.all().Conns {
		k := cn.Container + " " + PortLabel(cn.DstIP, cn.DstPort)
		got[k] = append(got[k], cn)
	}
	check := func(key, name, scope string) {
		t.Helper()
		for _, cn := range got[key] {
			if cn.Name == name && cn.Scope == scope {
				return
			}
		}
		t.Errorf("%s: want name %q scope %s; have %+v", key, name, scope, got[key])
	}
	// Both connections are classified when they finish, after Plex's serve
	// event taught remora the port, so the first one is named too.
	if cs := got["seerr 192.168.1.10:32400"]; len(cs) != 1 || cs[0].Name != "plex" || cs[0].Scope != store.ScopeInternal || cs[0].Count != 2 {
		t.Errorf("seerr to plex = %+v", cs)
	}
	check("seerr 192.168.50.4:8989", "sonarr", store.ScopeInternal)
	check("plex 172.16.36.255:32414", "Plex GDM discovery", store.ScopeBroadcast)
	check("plex 172.18.255.255:9999", "", store.ScopeBroadcast)
	check("plex 224.0.0.251:5353", "mDNS", store.ScopeMulticast)
	check("seerr 100.101.102.103:443", "", store.ScopeCGNAT)
	check("seerr 169.254.169.254:80", "", store.ScopeLinkLocal)
	check("seerr 192.168.1.255:80", "", store.ScopeLAN)
	if len(got["qbittorrent 203.0.113.7:6881"]) != 0 || c.Stats.Skipped.Load() != 1 {
		t.Errorf("don't-record container was recorded: %+v", got["qbittorrent 203.0.113.7:6881"])
	}
	h := c.Host()
	if len(h.Addrs) != 1 || h.Addrs[0].String() != "192.168.1.10" || len(h.Listeners) != 1 || h.Listeners[0].Container != "plex" {
		t.Errorf("host view = %+v", h)
	}
}

func TestUnlistedRows(t *testing.T) {
	sink := &fakeSink{}
	c := &Collector{Cgroups: fakeCgroups{1: "q"}, Docker: fakeDocker{byID: map[string]docker.Owner{"q": {ContainerID: "q", Label: "qbittorrent"}}},
		Sink: sink, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	clock := time.Unix(1_800_000_000, 0)
	c.now = func() time.Time { return clock }
	c.init()
	c.handle(context.Background(), probe.Event{Kind: probe.Unlisted, Time: clock, Cgroup: 1, Proto: probe.UDP, Count: 5820})
	c.flush(context.Background())
	b := sink.all()
	if len(b.Conns) != 1 || b.Conns[0].Scope != store.ScopeUnlisted || b.Conns[0].Count != 5820 || b.Conns[0].Proto != "udp" || b.Conns[0].Container != "qbittorrent" {
		t.Fatalf("conns = %+v", b.Conns)
	}
}
