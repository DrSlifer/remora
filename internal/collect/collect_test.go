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
	"github.com/DrSlifer/remora/internal/store"
)

type fakeCgroups map[uint64]string

func (f fakeCgroups) Lookup(id uint64) (string, bool) { v, ok := f[id]; return v, ok }

type fakeDocker struct {
	byID map[string]docker.Owner
	byIP map[netip.Addr]docker.Owner
	gw   netip.Addr
}

func (f fakeDocker) ByID(_ context.Context, id string) (docker.Owner, bool) {
	o, ok := f.byID[id]
	return o, ok
}
func (f fakeDocker) Peek(ip netip.Addr) (docker.Owner, bool) { o, ok := f.byIP[ip]; return o, ok }
func (f fakeDocker) IsGateway(ip netip.Addr) bool            { return ip == f.gw }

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
		Sink: sink, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), RecordLocalhost: true}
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
