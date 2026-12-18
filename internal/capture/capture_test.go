package capture

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/dns/dnsmessage"
)

func dnsMsg(t *testing.T, id uint16, resp bool, name string, typ dnsmessage.Type, answers ...netip.Addr) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: resp, RCode: dnsmessage.RCodeSuccess})
	b.EnableCompression()
	must(t, b.StartQuestions())
	must(t, b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}))
	must(t, b.StartAnswers())
	for _, a := range answers {
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 60}
		if a.Is4() {
			must(t, b.AResource(h, dnsmessage.AResource{A: a.As4()}))
		} else {
			must(t, b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: a.As16()}))
		}
	}
	out, err := b.Finish()
	must(t, err)
	return out
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// frame4 builds Ethernet + IPv4 + UDP or TCP around payload.
func frame4(src, dst netip.AddrPort, proto Proto, payload []byte) []byte {
	var l4 []byte
	if proto == UDP {
		l4 = make([]byte, 8, 8+len(payload))
		binary.BigEndian.PutUint16(l4[4:6], uint16(8+len(payload)))
		l4 = append(l4, payload...)
	} else {
		l4 = make([]byte, 20, 22+len(payload))
		l4[12] = 5 << 4
		l4 = binary.BigEndian.AppendUint16(l4, uint16(len(payload)))
		l4 = append(l4, payload...)
	}
	binary.BigEndian.PutUint16(l4[0:2], src.Port())
	binary.BigEndian.PutUint16(l4[2:4], dst.Port())

	ip := make([]byte, 20, 20+len(l4))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(l4)))
	ip[8] = 64
	ip[9] = byte(proto)
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(ip[12:16], s[:])
	copy(ip[16:20], d[:])
	ip = append(ip, l4...)

	eth := make([]byte, 14, 14+len(ip))
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	return append(eth, ip...)
}

func frame6(src, dst netip.AddrPort, payload []byte) []byte {
	l4 := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], src.Port())
	binary.BigEndian.PutUint16(l4[2:4], dst.Port())
	binary.BigEndian.PutUint16(l4[4:6], uint16(8+len(payload)))
	l4 = append(l4, payload...)
	ip := make([]byte, 40, 40+len(l4))
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(l4)))
	ip[6] = byte(UDP)
	s, d := src.Addr().As16(), dst.Addr().As16()
	copy(ip[8:24], s[:])
	copy(ip[24:40], d[:])
	ip = append(ip, l4...)
	eth := make([]byte, 14, 14+len(ip))
	binary.BigEndian.PutUint16(eth[12:14], 0x86dd)
	return append(eth, ip...)
}

var (
	client = netip.MustParseAddrPort("172.23.0.2:53038")
	server = netip.MustParseAddrPort("10.0.1.2:53")
)

func TestParseUDPQueryAndResponse(t *testing.T) {
	q, err := ParseFrame(frame4(client, server, UDP, dnsMsg(t, 7, false, "Example.COM.", dnsmessage.TypeA)))
	must(t, err)
	if len(q) != 1 || q[0].Name != "example.com" || q[0].Type != "A" || q[0].Response || q[0].Src != client {
		t.Fatalf("query = %+v", q)
	}
	r, err := ParseFrame(frame4(server, client, UDP,
		dnsMsg(t, 7, true, "example.com.", dnsmessage.TypeA, netip.MustParseAddr("0.0.0.0"))))
	must(t, err)
	if !r[0].Response || r[0].RCode != "NOERROR" || len(r[0].Answers) != 1 || r[0].Answers[0] != "0.0.0.0" {
		t.Fatalf("response = %+v", r)
	}
}

func TestParseTCP(t *testing.T) {
	m, err := ParseFrame(frame4(client, server, TCP, dnsMsg(t, 9, false, "example.org.", dnsmessage.TypeAAAA)))
	must(t, err)
	if len(m) != 1 || m[0].Proto != TCP || m[0].Type != "AAAA" {
		t.Fatalf("tcp = %+v", m)
	}
}

func TestParseIPv6(t *testing.T) {
	c := netip.MustParseAddrPort("[fd00::2]:4000")
	s := netip.MustParseAddrPort("[fd00::1]:53")
	m, err := ParseFrame(frame6(c, s, dnsMsg(t, 1, false, "v6.test.", dnsmessage.TypeHTTPS)))
	must(t, err)
	if m[0].Src != c || m[0].Type != "HTTPS" {
		t.Fatalf("v6 = %+v", m)
	}
}

func TestParseRejectsOtherTraffic(t *testing.T) {
	other := netip.MustParseAddrPort("10.0.1.2:443")
	if _, err := ParseFrame(frame4(client, other, UDP, []byte("hello"))); err == nil {
		t.Fatal("non-DNS port accepted")
	}
	if _, err := ParseFrame(frame4(client, server, UDP, []byte{1, 2, 3})); err == nil {
		t.Fatal("garbage payload accepted")
	}
	if _, err := ParseFrame([]byte{1, 2, 3}); err == nil {
		t.Fatal("short frame accepted")
	}
}

func TestKernelFilter(t *testing.T) {
	vm, err := bpf.NewVM(dnsFilter())
	must(t, err)
	payload := dnsMsg(t, 1, false, "a.test.", dnsmessage.TypeA)
	cases := []struct {
		name  string
		frame []byte
		want  bool
	}{
		{"udp4 to 53", frame4(client, server, UDP, payload), true},
		{"udp4 from 53", frame4(server, client, UDP, payload), true},
		{"tcp4 to 53", frame4(client, server, TCP, payload), true},
		{"udp4 to 443", frame4(client, netip.MustParseAddrPort("1.1.1.1:443"), UDP, payload), false},
		{"tcp4 to 443", frame4(client, netip.MustParseAddrPort("1.1.1.1:443"), TCP, payload), false},
		{"udp6 to 53", frame6(netip.MustParseAddrPort("[fd00::2]:4000"), netip.MustParseAddrPort("[fd00::1]:53"), payload), true},
		{"udp6 to 80", frame6(netip.MustParseAddrPort("[fd00::2]:4000"), netip.MustParseAddrPort("[fd00::1]:80"), payload), false},
	}
	for _, c := range cases {
		n, err := vm.Run(c.frame)
		must(t, err)
		if got := n > 0; got != c.want {
			t.Errorf("%s: accepted=%v want %v", c.name, got, c.want)
		}
	}
	// Fragments are dropped.
	f := frame4(client, server, UDP, payload)
	binary.BigEndian.PutUint16(f[14+6:14+8], 0x0001)
	if n, _ := vm.Run(f); n > 0 {
		t.Error("fragment accepted")
	}
	// ARP is dropped.
	arp := make([]byte, 42)
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)
	if n, _ := vm.Run(arp); n > 0 {
		t.Error("ARP accepted")
	}
}

func TestTrackerPairs(t *testing.T) {
	var got []Query
	tr := NewTracker(5*time.Second, func(q Query) { got = append(got, q) })
	t0 := time.Now()
	q, _ := ParseFrame(frame4(client, server, UDP, dnsMsg(t, 7, false, "example.com.", dnsmessage.TypeA)))
	r, _ := ParseFrame(frame4(server, client, UDP,
		dnsMsg(t, 7, true, "example.com.", dnsmessage.TypeA, netip.MustParseAddr("93.184.216.34"))))
	tr.Query(t0, "br-abc", q[0])
	tr.Query(t0.Add(time.Millisecond), "br-abc", q[0]) // retransmit
	tr.Response(t0.Add(4*time.Millisecond), r[0])
	tr.Response(t0.Add(5*time.Millisecond), r[0]) // duplicate response
	if len(got) != 1 {
		t.Fatalf("emitted %d, want 1", len(got))
	}
	g := got[0]
	if !g.Answered || g.Latency != 4*time.Millisecond || g.Bridge != "br-abc" || g.Answers[0] != "93.184.216.34" {
		t.Fatalf("query = %+v", g)
	}
}

func TestTrackerExpires(t *testing.T) {
	var got []Query
	tr := NewTracker(5*time.Second, func(q Query) { got = append(got, q) })
	t0 := time.Now()
	q, _ := ParseFrame(frame4(client, server, UDP, dnsMsg(t, 8, false, "slow.test.", dnsmessage.TypeA)))
	tr.Query(t0, "br-abc", q[0])
	tr.Expire(t0.Add(4 * time.Second))
	if len(got) != 0 {
		t.Fatal("expired too early")
	}
	tr.Expire(t0.Add(5 * time.Second))
	if len(got) != 1 || got[0].Answered {
		t.Fatalf("got %+v", got)
	}
}
