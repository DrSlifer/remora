package probe

import (
	"encoding/binary"
	"os"
	"testing"
)

// TestHookCost times the packet hooks with the kernel's test-run feature on
// typical packets that remora ignores, which is what nearly every packet is.
// It needs CAP_BPF, CAP_NET_ADMIN and CAP_SYS_ADMIN, so it only runs with
// REMORA_BENCH=1, e.g. in a throwaway privileged container.
func TestHookCost(t *testing.T) {
	if os.Getenv("REMORA_BENCH") != "1" {
		t.Skip("set REMORA_BENCH=1 to run")
	}
	var objs remoraObjects
	if err := loadRemoraObjects(&objs, nil); err != nil {
		t.Fatal(err)
	}
	defer objs.Close()
	cases := []struct {
		name string
		ingr bool
		pkt  []byte
	}{
		{"egress tcp bulk data", false, ipv4(6, 40000, 443, 0x18, 1400)},
		{"egress udp 6881", false, ipv4(17, 6881, 51413, 0, 300)},
		{"ingress tcp bulk data", true, ipv4(6, 443, 40000, 0x10, 1400)},
		{"ingress tcp syn", true, ipv4(6, 51000, 32400, 0x02, 0)},
		{"ingress udp 6881", true, ipv4(17, 51413, 6881, 0, 300)},
	}
	for _, c := range cases {
		prog := objs.Egress
		if c.ingr {
			prog = objs.Ingress
		}
		ret, per, err := prog.Benchmark(c.pkt, 2_000_000, nil)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if ret != 1 {
			t.Errorf("%s: returned %d, want 1 (allow)", c.name, ret)
		}
		t.Logf("%-24s %4d ns per run", c.name, per.Nanoseconds())
	}
}

// ipv4 builds an Ethernet + IPv4 + TCP/UDP packet with n payload bytes.
func ipv4(proto uint8, sport, dport uint16, tcpFlags uint8, n int) []byte {
	l4 := 8
	if proto == 6 {
		l4 = 20
	}
	b := make([]byte, 14+20+l4+n)
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+l4+n))
	ip[8] = 64
	ip[9] = proto
	copy(ip[12:], []byte{172, 18, 0, 5})
	copy(ip[16:], []byte{203, 0, 113, 9})
	t := ip[20:]
	binary.BigEndian.PutUint16(t[0:], sport)
	binary.BigEndian.PutUint16(t[2:], dport)
	if proto == 6 {
		t[12] = 5 << 4
		t[13] = tcpFlags
	} else {
		binary.BigEndian.PutUint16(t[4:], uint16(8+n))
	}
	for i := range n {
		t[l4+i] = 0xAB // not TLS, not HTTP
	}
	return b
}

// TestLoadWithStartupCaps loads the programs the way remora does at
// startup. Run it with only CAP_BPF and CAP_NET_ADMIN (REMORA_LOADTEST=1):
// a test run with more privileges hides verifier rules that only apply
// without CAP_PERFMON or CAP_SYS_ADMIN.
func TestLoadWithStartupCaps(t *testing.T) {
	if os.Getenv("REMORA_LOADTEST") != "1" {
		t.Skip("set REMORA_LOADTEST=1 to run")
	}
	var objs remoraObjects
	if err := loadRemoraObjects(&objs, nil); err != nil {
		t.Fatal(err)
	}
	objs.Close()
}
