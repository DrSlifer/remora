package probe

import (
	"encoding/binary"
	"testing"
	"time"
)

// The Go decoder hard-codes the C struct sizes; this catches drift after
// editing remora.h.
func TestLayout(t *testing.T) {
	if n := binary.Size(remoraConnEv{}); n != connSize {
		t.Fatalf("struct conn_ev is %d bytes, decoder expects %d", n, connSize)
	}
	if n := binary.Size(remoraDataEv{}); n != connSize+8+4096 {
		t.Fatalf("struct data_ev is %d bytes", n)
	}
}

func TestDecode(t *testing.T) {
	p := &Probe{boot: time.Unix(1000, 0)}
	b := make([]byte, connSize+8+5)
	binary.LittleEndian.PutUint64(b[0:], uint64(2*time.Second))
	binary.LittleEndian.PutUint64(b[8:], 42)                                        // cgroup
	copy(b[24:40], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 11}) // ::ffff:127.0.0.11
	copy(b[40:56], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 172, 18, 0, 5})
	binary.LittleEndian.PutUint32(b[56:], uint32(DNSQuery))
	binary.LittleEndian.PutUint16(b[64:], 53)
	b[66] = UDP
	binary.LittleEndian.PutUint32(b[connSize:], 5)    // len
	binary.LittleEndian.PutUint32(b[connSize+4:], 70) // total
	copy(b[connSize+8:], "hello")
	ev, ok := p.decode(b)
	if !ok || ev.Kind != DNSQuery || ev.Cgroup != 42 || ev.Dst.String() != "127.0.0.11:53" || ev.Src.String() != "172.18.0.5" ||
		string(ev.Data) != "hello" || ev.Total != 70 || !ev.Time.Equal(time.Unix(1002, 0)) {
		t.Fatalf("decoded %+v ok=%v", ev, ok)
	}
	if _, ok := p.decode(b[:10]); ok {
		t.Fatal("short sample decoded")
	}
}
