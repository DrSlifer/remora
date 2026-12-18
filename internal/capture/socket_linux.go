package capture

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Packet types reported by AF_PACKET (see packet(7)).
const (
	PacketHost     = unix.PACKET_HOST     // addressed to this host
	PacketOutgoing = unix.PACKET_OUTGOING // sent by this host
)

// Frame is one captured frame.
type Frame struct {
	Data    []byte
	IfIndex int
	PktType uint8
	Time    time.Time
}

// Socket is an AF_PACKET socket that sees every interface in the network
// namespace, including interfaces created after it was opened.
type Socket struct {
	fd int
}

// Open creates the capture socket. It needs CAP_NET_RAW; once open, the
// socket keeps working after the process drops all capabilities.
func Open() (*Socket, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("open capture socket: %w (remora needs to start as root with CAP_NET_RAW)", err)
		}
		return nil, fmt.Errorf("open capture socket: %w", err)
	}
	s := &Socket{fd: fd}
	if err := s.attachFilter(); err != nil {
		unix.Close(fd)
		return nil, err
	}
	// Wake up periodically so Read can notice shutdown.
	tv := unix.NsecToTimeval(int64(time.Second))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("set receive timeout: %w", err)
	}
	// Ask for a bigger buffer to ride out bursts; the kernel caps it at rmem_max.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	return s, nil
}

// Read blocks for up to a second. It returns ok=false on timeout.
func (s *Socket) Read(buf []byte) (f Frame, ok bool, err error) {
	n, from, err := unix.Recvfrom(s.fd, buf, 0)
	if err != nil {
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			return Frame{}, false, nil
		}
		return Frame{}, false, err
	}
	sll, isLL := from.(*unix.SockaddrLinklayer)
	if !isLL {
		return Frame{}, false, nil
	}
	return Frame{Data: buf[:n], IfIndex: sll.Ifindex, PktType: sll.Pkttype, Time: time.Now()}, true, nil
}

// Close closes the socket.
func (s *Socket) Close() error { return unix.Close(s.fd) }

// attachFilter installs a kernel filter so only Ethernet frames carrying
// UDP or TCP with source or destination port 53 reach userspace.
func (s *Socket) attachFilter() error {
	prog, err := bpf.Assemble(dnsFilter())
	if err != nil {
		return fmt.Errorf("assemble filter: %w", err)
	}
	filter := make([]unix.SockFilter, len(prog))
	for i, ins := range prog {
		filter[i] = unix.SockFilter{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	fprog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.SetsockoptSockFprog(s.fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return fmt.Errorf("attach filter: %w", err)
	}
	return nil
}

func dnsFilter() []bpf.Instruction {
	const (
		accept = 0x40000
		drop   = 0
	)
	// Jump offsets count instructions after the current one. Layout:
	//  0 ldh [12]                   ethertype
	//  1 jeq 0x0800 -> 3            IPv4
	//  2 jeq 0x86dd -> 14 else drop IPv6
	//  IPv4:
	//  3 ldb [23]                   protocol
	//  4 jeq 17 -> 6
	//  5 jeq 6 -> 6 else drop
	//  6 ldh [20]                   flags/fragment offset
	//  7 jset 0x1fff -> drop
	//  8 ldxb 4*([14]&0xf)          IP header length
	//  9 ldh [x+14]                 source port
	// 10 jeq 53 -> accept
	// 11 ldh [x+16]                 destination port
	// 12 jeq 53 -> accept else drop
	// 13 (unused filler: drop)
	//  IPv6:
	// 14 ldb [20]                   next header
	// 15 jeq 17 -> 17
	// 16 jeq 6 -> 17 else drop
	// 17 ldh [54]                   source port
	// 18 jeq 53 -> accept
	// 19 ldh [56]                   destination port
	// 20 jeq 53 -> accept else drop
	// 21 drop
	// 22 accept
	return []bpf.Instruction{
		/* 0 */ bpf.LoadAbsolute{Off: 12, Size: 2},
		/* 1 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0800, SkipTrue: 1},
		/* 2 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x86dd, SkipTrue: 11, SkipFalse: 18},
		/* 3 */ bpf.LoadAbsolute{Off: 23, Size: 1},
		/* 4 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 17, SkipTrue: 1},
		/* 5 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipFalse: 15},
		/* 6 */ bpf.LoadAbsolute{Off: 20, Size: 2},
		/* 7 */ bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 13},
		/* 8 */ bpf.LoadMemShift{Off: 14},
		/* 9 */ bpf.LoadIndirect{Off: 14, Size: 2},
		/* 10 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipTrue: 11},
		/* 11 */ bpf.LoadIndirect{Off: 16, Size: 2},
		/* 12 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipTrue: 9, SkipFalse: 8},
		/* 13 */ bpf.RetConstant{Val: drop},
		/* 14 */ bpf.LoadAbsolute{Off: 20, Size: 1},
		/* 15 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 17, SkipTrue: 1},
		/* 16 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipFalse: 4},
		/* 17 */ bpf.LoadAbsolute{Off: 54, Size: 2},
		/* 18 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipTrue: 3},
		/* 19 */ bpf.LoadAbsolute{Off: 56, Size: 2},
		/* 20 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipTrue: 1},
		/* 21 */ bpf.RetConstant{Val: drop},
		/* 22 */ bpf.RetConstant{Val: accept},
	}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
