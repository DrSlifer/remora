// Package capture reads DNS packets off the Docker bridges and pairs queries
// with their responses.
package capture

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Proto is the transport a DNS message travelled over.
type Proto uint8

const (
	UDP Proto = 17
	TCP Proto = 6
)

func (p Proto) String() string {
	if p == TCP {
		return "tcp"
	}
	return "udp"
}

// Message is one DNS message parsed from a frame.
type Message struct {
	Src, Dst netip.AddrPort
	Proto    Proto
	ID       uint16
	Response bool
	Name     string // lowercased, no trailing dot
	Type     string // e.g. "A", "AAAA", "HTTPS"
	RCode    string // e.g. "NOERROR", "NXDOMAIN"; responses only
	Answers  []string
}

var errSkip = errors.New("not a DNS packet")

// ParseFrame parses an Ethernet frame carrying DNS over UDP or TCP on port 53.
// A TCP segment can carry several DNS messages, so it returns a slice.
func ParseFrame(frame []byte) ([]Message, error) {
	if len(frame) < 14 {
		return nil, errSkip
	}
	ethType := binary.BigEndian.Uint16(frame[12:14])
	payload := frame[14:]
	// One 802.1Q tag, in case a bridge carries tagged frames.
	if ethType == 0x8100 && len(payload) >= 4 {
		ethType = binary.BigEndian.Uint16(payload[2:4])
		payload = payload[4:]
	}

	var src, dst netip.Addr
	var proto uint8
	var l4 []byte
	switch ethType {
	case 0x0800:
		if len(payload) < 20 || payload[0]>>4 != 4 {
			return nil, errSkip
		}
		ihl := int(payload[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(payload[2:4]))
		if ihl < 20 || total < ihl || len(payload) < total {
			return nil, errSkip
		}
		if binary.BigEndian.Uint16(payload[6:8])&0x3fff != 0 { // fragment
			return nil, errSkip
		}
		proto = payload[9]
		src = netip.AddrFrom4([4]byte(payload[12:16]))
		dst = netip.AddrFrom4([4]byte(payload[16:20]))
		l4 = payload[ihl:total]
	case 0x86dd:
		if len(payload) < 40 {
			return nil, errSkip
		}
		plen := int(binary.BigEndian.Uint16(payload[4:6]))
		if len(payload) < 40+plen {
			return nil, errSkip
		}
		proto = payload[6] // extension headers are not followed
		src = netip.AddrFrom16([16]byte(payload[8:24]))
		dst = netip.AddrFrom16([16]byte(payload[24:40]))
		l4 = payload[40 : 40+plen]
	default:
		return nil, errSkip
	}

	switch Proto(proto) {
	case UDP:
		if len(l4) < 8 {
			return nil, errSkip
		}
		sp, dp := binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		if sp != 53 && dp != 53 {
			return nil, errSkip
		}
		m, err := parseDNS(l4[8:])
		if err != nil {
			return nil, err
		}
		m.Src, m.Dst, m.Proto = netip.AddrPortFrom(src, sp), netip.AddrPortFrom(dst, dp), UDP
		return []Message{m}, nil
	case TCP:
		if len(l4) < 20 {
			return nil, errSkip
		}
		sp, dp := binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		if sp != 53 && dp != 53 {
			return nil, errSkip
		}
		off := int(l4[12]>>4) * 4
		if off < 20 || len(l4) < off {
			return nil, errSkip
		}
		// DNS over TCP prefixes each message with a 2-byte length. Messages
		// split across segments are skipped: v1 does no stream reassembly.
		data := l4[off:]
		var out []Message
		for len(data) >= 2 {
			n := int(binary.BigEndian.Uint16(data[0:2]))
			if n == 0 || len(data) < 2+n {
				break
			}
			if m, err := parseDNS(data[2 : 2+n]); err == nil {
				m.Src, m.Dst, m.Proto = netip.AddrPortFrom(src, sp), netip.AddrPortFrom(dst, dp), TCP
				out = append(out, m)
			}
			data = data[2+n:]
		}
		if len(out) == 0 {
			return nil, errSkip
		}
		return out, nil
	}
	return nil, errSkip
}

func parseDNS(b []byte) (Message, error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return Message{}, err
	}
	q, err := p.Question()
	if err != nil {
		return Message{}, err // no question: nothing to attribute
	}
	m := Message{
		ID:       h.ID,
		Response: h.Response,
		Name:     NormalizeName(q.Name.String()),
		Type:     TypeName(q.Type),
	}
	if !h.Response {
		return m, nil
	}
	m.RCode = RCodeName(h.RCode)
	if err := p.SkipAllQuestions(); err != nil {
		return m, nil
	}
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			break
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return m, nil
			}
			m.Answers = append(m.Answers, netip.AddrFrom4(r.A).String())
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return m, nil
			}
			m.Answers = append(m.Answers, netip.AddrFrom16(r.AAAA).String())
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return m, nil
			}
			m.Answers = append(m.Answers, NormalizeName(r.CNAME.String()))
		default:
			if err := p.SkipAnswer(); err != nil {
				return m, nil
			}
		}
	}
	return m, nil
}

// NormalizeName lowercases a DNS name and strips the trailing dot.
func NormalizeName(s string) string {
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

// TypeName returns the conventional mnemonic for a query type, matching what
// AdGuard Home reports ("A", "AAAA", "HTTPS", ...).
func TypeName(t dnsmessage.Type) string {
	s := t.String()
	if after, ok := strings.CutPrefix(s, "Type"); ok {
		return after
	}
	return s // unknown types render as a number
}

// RCodeName returns e.g. "NOERROR" or "NXDOMAIN".
func RCodeName(r dnsmessage.RCode) string {
	switch r {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	}
	return strings.TrimPrefix(r.String(), "RCode")
}
