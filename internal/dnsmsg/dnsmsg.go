// Package dnsmsg parses the DNS messages remora's hooks copy out of
// container traffic.
package dnsmsg

import (
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Message is one parsed DNS message.
type Message struct {
	ID       uint16
	Response bool
	Name     string // lowercased, no trailing dot
	Type     string // e.g. "A", "AAAA", "HTTPS"
	RCode    string // e.g. "NOERROR", "NXDOMAIN"; responses only
	Answers  []string
	// Addrs are the A and AAAA answers, for naming later connections.
	Addrs []netip.Addr
	TTL   uint32 // smallest TTL among Addrs
}

// Parse parses a DNS message carried over UDP. Only the first question is
// read; a message without one is an error.
func Parse(b []byte) (Message, error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return Message{}, err
	}
	q, err := p.Question()
	if err != nil {
		return Message{}, err
	}
	m := Message{ID: h.ID, Response: h.Response, Name: NormalizeName(q.Name.String()), Type: TypeName(q.Type)}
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
			m.addAddr(netip.AddrFrom4(r.A), ah.TTL)
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return m, nil
			}
			m.addAddr(netip.AddrFrom16(r.AAAA).Unmap(), ah.TTL)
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

func (m *Message) addAddr(a netip.Addr, ttl uint32) {
	m.Answers = append(m.Answers, a.String())
	m.Addrs = append(m.Addrs, a)
	if len(m.Addrs) == 1 || ttl < m.TTL {
		m.TTL = ttl
	}
}

// NormalizeName lowercases a DNS name and strips the trailing dot.
func NormalizeName(s string) string {
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

// TypeName returns the conventional mnemonic for a query type ("A",
// "AAAA", "HTTPS", ...).
func TypeName(t dnsmessage.Type) string {
	s := t.String()
	if after, ok := strings.CutPrefix(s, "Type"); ok {
		return after
	}
	return s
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
