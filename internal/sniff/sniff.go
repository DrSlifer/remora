// Package sniff reads the hostname from a TLS ClientHello and the request
// line and Host header from an HTTP request, masking secrets.
package sniff

import (
	"bytes"
	"encoding/binary"
	"net/url"
	"strings"
)

// ClientHello returns the server name (SNI) in a TLS record carrying a
// ClientHello, and whether the hello offers Encrypted ClientHello (in which
// case the name is the provider's public name, not the real site).
func ClientHello(b []byte) (sni string, ech bool, ok bool) {
	// Record header: type 22, version, length.
	if len(b) < 5 || b[0] != 0x16 || b[1] != 0x03 {
		return "", false, false
	}
	b = b[5:]
	// Handshake header: type 1 (ClientHello), 3-byte length.
	if len(b) < 4 || b[0] != 0x01 {
		return "", false, false
	}
	b = b[4:]
	r := reader{b: b}
	r.skip(2 + 32)       // client version, random
	r.skip(int(r.u8()))  // session ID
	r.skip(int(r.u16())) // cipher suites
	r.skip(int(r.u8()))  // compression methods
	ext := r.bytes(int(r.u16()))
	if r.bad {
		return "", false, false
	}
	// The extensions may be cut off where the hook's copy ended; read what
	// is there.
	e := reader{b: ext}
	for !e.bad && len(e.b) >= 4 {
		typ := e.u16()
		body := e.bytes(int(e.u16()))
		switch typ {
		case 0x0000: // server_name
			s := reader{b: body}
			list := reader{b: s.bytes(int(s.u16()))}
			for !list.bad && len(list.b) >= 3 {
				kind := list.u8()
				name := list.bytes(int(list.u16()))
				if kind == 0 && !list.bad && validHost(name) {
					sni = strings.ToLower(string(name))
				}
			}
		case 0xfe0d: // encrypted_client_hello
			ech = true
		}
	}
	return sni, ech, sni != "" || ech
}

func validHost(b []byte) bool {
	if len(b) == 0 || len(b) > 253 {
		return false
	}
	for _, c := range b {
		if !(c == '.' || c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) skip(n int) { r.bytes(n) }

func (r *reader) bytes(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		r.b = nil
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() uint8 {
	b := r.bytes(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *reader) u16() uint16 {
	b := r.bytes(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

// Request is an HTTP request head with secrets removed.
type Request struct {
	Method string
	Host   string // from the Host header (or an absolute URL), lowercased, no credentials
	Path   string // path and query, query values replaced with ***
}

var methods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "HEAD": true, "DELETE": true, "OPTIONS": true}

// HTTPRequest parses the start of an HTTP/1.x request. Only the request
// line and the Host header are read; every other header is ignored.
func HTTPRequest(b []byte) (Request, bool) {
	line, rest, _ := bytes.Cut(b, []byte("\r\n"))
	parts := strings.Split(string(line), " ")
	if len(parts) != 3 || !methods[parts[0]] || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return Request{}, false
	}
	req := Request{Method: parts[0]}
	target := parts[1]
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		// Absolute form, sent to proxies.
		if u, err := url.Parse(target); err == nil {
			req.Host = strings.ToLower(u.Host)
			target = u.RequestURI()
		}
	}
	req.Path = MaskQuery(target)
	if req.Host == "" {
		for len(rest) > 0 {
			var h []byte
			h, rest, _ = bytes.Cut(rest, []byte("\r\n"))
			if len(h) == 0 {
				break // end of headers
			}
			k, v, ok := bytes.Cut(h, []byte(":"))
			if ok && strings.EqualFold(string(bytes.TrimSpace(k)), "host") {
				req.Host = cleanHost(string(bytes.TrimSpace(v)))
				break
			}
		}
	}
	return req, true
}

func cleanHost(h string) string {
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:] // never keep user:pass@
	}
	return strings.ToLower(h)
}

// harmless are query keys whose values are kept: paging and sorting.
var harmless = map[string]bool{"page": true, "pagesize": true, "limit": true, "offset": true,
	"sortkey": true, "sortdirection": true, "sort": true, "order": true}

// MaskQuery replaces every query value with *** and drops any fragment:
// API keys and tokens often travel as query parameters. Values of a few
// paging and sorting keys are kept when short.
func MaskQuery(target string) string {
	target, _, _ = strings.Cut(target, "#")
	path, query, ok := strings.Cut(target, "?")
	if !ok {
		return path
	}
	if query == "" {
		return path + "?"
	}
	pairs := strings.Split(query, "&")
	for i, p := range pairs {
		k, v, hasEq := strings.Cut(p, "=")
		switch {
		case hasEq && v != "" && harmless[strings.ToLower(k)] && len(v) <= 32:
			// keep
		case hasEq && v != "":
			pairs[i] = k + "=***"
		case !hasEq && p != "":
			pairs[i] = "***" // a bare value can be a token too
		}
	}
	return path + "?" + strings.Join(pairs, "&")
}
