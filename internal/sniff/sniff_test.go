package sniff

import (
	"crypto/tls"
	"net"
	"testing"
)

// clientHello returns the first bytes Go's TLS client sends for serverName.
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer s.Close()
	go func() {
		tc := tls.Client(c, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
		tc.Handshake()
	}()
	buf := make([]byte, 4096)
	n, err := s.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	return buf[:n]
}

func TestClientHello(t *testing.T) {
	b := clientHello(t, "API.Example.com")
	sni, ech, ok := ClientHello(b)
	if !ok || sni != "api.example.com" || ech {
		t.Fatalf("got %q ech=%v ok=%v", sni, ech, ok)
	}
	// Cut off after the server_name extension still works; cut off inside the
	// fixed part doesn't.
	if _, _, ok := ClientHello(b[:40]); ok {
		t.Fatal("truncated hello parsed")
	}
	if _, _, ok := ClientHello([]byte("GET / HTTP/1.1\r\n")); ok {
		t.Fatal("HTTP parsed as TLS")
	}
	// An IP-literal connection has no SNI.
	if sni, _, ok := ClientHello(clientHello(t, "")); ok || sni != "" {
		t.Fatalf("no-SNI hello gave %q", sni)
	}
}

func TestHTTPRequest(t *testing.T) {
	cases := []struct {
		in         string
		ok         bool
		host, path string
	}{
		{"GET /api/v3/series?apikey=SECRET&page=2 HTTP/1.1\r\nUser-Agent: x\r\nHost: Sonarr:8989\r\nAuthorization: Bearer TOKEN\r\n\r\n", true, "sonarr:8989", "/api/v3/series?apikey=***&page=2"},
		{"POST http://user:pass@proxy.example/x?t=abc#frag HTTP/1.1\r\n\r\n", true, "proxy.example", "/x?t=***"},
		{"GET /plain HTTP/1.0\r\nhost: user:pw@Example.org\r\n\r\n", true, "example.org", "/plain"},
		{"GET /?token HTTP/1.1\r\n\r\n", true, "", "/?***"},
		{"GET /api/v3/queue?includeUnknownSeriesItems=true&page=1&pageSize=50&sortDirection=descending&sortKey=timeleft HTTP/1.1\r\n\r\n", true, "",
			"/api/v3/queue?includeUnknownSeriesItems=***&page=1&pageSize=50&sortDirection=descending&sortKey=timeleft"},
		{"HTTP/1.1 200 OK\r\n\r\n", false, "", ""},
		{"BREW /pot HTTP/1.1\r\n\r\n", false, "", ""},
	}
	for _, c := range cases {
		r, ok := HTTPRequest([]byte(c.in))
		if ok != c.ok || r.Host != c.host || r.Path != c.path {
			t.Errorf("%q: got %+v ok=%v", c.in, r, ok)
		}
	}
}
