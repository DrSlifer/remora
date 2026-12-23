package docker

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type fakeSource struct {
	cts  []Container
	nets []Network
}

func (f *fakeSource) Containers(context.Context) ([]Container, error)   { return f.cts, nil }
func (f *fakeSource) BridgeNetworks(context.Context) ([]Network, error) { return f.nets, nil }
func (f *fakeSource) Events(ctx context.Context, _ func(Event)) error {
	<-ctx.Done()
	return ctx.Err()
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func ctr(id, name, label, net, ip string) Container {
	labels := map[string]string{}
	if label != "" {
		labels[LabelKey] = label
	}
	return Container{ID: id, Name: name, Labels: labels,
		Networks: map[string]Endpoint{net: {IPv4: netip.MustParseAddr(ip)}}}
}

func TestIndexLabelsAndGateways(t *testing.T) {
	ha := Container{ID: "h", Name: "homeassistant", NetworkMode: "host", Labels: map[string]string{ProjectKey: "home"},
		Ports: []Port{{Proto: "tcp", Public: 8123}}}
	src := &fakeSource{
		cts: []Container{
			ctr("a", "sonarr", "", "arr", "172.18.0.5"),
			ctr("b", "immich_server", "immich", "immich", "172.19.0.3"),
			ha,
		},
		nets: []Network{{Name: "arr", Gateways: []netip.Addr{netip.MustParseAddr("172.18.0.1")},
			Subnets: []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16")}}},
	}
	x := NewIndex(src, quiet)
	if err := x.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	o, ok := x.Lookup(context.Background(), netip.MustParseAddr("172.18.0.5"))
	if !ok || o.Label != "sonarr" || o.Network != "arr" {
		t.Fatalf("sonarr = %+v %v", o, ok)
	}
	o, _ = x.Lookup(context.Background(), netip.MustParseAddr("172.19.0.3"))
	if o.Label != "immich" || o.Name != "immich_server" {
		t.Fatalf("label override = %+v", o)
	}
	if !x.IsGateway(netip.MustParseAddr("172.18.0.1")) || x.IsGateway(netip.MustParseAddr("172.18.0.5")) {
		t.Fatal("gateway detection wrong")
	}
	o, ok = x.ByID(context.Background(), "h")
	if !ok || !o.HostNetwork() || o.Project != "home" || o.Label != "homeassistant" {
		t.Fatalf("by ID = %+v %v", o, ok)
	}
	if !x.IsBroadcast(netip.MustParseAddr("172.18.255.255")) || x.IsBroadcast(netip.MustParseAddr("172.18.0.255")) {
		t.Fatal("broadcast detection wrong")
	}
	if o, ok := x.PublishedPort("tcp", 8123); !ok || o.Label != "homeassistant" {
		t.Fatalf("published port = %+v %v", o, ok)
	}
	if (Owner{NetworkMode: "container:abc"}).SharedWith() != "abc" || (Owner{NetworkMode: "arr"}).SharedWith() != "" {
		t.Fatal("SharedWith wrong")
	}
}

func TestIndexGraceAndReuse(t *testing.T) {
	src := &fakeSource{cts: []Container{ctr("a", "old", "", "n", "172.20.0.2")}}
	x := NewIndex(src, quiet)
	x.Grace = 50 * time.Millisecond
	ctx := context.Background()
	must(t, x.Sync(ctx))

	src.cts = nil // container stopped
	must(t, x.Sync(ctx))
	if o, ok := x.Peek(netip.MustParseAddr("172.20.0.2")); !ok || o.Name != "old" {
		t.Fatal("stopped container should resolve during grace")
	}

	src.cts = []Container{ctr("b", "new", "", "n", "172.20.0.2")} // IP reused
	must(t, x.Sync(ctx))
	if o, _ := x.Peek(netip.MustParseAddr("172.20.0.2")); o.Name != "new" {
		t.Fatalf("reused IP should map to the new container, got %q", o.Name)
	}

	src.cts = nil
	must(t, x.Sync(ctx))
	time.Sleep(60 * time.Millisecond)
	must(t, x.Sync(ctx))
	if _, ok := x.Peek(netip.MustParseAddr("172.20.0.2")); ok {
		t.Fatal("entry should expire after grace")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestClientAgainstFakeEngine checks request paths and JSON decoding.
func TestClientAgainstFakeEngine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			json.NewEncoder(w).Encode([]map[string]any{{
				"Id": "abc", "Names": []string{"/sonarr"}, "Labels": map[string]string{},
				"HostConfig": map[string]string{"NetworkMode": "arr"},
				"Ports": []map[string]any{{"PrivatePort": 8989, "PublicPort": 8989, "Type": "tcp", "IP": "0.0.0.0"},
					{"PrivatePort": 8989, "PublicPort": 8989, "Type": "tcp", "IP": "::"}, {"PrivatePort": 9000, "Type": "tcp"}},
				"NetworkSettings": map[string]any{"Networks": map[string]any{
					"arr": map[string]string{"IPAddress": "172.18.0.5", "GlobalIPv6Address": ""}}},
			}})
		case "/networks":
			if !strings.Contains(r.URL.Query().Get("filters"), "bridge") {
				t.Errorf("networks filter = %q", r.URL.Query().Get("filters"))
			}
			json.NewEncoder(w).Encode([]map[string]any{
				{"Id": "5a5d9dd29064aaaa", "Name": "arr", "Driver": "bridge",
					"IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.18.0.0/16", "Gateway": "172.18.0.1"}}}},
				{"Id": "d37fe144628ebbbb", "Name": "bridge", "Driver": "bridge"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, err := New("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	must(t, err)
	cts, err := c.Containers(context.Background())
	must(t, err)
	if len(cts) != 1 || cts[0].Name != "sonarr" || cts[0].NetworkMode != "arr" || len(cts[0].Ports) != 1 || cts[0].Ports[0].Public != 8989 || cts[0].Networks["arr"].IPv4.String() != "172.18.0.5" {
		t.Fatalf("containers = %+v", cts)
	}
	nets, err := c.BridgeNetworks(context.Background())
	must(t, err)
	if len(nets) != 2 || len(nets[0].Gateways) != 1 || nets[0].Gateways[0].String() != "172.18.0.1" || nets[0].Subnets[0].String() != "172.18.0.0/16" || len(nets[1].Gateways) != 0 {
		t.Fatalf("networks = %+v", nets)
	}
}
