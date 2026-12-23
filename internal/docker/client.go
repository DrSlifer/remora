// Package docker is a minimal read-only Docker Engine API client: list
// containers and networks, read the engine's info, and watch events. It works against the socket or
// a socket proxy that allows only those endpoints.
package docker

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Client talks to the Docker Engine API.
type Client struct {
	http *http.Client
	base string
}

// New returns a client for a DOCKER_HOST value: unix:///path or tcp://host:port.
func New(dockerHost string) (*Client, error) {
	u, err := url.Parse(dockerHost)
	if err != nil {
		return nil, fmt.Errorf("DOCKER_HOST %q: %w", dockerHost, err)
	}
	switch u.Scheme {
	case "unix":
		path := u.Path
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", path)
			},
		}
		return &Client{http: &http.Client{Transport: tr}, base: "http://docker"}, nil
	case "tcp", "http":
		return &Client{http: &http.Client{}, base: "http://" + u.Host}, nil
	case "https":
		return &Client{http: &http.Client{}, base: "https://" + u.Host}, nil
	}
	return nil, fmt.Errorf("DOCKER_HOST %q: want unix:// or tcp://", dockerHost)
}

// SocketPath returns the unix socket path of a DOCKER_HOST value, or "".
func SocketPath(dockerHost string) string {
	u, err := url.Parse(dockerHost)
	if err != nil || u.Scheme != "unix" {
		return ""
	}
	return u.Path
}

// Container is the subset of a container remora uses.
type Container struct {
	ID          string
	Name        string
	State       string // "running", "exited", ...
	Image       string
	Labels      map[string]string
	NetworkMode string              // "host", "container:<id>", a network name, ...
	Networks    map[string]Endpoint // keyed by network name
	Ports       []Port              // ports published on the host
}

// Port is a container port published on the host.
type Port struct {
	Proto  string // "tcp" or "udp"
	Public uint16 // port on the host
}

// Endpoint is a container's address on one network.
type Endpoint struct {
	IPv4 netip.Addr
	IPv6 netip.Addr
}

// Network is a Docker bridge network.
type Network struct {
	ID       string
	Name     string
	Gateways []netip.Addr   // the host's addresses on this network
	Subnets  []netip.Prefix // the network's address ranges
}

func (c *Client) get(ctx context.Context, path string, query url.Values, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("docker %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("docker %s: %s: %s", path, resp.Status, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Containers lists all containers, stopped ones included, so events from a
// container that has just exited can still be named.
func (c *Client) Containers(ctx context.Context) ([]Container, error) {
	var raw []struct {
		ID         string
		Names      []string
		State      string
		Image      string
		Labels     map[string]string
		HostConfig struct{ NetworkMode string }
		Ports      []struct {
			PublicPort uint16
			Type       string
		}
		NetworkSettings struct {
			Networks map[string]struct {
				IPAddress         string
				GlobalIPv6Address string
			}
		}
	}
	if err := c.get(ctx, "/containers/json", url.Values{"all": {"1"}}, &raw); err != nil {
		return nil, err
	}
	out := make([]Container, 0, len(raw))
	for _, r := range raw {
		ct := Container{ID: r.ID, State: r.State, Image: r.Image, Labels: r.Labels, NetworkMode: r.HostConfig.NetworkMode, Networks: map[string]Endpoint{}}
		if len(r.Names) > 0 {
			ct.Name = strings.TrimPrefix(r.Names[0], "/")
		}
		seen := map[Port]bool{}
		for _, p := range r.Ports {
			pt := Port{Proto: p.Type, Public: p.PublicPort}
			if p.PublicPort != 0 && !seen[pt] { // Docker lists IPv4 and IPv6 bindings separately
				seen[pt] = true
				ct.Ports = append(ct.Ports, pt)
			}
		}
		for name, n := range r.NetworkSettings.Networks {
			var ep Endpoint
			ep.IPv4, _ = netip.ParseAddr(n.IPAddress)
			ep.IPv6, _ = netip.ParseAddr(n.GlobalIPv6Address)
			ct.Networks[name] = ep
		}
		out = append(out, ct)
	}
	return out, nil
}

// BridgeNetworks lists bridge networks with their gateway addresses.
func (c *Client) BridgeNetworks(ctx context.Context) ([]Network, error) {
	var raw []struct {
		ID     string `json:"Id"`
		Name   string
		Driver string
		IPAM   struct {
			Config []struct{ Gateway, Subnet string }
		}
	}
	q := url.Values{"filters": {`{"driver":["bridge"]}`}}
	if err := c.get(ctx, "/networks", q, &raw); err != nil {
		return nil, err
	}
	var out []Network
	for _, r := range raw {
		if r.Driver != "bridge" {
			continue
		}
		n := Network{ID: r.ID, Name: r.Name}
		for _, cfg := range r.IPAM.Config {
			if a, err := netip.ParseAddr(cfg.Gateway); err == nil {
				n.Gateways = append(n.Gateways, a.Unmap())
			}
			if p, err := netip.ParsePrefix(cfg.Subnet); err == nil {
				n.Subnets = append(n.Subnets, p.Masked())
			}
		}
		out = append(out, n)
	}
	return out, nil
}

// Info is the part of the engine's /info remora uses.
type Info struct {
	CgroupDriver  string
	CgroupVersion string
	ServerVersion string
}

// Info reads the engine's /info. A socket proxy must allow INFO.
func (c *Client) Info(ctx context.Context) (Info, error) {
	var i Info
	err := c.get(ctx, "/info", nil, &i)
	return i, err
}

// Event is a Docker event, reduced to what remora uses.
type Event struct {
	Type   string
	Action string
}

// Events streams container and network events until ctx is done or the
// connection drops.
func (c *Client) Events(ctx context.Context, fn func(Event)) error {
	q := url.Values{"filters": {`{"type":["container","network"]}`}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/events?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("docker events: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker events: %s", resp.Status)
	}
	dec := json.NewDecoder(bufio.NewReader(resp.Body))
	for {
		var e Event
		if err := dec.Decode(&e); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("docker events: %w", err)
		}
		fn(e)
	}
}
