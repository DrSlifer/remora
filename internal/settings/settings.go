// Package settings holds the options set on remora's settings page. They
// are stored in the database and apply without a restart.
package settings

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// Settings are the options on the settings page.
type Settings struct {
	// DontRecord lists containers (by remora.name label or container name)
	// whose traffic remora ignores entirely.
	DontRecord []string `json:"dont_record,omitempty"`
	// Hidden lists containers left out of every page unless picked in a
	// filter. They are still recorded.
	Hidden []string `json:"hidden,omitempty"`
	// RecordLocalhost keeps connections inside a container's own network
	// namespace.
	RecordLocalhost bool `json:"record_localhost,omitempty"`
	// HostAddrs are extra addresses of the Docker host, for when remora's
	// detection misses one.
	HostAddrs []string `json:"host_addresses,omitempty"`
}

// Skips reports whether a container is on the "don't record" list.
func (s Settings) Skips(label, name string) bool {
	return slices.Contains(s.DontRecord, label) || (name != "" && slices.Contains(s.DontRecord, name))
}

// HostAddrList parses HostAddrs; invalid entries were rejected on save.
func (s Settings) HostAddrList() []netip.Addr {
	var out []netip.Addr
	for _, a := range s.HostAddrs {
		if ip, err := netip.ParseAddr(a); err == nil {
			out = append(out, ip.Unmap())
		}
	}
	return out
}

// Normalize trims, deduplicates and sorts the lists, and checks addresses.
func (s Settings) Normalize() (Settings, error) {
	clean := func(in []string) []string {
		var out []string
		for _, v := range in {
			if v = strings.TrimSpace(v); v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		slices.Sort(out)
		return out
	}
	s.DontRecord, s.Hidden, s.HostAddrs = clean(s.DontRecord), clean(s.Hidden), clean(s.HostAddrs)
	for _, a := range s.HostAddrs {
		if _, err := netip.ParseAddr(a); err != nil {
			return s, fmt.Errorf("%q is not an IP address", a)
		}
	}
	return s, nil
}

// Meta is where settings are stored.
type Meta interface {
	GetMeta(ctx context.Context, key string) (string, error)
	SetMeta(ctx context.Context, key, value string) error
}

const metaKey = "settings"

// Manager loads, saves and hands out the current settings.
type Manager struct {
	meta Meta
	cur  atomic.Pointer[Settings]

	mu   sync.Mutex
	subs []func(Settings)
}

// Load reads the stored settings.
func Load(ctx context.Context, meta Meta) (*Manager, error) {
	m := &Manager{meta: meta}
	var s Settings
	raw, err := meta.GetMeta(ctx, metaKey)
	if err != nil {
		return nil, err
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return nil, fmt.Errorf("stored settings: %w", err)
		}
	}
	m.cur.Store(&s)
	return m, nil
}

// Get returns the current settings. Safe from any goroutine.
func (m *Manager) Get() Settings { return *m.cur.Load() }

// Save stores new settings and tells subscribers.
func (m *Manager) Save(ctx context.Context, s Settings) error {
	s, err := s.Normalize()
	if err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	if err := m.meta.SetMeta(ctx, metaKey, string(b)); err != nil {
		return err
	}
	m.cur.Store(&s)
	m.mu.Lock()
	subs := slices.Clone(m.subs)
	m.mu.Unlock()
	for _, fn := range subs {
		fn(s)
	}
	return nil
}

// OnChange registers fn to run after every save.
func (m *Manager) OnChange(fn func(Settings)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.subs = append(m.subs, fn)
}
