package settings

import (
	"context"
	"testing"
)

type memMeta map[string]string

func (m memMeta) GetMeta(_ context.Context, k string) (string, error) { return m[k], nil }
func (m memMeta) SetMeta(_ context.Context, k, v string) error        { m[k] = v; return nil }

func TestSaveLoad(t *testing.T) {
	ctx := context.Background()
	meta := memMeta{}
	m, err := Load(ctx, meta)
	if err != nil || m.Get().RecordLocalhost || len(m.Get().DontRecord) != 0 {
		t.Fatalf("defaults: %+v %v", m.Get(), err)
	}
	var got Settings
	m.OnChange(func(s Settings) { got = s })
	if err := m.Save(ctx, Settings{DontRecord: []string{" qbittorrent", "", "qbittorrent"}, HostAddrs: []string{"10.0.0.5"}}); err != nil {
		t.Fatal(err)
	}
	if len(got.DontRecord) != 1 || got.DontRecord[0] != "qbittorrent" || !got.Skips("x", "qbittorrent") || got.Skips("plex", "") {
		t.Fatalf("saved %+v", got)
	}
	m2, _ := Load(ctx, meta)
	if len(m2.Get().HostAddrList()) != 1 {
		t.Fatalf("reloaded %+v", m2.Get())
	}
	if err := m.Save(ctx, Settings{HostAddrs: []string{"nope"}}); err == nil {
		t.Fatal("bad address accepted")
	}
}
