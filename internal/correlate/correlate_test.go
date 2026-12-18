package correlate

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/DrSlifer/remora/internal/adguard"
	"github.com/DrSlifer/remora/internal/capture"
	"github.com/DrSlifer/remora/internal/docker"
	"github.com/DrSlifer/remora/internal/store"
)

type fakeStore struct {
	recs    []store.Record
	updates map[int64]store.AdGuardInfo
	blocked map[int64]bool
}

func (f *fakeStore) Insert(_ context.Context, r store.Record) (int64, error) {
	f.recs = append(f.recs, r)
	return int64(len(f.recs)), nil
}

func (f *fakeStore) SetAdGuard(_ context.Context, id int64, ag store.AdGuardInfo, blocked bool) error {
	f.updates[id] = ag
	f.blocked[id] = blocked
	return nil
}

type fakeOwners map[netip.Addr]docker.Owner

func (f fakeOwners) Lookup(_ context.Context, ip netip.Addr) (docker.Owner, bool) {
	o, ok := f[ip]
	return o, ok
}
func (f fakeOwners) Peek(ip netip.Addr) (docker.Owner, bool) { o, ok := f[ip]; return o, ok }

type fakeAG struct{ entries []adguard.Entry }

func (f *fakeAG) Since(_ context.Context, after time.Time, _ int) ([]adguard.Entry, error) {
	var out []adguard.Entry
	for _, e := range f.entries {
		if e.Time.After(after) {
			out = append(out, e)
		}
	}
	return out, nil
}
func (f *fakeAG) ListName(_ context.Context, id int64) string { return "list-" + string(rune('0'+id)) }

var (
	sonarrIP = netip.MustParseAddr("172.18.0.5")
	plexIP   = netip.MustParseAddr("10.0.1.50") // pretend macvlan container
	hostIP   = netip.MustParseAddr("10.0.1.10")
)

func setup() (*Correlator, *fakeStore, *fakeAG) {
	st := &fakeStore{updates: map[int64]store.AdGuardInfo{}, blocked: map[int64]bool{}}
	ag := &fakeAG{}
	c := New(Config{
		Store: st,
		Owners: fakeOwners{
			sonarrIP: {Name: "sonarr", Label: "sonarr", Network: "arr"},
			plexIP:   {Name: "plex", Label: "plex", Network: "bond0"},
		},
		AdGuard: ag,
		HostIPs: func() map[netip.Addr]bool { return map[netip.Addr]bool{hostIP: true} },
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Window:  2 * time.Second, Hold: 10 * time.Second, Overlap: 15 * time.Second,
	})
	c.cursor = time.Now().Add(-time.Minute)
	return c, st, ag
}

func capQuery(at time.Time, name string, answers ...string) capture.Query {
	return capture.Query{Time: at, Client: netip.AddrPortFrom(sonarrIP, 40000),
		Server: netip.MustParseAddrPort("10.0.1.2:53"), Name: name, Type: "A",
		Answered: true, RCode: "NOERROR", Answers: answers}
}

func agEntry(at time.Time, client, name, reason string) adguard.Entry {
	e := adguard.Entry{Time: at, Client: client, Name: name, Type: "A", Reason: reason, Status: "NOERROR"}
	if reason == "FilteredBlackList" {
		e.Rules = []adguard.Rule{{ListID: 1, Text: "||" + name + "^"}}
	}
	return e
}

func TestCaptureThenAdGuard(t *testing.T) {
	c, st, ag := setup()
	ctx := context.Background()
	t0 := time.Now()
	c.handleCapture(ctx, capQuery(t0, "tracker.example", "0.0.0.0"))
	if len(st.recs) != 1 || st.recs[0].Label != "sonarr" || !st.recs[0].Blocked {
		t.Fatalf("stored = %+v", st.recs)
	}
	ag.entries = []adguard.Entry{agEntry(t0.Add(800*time.Millisecond), "10.0.1.10", "tracker.example", "FilteredBlackList")}
	c.poll(ctx)
	u, ok := st.updates[1]
	if !ok || u.Rule != "||tracker.example^" || u.List != "list-1" || !st.blocked[1] {
		t.Fatalf("update = %+v ok=%v", u, ok)
	}
	// Re-reading the same entry (overlap) must not match or store again.
	c.poll(ctx)
	c.sweep(ctx, time.Now().Add(time.Minute))
	if len(st.recs) != 1 || c.Stats.Matched.Load() != 1 {
		t.Fatalf("duplicate handling: recs=%d matched=%d", len(st.recs), c.Stats.Matched.Load())
	}
}

func TestAdGuardThenCapture(t *testing.T) {
	c, st, ag := setup()
	ctx := context.Background()
	t0 := time.Now()
	ag.entries = []adguard.Entry{agEntry(t0, "10.0.1.10", "slow.example", "NotFilteredNotFound")}
	c.poll(ctx)
	c.handleCapture(ctx, capQuery(t0.Add(-100*time.Millisecond), "slow.example", "1.2.3.4"))
	if _, ok := st.updates[1]; !ok {
		t.Fatal("waiting AdGuard entry not matched to later capture")
	}
	c.sweep(ctx, time.Now().Add(time.Minute))
	if len(st.recs) != 1 {
		t.Fatalf("matched entry also stored as host-only: %+v", st.recs)
	}
}

func TestOutsideWindowNotMatched(t *testing.T) {
	c, st, ag := setup()
	ctx := context.Background()
	t0 := time.Now()
	c.handleCapture(ctx, capQuery(t0, "a.example", "1.1.1.1"))
	ag.entries = []adguard.Entry{agEntry(t0.Add(5*time.Second), "10.0.1.10", "a.example", "NotFilteredNotFound")}
	c.poll(ctx)
	if len(st.updates) != 0 {
		t.Fatal("matched outside the window")
	}
}

func TestHostOnlyAfterHold(t *testing.T) {
	c, st, ag := setup()
	ctx := context.Background()
	t0 := time.Now()
	ag.entries = []adguard.Entry{agEntry(t0, "10.0.1.10", "unraid.net", "NotFilteredNotFound")}
	c.poll(ctx)
	c.sweep(ctx, time.Now().Add(5*time.Second))
	if len(st.recs) != 0 {
		t.Fatal("stored before hold expired")
	}
	c.sweep(ctx, time.Now().Add(11*time.Second))
	if len(st.recs) != 1 || st.recs[0].Label != store.HostLabel || st.recs[0].Source != store.SourceAdGuard {
		t.Fatalf("host-only = %+v", st.recs)
	}
}

func TestMacvlanAndOtherClients(t *testing.T) {
	c, st, ag := setup()
	ctx := context.Background()
	t0 := time.Now()
	ag.entries = []adguard.Entry{
		agEntry(t0, "10.0.1.50", "plex.tv", "NotFilteredNotFound"),          // container with its own LAN IP
		agEntry(t0, "10.0.1.215", "desktop.example", "NotFilteredNotFound"), // some other LAN device
	}
	c.poll(ctx)
	if len(st.recs) != 1 || st.recs[0].Label != "plex" || st.recs[0].Network != "bond0" {
		t.Fatalf("recs = %+v", st.recs)
	}
}

func TestClockOffsetTracking(t *testing.T) {
	c, st, ag := setup()
	ctx := context.Background()
	t0 := time.Now()
	// AdGuard's clock runs 1.5s ahead. Feed enough matches to learn it.
	for i := range 15 {
		at := t0.Add(time.Duration(i) * 100 * time.Millisecond)
		name := "n" + string(rune('a'+i)) + ".example"
		c.handleCapture(ctx, capQuery(at, name, "1.1.1.1"))
		ag.entries = append(ag.entries, agEntry(at.Add(1500*time.Millisecond), "10.0.1.10", name, "NotFilteredNotFound"))
	}
	c.poll(ctx)
	if got := c.Offset(); got != 1500*time.Millisecond {
		t.Fatalf("offset = %v", got)
	}
	// Now a 3.2s AdGuard-side gap is within the window (3.2 - 1.5 = 1.7s).
	at := t0.Add(5 * time.Second)
	c.handleCapture(ctx, capQuery(at, "late.example", "1.1.1.1"))
	ag.entries = append(ag.entries, agEntry(at.Add(3200*time.Millisecond), "10.0.1.10", "late.example", "NotFilteredNotFound"))
	c.poll(ctx)
	if _, ok := st.updates[int64(len(st.recs))]; !ok {
		t.Fatal("offset not applied to matching")
	}
}

func TestLooksBlocked(t *testing.T) {
	if !LooksBlocked([]string{"0.0.0.0"}) || !LooksBlocked([]string{"::"}) {
		t.Fatal("null answers should look blocked")
	}
	if LooksBlocked(nil) || LooksBlocked([]string{"0.0.0.0", "1.2.3.4"}) {
		t.Fatal("false positive")
	}
}
