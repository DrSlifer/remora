// Command remora shows which Docker container made each DNS query.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // TZ works in the scratch image

	"github.com/DrSlifer/remora/internal/adguard"
	"github.com/DrSlifer/remora/internal/capture"
	"github.com/DrSlifer/remora/internal/config"
	"github.com/DrSlifer/remora/internal/correlate"
	"github.com/DrSlifer/remora/internal/docker"
	"github.com/DrSlifer/remora/internal/privdrop"
	"github.com/DrSlifer/remora/internal/store"
	"github.com/DrSlifer/remora/internal/web"
)

var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error("remora stopped", "err", err)
		os.Exit(1)
	}
}

// healthcheck is used by the image's HEALTHCHECK, since scratch has no curl.
func healthcheck() int {
	addr := os.Getenv("REMORA_LISTEN")
	if addr == "" {
		addr = ":8053"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("configuration:\n%w", err)
	}
	log.Info("starting remora", "version", version)

	// Root-only steps first: open the capture socket and prepare the data
	// directory. Then drop to PUID/PGID for good.
	sock, err := capture.Open()
	if err != nil {
		return err
	}
	defer sock.Close()
	if err := privdrop.PrepareDir(cfg.DataDir, cfg.PUID, cfg.PGID); err != nil {
		return err
	}
	var extra []int
	if gid, ok := privdrop.SocketGID(docker.SocketPath(cfg.DockerHost)); ok {
		extra = append(extra, gid)
	}
	if err := privdrop.Drop(cfg.PUID, cfg.PGID, extra); err != nil {
		return err
	}
	log.Info("dropped privileges", "uid", cfg.PUID, "gid", cfg.PGID, "extra_groups", extra, "capabilities", "none")

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer db.Close()

	dc, err := docker.New(cfg.DockerHost)
	if err != nil {
		return err
	}
	index := docker.NewIndex(dc, log)
	if err := index.Sync(ctx); err != nil {
		return fmt.Errorf("can't read containers from Docker at %s: %w", cfg.DockerHost, err)
	}

	hostIPs := newHostIPs(cfg.HostIPs, index)
	log.Info("host addresses AdGuard may see for this server", "ips", hostIPs.String())

	var ag *adguard.Client
	if cfg.AdGuardURL != "" {
		ag = adguard.New(cfg.AdGuardURL, cfg.AdGuardUsername, cfg.AdGuardPassword)
		if v, err := ag.Version(ctx); err != nil {
			log.Warn("AdGuard Home not reachable yet; will keep trying", "err", err)
		} else {
			log.Info("connected to AdGuard Home", "url", cfg.AdGuardURL, "version", v)
		}
	}

	corrCfg := correlate.Config{
		Store: db, Owners: index, HostIPs: hostIPs.Get, Log: log,
		PollInterval: cfg.AdGuardPoll, Window: cfg.MatchWindow,
		Hold: trackerTimeout + cfg.MatchWindow + 3*time.Second,
	}
	if ag != nil {
		corrCfg.AdGuard = ag
	}
	corr := correlate.New(corrCfg)

	secret, err := db.GetMeta(ctx, "session_secret")
	if err != nil {
		return err
	}
	if secret == "" {
		secret = web.NewSecret()
		if err := db.SetMeta(ctx, "session_secret", secret); err != nil {
			return err
		}
	}
	var auth *web.Auth
	if cfg.AuthEnabled {
		auth = &web.Auth{Username: cfg.Username, Password: cfg.Password, Secret: []byte(secret)}
	} else {
		log.Warn("login is disabled (REMORA_AUTH=none); anyone who can reach the UI can read the query log")
	}

	var adguardIPs []string
	if cfg.AdGuardURL != "" {
		adguardIPs = resolveHost(ctx, cfg.AdGuardURL, log)
	}

	var capStats capture.Stats
	status := func() web.Status {
		s := web.Status{
			AdGuardEnabled: ag != nil,
			AdGuardIPs:     adguardIPs,
			MatchDeadline:  corr.MatchDeadline(),
			PollErrors:     corr.Stats.PollErrors.Load(),
			Dropped:        corr.Stats.Dropped.Load(),
			Bridges:        index.BridgeCount(),
		}
		if t := corr.Stats.LastPoll.Load(); t > 0 {
			s.LastPoll = time.Unix(0, t)
		}
		return s
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           web.New(db, auth, status, log),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var wg sync.WaitGroup
	tracker := capture.NewTracker(trackerTimeout, corr.Add)
	wg.Go(func() { index.Run(ctx) })
	wg.Go(func() { hostIPs.Run(ctx) })
	wg.Go(func() { capture.Run(ctx, sock, index, tracker, &capStats, log) })
	wg.Go(func() { corr.Run(ctx) })
	wg.Go(func() { prune(ctx, db, cfg.Retention, log) })
	wg.Go(func() { logStats(ctx, &capStats, &corr.Stats, log) })

	errc := make(chan error, 1)
	go func() {
		log.Info("web UI listening", "addr", cfg.Listen)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()

	select {
	case <-ctx.Done():
	case err = <-errc:
		stop()
	}
	log.Info("shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(shutCtx)
	wg.Wait()
	return err
}

// trackerTimeout is how long a query waits for its response.
const trackerTimeout = 5 * time.Second

func prune(ctx context.Context, db *store.Store, retention time.Duration, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		n, err := db.Prune(ctx, time.Now().Add(-retention))
		if err != nil && ctx.Err() == nil {
			log.Warn("prune failed", "err", err)
		} else if n > 0 {
			log.Info("pruned old queries", "deleted", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func logStats(ctx context.Context, cs *capture.Stats, ks *correlate.Stats, log *slog.Logger) {
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			log.Info("stats",
				"queries_captured", ks.Captured.Load(), "adguard_matched", ks.Matched.Load(),
				"host_only", ks.HostOnly.Load(), "by_ip", ks.ByIP.Load(),
				"dropped", ks.Dropped.Load(), "unparsed_frames", cs.Skipped.Load(), "poll_errors", ks.PollErrors.Load())
		}
	}
}

// hostIPs is the set of addresses AdGuard sees for this host's NATed
// traffic. Unless configured, it is every address on the host's own
// interfaces, refreshed every five minutes in case DHCP changes it.
type hostIPs struct {
	fixed []netip.Addr
	index *docker.Index

	mu  sync.RWMutex
	set map[netip.Addr]bool
}

func newHostIPs(fixed []netip.Addr, index *docker.Index) *hostIPs {
	h := &hostIPs{fixed: fixed, index: index}
	h.refresh()
	return h
}

func (h *hostIPs) Get() map[netip.Addr]bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.set
}

func (h *hostIPs) String() string {
	var s []string
	for a := range h.Get() {
		s = append(s, a.String())
	}
	return strings.Join(s, ",")
}

func (h *hostIPs) refresh() {
	set := map[netip.Addr]bool{}
	if len(h.fixed) > 0 {
		for _, a := range h.fixed {
			set[a.Unmap()] = true
		}
	} else {
		ifaces, _ := net.Interfaces()
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagLoopback != 0 || h.index.IsBridge(ifc.Name) || strings.HasPrefix(ifc.Name, "veth") {
				continue
			}
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				p, err := netip.ParsePrefix(a.String())
				if err != nil || p.Addr().IsLinkLocalUnicast() {
					continue
				}
				set[p.Addr().Unmap()] = true
			}
		}
	}
	h.mu.Lock()
	h.set = set
	h.mu.Unlock()
}

func (h *hostIPs) Run(ctx context.Context) {
	if len(h.fixed) > 0 {
		return
	}
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.refresh()
		}
	}
}

// resolveHost returns the addresses of the host in an AdGuard URL, so the UI
// can tell which captured queries went somewhere else. An IP is used as is;
// a hostname is looked up once at startup.
func resolveHost(ctx context.Context, rawURL string, log *slog.Logger) []string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return []string{ip.Unmap().String()}
	}
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		log.Warn("can't resolve AdGuard's hostname; queries sent elsewhere won't be marked", "host", host, "err", err)
		return nil
	}
	return addrs
}
