// Command remora records where Docker containers connect.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // TZ works in the scratch image

	"github.com/DrSlifer/remora/internal/cgroups"
	"github.com/DrSlifer/remora/internal/collect"
	"github.com/DrSlifer/remora/internal/config"
	"github.com/DrSlifer/remora/internal/docker"
	"github.com/DrSlifer/remora/internal/privdrop"
	"github.com/DrSlifer/remora/internal/probe"
	"github.com/DrSlifer/remora/internal/settings"
	"github.com/DrSlifer/remora/internal/store"
	"github.com/DrSlifer/remora/internal/web"
)

var version = "dev"

// retention is how long raw log entries are kept. It moves to the settings
// page in build step 2.
const retention = 7 * 24 * time.Hour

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

	// Refuse any folder that could hold host processes before attaching.
	if err := cgroups.Check(cfg.CgroupDir); err != nil {
		return err
	}

	// Root-only steps: attach the hooks and prepare the data folder. Then
	// drop to PUID/PGID for good.
	p, err := probe.Open(cfg.CgroupDir)
	if err != nil {
		return err
	}
	defer p.Close()
	log.Info("hooks attached", "folder", cfg.CgroupDir)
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

	db, err := store.OpenLog(cfg.DataDir, log.Info)
	if err != nil {
		return err
	}
	defer db.Close()

	set, err := settings.Load(ctx, db)
	if err != nil {
		return err
	}

	dc, err := docker.New(cfg.DockerHost)
	if err != nil {
		return err
	}
	if info, err := dc.Info(ctx); err != nil {
		log.Warn("can't read Docker's /info (a socket proxy needs INFO=1); continuing", "err", err)
	} else {
		log.Info("docker", "version", info.ServerVersion, "cgroup_driver", info.CgroupDriver, "cgroup_version", info.CgroupVersion)
	}
	index := docker.NewIndex(dc, log)
	if err := index.Sync(ctx); err != nil {
		return fmt.Errorf("can't read containers from Docker at %s: %w", cfg.DockerHost, err)
	}

	resolver := cgroups.NewResolver(cfg.CgroupDir)
	resolver.Scan()
	col := &collect.Collector{Cgroups: resolver, Docker: index, Sink: db, Log: log, Settings: set.Get}
	skips := &skipper{probe: p, index: index, resolver: resolver, settings: set, log: log}
	skips.sync()
	set.OnChange(func(settings.Settings) { skips.sync() })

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
		log.Warn("login is disabled (REMORA_AUTH=none); anyone who can reach the UI can read the connection log")
	}

	status := func() web.Status {
		s := web.Status{
			Folder:       cfg.CgroupDir,
			Running:      index.Running(),
			Watched:      len(resolver.Present()),
			RingbufFull:  p.RingbufFull(),
			Unattributed: col.Stats.Unattributed.Load(),
			WriteErrors:  col.Stats.WriteErrors.Load(),
			Hooks:        p.Stats(),

			SkipInKernel:  !skips.failed.Load(),
			KernelSkipped: p.Skipped(),
			SlowParses:    p.SlowParses(),
			RemoraSkipped: col.Stats.Skipped.Load(),
		}
		host := col.Host()
		for _, a := range host.Addrs {
			s.HostAddrs = append(s.HostAddrs, a.String())
		}
		for _, l := range host.Listeners {
			s.Listeners = append(s.Listeners, web.HostListener{Port: l.Port, Container: l.Container})
		}
		for _, o := range index.Owners() {
			if o.Running && !slices.Contains(s.Known, o.Label) {
				s.Known = append(s.Known, o.Label)
			}
		}
		for k := probe.Connect; k <= probe.HTTP; k++ {
			s.Events = append(s.Events, web.EventCount{Kind: k.String(), Count: col.Stats.Events[k].Load()})
		}
		if t := col.Stats.LastWrite.Load(); t > 0 {
			s.LastWrite = time.Unix(0, t)
		}
		return s
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           web.New(db, set, auth, status, log),
		ReadHeaderTimeout: 10 * time.Second,
	}

	events := make(chan probe.Event, 8192)
	var wg sync.WaitGroup
	wg.Go(func() { index.Run(ctx, func() { resolver.Scan(); skips.sync() }) })
	wg.Go(func() { skips.run(ctx) })
	wg.Go(func() { col.Run(ctx, events) })
	wg.Go(func() { prune(ctx, db, log) })
	go read(p, events, log)
	wg.Go(func() { pollBudgets(ctx, p, events) })

	errc := make(chan error, 2)
	go func() {
		log.Info("web UI listening", "addr", cfg.Listen)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	go func() { errc <- watchScope(ctx, cfg.CgroupDir) }()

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

// read moves kernel events to the collector. If the collector falls behind
// and the channel fills, the kernel's ring buffer fills next and the kernel
// counts what it drops.
func read(p *probe.Probe, events chan<- probe.Event, log *slog.Logger) {
	for {
		ev, err := p.Read()
		if err != nil {
			if !errors.Is(err, probe.ErrClosed) {
				log.Error("reading kernel events failed", "err", err)
			}
			return
		}
		events <- ev
	}
}

// watchScope rechecks the attach folder every 30 seconds. If anything that
// isn't a container appears in it, remora exits, and the kernel detaches the
// hooks with it.
func watchScope(ctx context.Context, dir string) error {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if err := cgroups.Check(dir); err != nil {
				return fmt.Errorf("stopping because the watched folder changed: %w", err)
			}
		}
	}
}

func prune(ctx context.Context, db *store.Store, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		n, err := db.Prune(ctx, time.Now().Add(-retention))
		if err != nil && ctx.Err() == nil {
			log.Warn("prune failed", "err", err)
		} else if n > 0 {
			log.Info("pruned old entries", "deleted", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// skipper keeps the kernel's "don't record" table equal to the cgroups of
// the containers named in the settings.
type skipper struct {
	probe    *probe.Probe
	index    *docker.Index
	resolver *cgroups.Resolver
	settings *settings.Manager
	log      *slog.Logger

	mu     sync.Mutex
	failed atomic.Bool // the kernel refused an update; remora filters in userspace
}

func (s *skipper) sync() {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := s.settings.Get()
	ids := map[uint64]bool{}
	if len(set.DontRecord) > 0 {
		for _, o := range s.index.Owners() {
			if set.Skips(o.Label, o.Name) {
				for _, ino := range s.resolver.Inodes(o.ContainerID) {
					ids[ino] = true
				}
			}
		}
	}
	if err := s.probe.SetSkip(ids); err != nil {
		if !s.failed.Swap(true) {
			s.log.Warn("the kernel refused an update to the don't-record table; remora will drop those containers' events itself", "err", err)
		}
		return
	}
	if s.failed.Swap(false) {
		s.log.Info("the don't-record table updates again")
	}
}

// run resyncs every 30 seconds, for containers that started between
// Docker events.
func (s *skipper) run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.resolver.Scan()
			s.sync()
		}
	}
}

// pollBudgets turns the kernel's over-budget counters into Unlisted events
// every 10 seconds: one per container and protocol, counting the new
// destinations it sent to past its budget since the last poll.
func pollBudgets(ctx context.Context, p *probe.Probe, events chan<- probe.Event) {
	last := p.Overflow()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := p.Overflow()
		for cg, o := range now {
			prev := last[cg]
			for _, d := range []struct {
				proto uint8
				n     uint64
			}{{probe.TCP, o.TCP - prev.TCP}, {probe.UDP, o.UDP - prev.UDP}} {
				if d.n == 0 || d.n > o.TCP+o.UDP { // a reset counter would wrap
					continue
				}
				ev := probe.Event{Kind: probe.Unlisted, Time: time.Now(), Cgroup: cg, Proto: d.proto, Count: uint32(min(d.n, 1<<31))}
				select {
				case events <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
		last = now
	}
}
