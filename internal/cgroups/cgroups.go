// Package cgroups checks that remora's attach point holds Docker containers
// and nothing else, and maps cgroup IDs to container IDs.
package cgroups

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// BuildKit is the pseudo container ID for Docker build steps, which BuildKit
// runs under <docker folder>/buildkit.
const BuildKit = "buildkit"

var idRe = regexp.MustCompile(`^(?:docker-)?([0-9a-f]{64})(?:\.scope)?$`)

// ContainerID returns the container ID in a cgroup folder name: "<id>"
// (cgroupfs driver) or "docker-<id>.scope" (systemd driver).
func ContainerID(name string) (string, bool) {
	m := idRe.FindStringSubmatch(name)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// Check returns an error unless dir is a cgroup v2 folder below the root
// that holds no processes itself and whose only children are containers.
// This is what stops a mount of the cgroup root, or of systemd's
// system.slice, from putting host processes under remora's hooks.
func Check(dir string) error {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return fmt.Errorf("%s: %w (mount Docker's cgroup folder there, e.g. /sys/fs/cgroup/docker:%s:ro)", dir, err, dir)
	}
	if st.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("%s is not a cgroup v2 folder; remora needs cgroup v2 and a mount of Docker's cgroup folder", dir)
	}
	if _, err := os.Stat(filepath.Join(dir, "cgroup.type")); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s is the root of the cgroup tree; mount only Docker's folder (/sys/fs/cgroup/docker), never /sys/fs/cgroup", dir)
	}
	procs, err := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	if strings.TrimSpace(string(procs)) != "" {
		return fmt.Errorf("%s holds processes of its own, so it isn't Docker's container folder", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, ok := ContainerID(e.Name()); ok || e.Name() == BuildKit {
			continue
		}
		return fmt.Errorf("%s contains %q, which isn't a Docker container; refusing to watch a folder that may hold host processes (is Docker using the systemd cgroup driver?)", dir, e.Name())
	}
	return nil
}

// Resolver maps cgroup IDs (the inode numbers of cgroup folders) to
// container IDs. Containers that went away stay resolvable for Grace, so
// late events from short-lived containers still get a name.
type Resolver struct {
	Dir   string
	Grace time.Duration

	mu       sync.Mutex
	byID     map[uint64]entry
	present  map[string]bool
	lastScan time.Time
}

type entry struct {
	container string
	gone      time.Time
}

// NewResolver returns a resolver for the folder at dir.
func NewResolver(dir string) *Resolver {
	return &Resolver{Dir: dir, Grace: 10 * time.Minute, byID: map[uint64]entry{}, present: map[string]bool{}}
}

// Lookup returns the container that owns cgroup id. On a miss it rescans the
// folder, at most every 100 ms: a container that runs for a fraction of a
// second is gone, with its folder, soon after its first packet.
func (r *Resolver) Lookup(id uint64) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.byID[id]; ok {
		return e.container, true
	}
	if time.Since(r.lastScan) < 100*time.Millisecond {
		return "", false
	}
	r.scanLocked()
	e, ok := r.byID[id]
	return e.container, ok
}

// Inodes returns the cgroup IDs (folder inodes) that currently belong to a
// container, nested folders included.
func (r *Resolver) Inodes(container string) []uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []uint64
	for ino, e := range r.byID {
		if e.container == container && e.gone.IsZero() {
			out = append(out, ino)
		}
	}
	return out
}

// Present returns the IDs of containers that currently have a folder.
func (r *Resolver) Present() map[string]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.lastScan) > 5*time.Second {
		r.scanLocked()
	}
	out := make(map[string]bool, len(r.present))
	for k := range r.present {
		out[k] = true
	}
	return out
}

// Scan rereads the folder now.
func (r *Resolver) Scan() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scanLocked()
}

func (r *Resolver) scanLocked() {
	now := time.Now()
	r.lastScan = now
	seen := map[uint64]string{}
	present := map[string]bool{}
	top, err := os.ReadDir(r.Dir)
	if err != nil {
		return
	}
	for _, e := range top {
		if !e.IsDir() {
			continue
		}
		id, ok := ContainerID(e.Name())
		if !ok && e.Name() == BuildKit {
			id, ok = BuildKit, true
		}
		if !ok {
			continue
		}
		present[id] = true
		// Processes can sit in nested folders (systemd or Docker inside a
		// container, BuildKit steps); map every level to the container.
		walk(filepath.Join(r.Dir, e.Name()), 0, func(ino uint64) { seen[ino] = id })
	}
	for ino, e := range r.byID {
		if _, ok := seen[ino]; ok {
			continue
		}
		if e.gone.IsZero() {
			e.gone = now
			r.byID[ino] = e
		} else if now.Sub(e.gone) > r.Grace {
			delete(r.byID, ino)
		}
	}
	for ino, id := range seen {
		r.byID[ino] = entry{container: id}
	}
	r.present = present
}

func walk(dir string, depth int, fn func(uint64)) {
	fi, err := os.Stat(dir)
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		fn(st.Ino)
	}
	if depth >= 4 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			walk(filepath.Join(dir, e.Name()), depth+1, fn)
		}
	}
}
