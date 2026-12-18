// Package privdrop switches remora from root to PUID/PGID after it has
// opened the capture socket.
package privdrop

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// SocketGID returns the group that owns a unix socket, so remora can keep
// access to the Docker socket after dropping root.
func SocketGID(path string) (int, bool) {
	if path == "" {
		return 0, false
	}
	fi, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Gid), true
}

// PrepareDir creates dir and hands it and its contents to uid:gid, the way
// linuxserver.io images chown /config at start.
func PrepareDir(dir string, uid, gid int) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // never follow links out of the data directory
		}
		if err := os.Lchown(p, uid, gid); err != nil {
			return fmt.Errorf("chown %s: %w", p, err)
		}
		return nil
	})
}

// Drop switches to uid:gid with extraGIDs as supplementary groups. Go
// applies these calls to every thread. Leaving uid 0 clears the permitted
// and effective capability sets, so afterwards the process holds none.
func Drop(uid, gid int, extraGIDs []int) error {
	if os.Getuid() != 0 {
		return errors.New("remora must start as root so it can open the capture socket and then drop to PUID/PGID; remove any `user:` setting from its compose service")
	}
	if uid == 0 || gid == 0 {
		return errors.New("PUID and PGID must not be 0: remora refuses to keep running as root")
	}
	groups := []int{gid}
	for _, g := range extraGIDs {
		if g != gid && g != 0 {
			groups = append(groups, g)
		}
	}
	if err := syscall.Setgroups(groups); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid %d: %w", gid, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid %d: %w", uid, err)
	}
	return Verify()
}

// Verify checks that the process is not root and holds no capabilities.
func Verify() error {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return errors.New("still running as root after dropping privileges")
	}
	if err := syscall.Setuid(0); err == nil {
		return errors.New("could regain root after dropping privileges")
	}
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return fmt.Errorf("read capabilities: %w", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		for _, field := range []string{"CapPrm:", "CapEff:", "CapAmb:"} {
			if v, ok := strings.CutPrefix(line, field); ok && strings.Trim(strings.TrimSpace(v), "0") != "" {
				return fmt.Errorf("capabilities remain after dropping privileges: %s", strings.TrimSpace(line))
			}
		}
	}
	return nil
}
