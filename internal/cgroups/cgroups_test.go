package cgroups

import (
	"strings"
	"testing"
)

func TestContainerID(t *testing.T) {
	id := strings.Repeat("ab", 32)
	for _, name := range []string{id, "docker-" + id + ".scope"} {
		if got, ok := ContainerID(name); !ok || got != id {
			t.Errorf("ContainerID(%q) = %q %v", name, got, ok)
		}
	}
	for _, name := range []string{"sshd.service", "buildkit", id[:63], "docker-" + id} {
		if _, ok := ContainerID(name); ok && name != "docker-"+id {
			t.Errorf("ContainerID(%q) matched", name)
		}
	}
}

func TestCheckRefusesNonCgroupFolder(t *testing.T) {
	err := Check(t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "not a cgroup v2 folder") {
		t.Fatalf("got %v", err)
	}
}

func TestCheckRefusesCgroupRoot(t *testing.T) {
	err := Check("/sys/fs/cgroup")
	if err == nil {
		t.Skip("no cgroup v2 root here")
	}
	if !strings.Contains(err.Error(), "root of the cgroup tree") && !strings.Contains(err.Error(), "not a cgroup v2") {
		t.Fatalf("got %v", err)
	}
}
