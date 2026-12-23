package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestDefaults(t *testing.T) {
	c, err := load(env(map[string]string{"REMORA_PASSWORD": "pw"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.PUID != 99 || c.PGID != 100 || c.Listen != ":8053" || !c.AuthEnabled ||
		c.Username != "admin" || c.DataDir != "/data" ||
		c.DockerHost != "unix:///var/run/docker.sock" || c.CgroupDir != "/docker-cgroup" {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestLoginRequiresPassword(t *testing.T) {
	_, err := load(env(nil))
	if err == nil || !strings.Contains(err.Error(), "REMORA_PASSWORD") {
		t.Fatalf("want password error, got %v", err)
	}
	if _, err := load(env(map[string]string{"REMORA_AUTH": "none"})); err != nil {
		t.Fatalf("auth none should not need a password: %v", err)
	}
}

func TestPasswordFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(p, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := load(env(map[string]string{"REMORA_PASSWORD_FILE": p}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Password != "secret" {
		t.Fatalf("password = %q", c.Password)
	}
}

func TestV1SettingsAreRejected(t *testing.T) {
	_, err := load(env(map[string]string{"REMORA_AUTH": "none", "REMORA_ADGUARD_URL": "http://192.168.1.2"}))
	if err == nil || !strings.Contains(err.Error(), "v1 setting") {
		t.Fatalf("want v1 setting error, got %v", err)
	}
}
