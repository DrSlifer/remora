// Package config reads remora's settings from environment variables.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is remora's runtime configuration.
type Config struct {
	PUID int
	PGID int

	Listen string

	AuthEnabled bool
	Username    string
	Password    string

	DataDir   string
	Retention time.Duration

	DockerHost string

	AdGuardURL      string
	AdGuardUsername string
	AdGuardPassword string
	AdGuardPoll     time.Duration

	// HostIPs are the addresses AdGuard sees for this host's NATed traffic.
	// Empty means auto-detect from the host's interfaces.
	HostIPs     []netip.Addr
	MatchWindow time.Duration
}

// Load reads the configuration from the environment.
func Load() (Config, error) {
	return load(os.Getenv)
}

func load(getenv func(string) string) (Config, error) {
	var errs []error
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	intVar := func(key string, def int) int {
		v := get(key, "")
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			errs = append(errs, fmt.Errorf("%s: want a non-negative integer, got %q", key, v))
			return def
		}
		return n
	}
	durVar := func(key string, def time.Duration) time.Duration {
		v := get(key, "")
		if v == "" {
			return def
		}
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("%s: want a positive duration like 10s, got %q", key, v))
			return def
		}
		return d
	}
	secret := func(key string) string {
		if path := get(key+"_FILE", ""); path != "" {
			b, err := os.ReadFile(path)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s_FILE: %w", key, err))
				return ""
			}
			return strings.TrimRight(string(b), "\r\n")
		}
		return getenv(key)
	}

	c := Config{
		PUID:            intVar("PUID", 99),
		PGID:            intVar("PGID", 100),
		Listen:          get("REMORA_LISTEN", ":8053"),
		Username:        get("REMORA_USERNAME", "admin"),
		Password:        secret("REMORA_PASSWORD"),
		DataDir:         get("REMORA_DATA_DIR", "/data"),
		Retention:       time.Duration(intVar("REMORA_RETENTION_DAYS", 30)) * 24 * time.Hour,
		DockerHost:      get("DOCKER_HOST", "unix:///var/run/docker.sock"),
		AdGuardURL:      strings.TrimRight(get("REMORA_ADGUARD_URL", ""), "/"),
		AdGuardUsername: get("REMORA_ADGUARD_USERNAME", ""),
		AdGuardPassword: secret("REMORA_ADGUARD_PASSWORD"),
		AdGuardPoll:     durVar("REMORA_ADGUARD_POLL", 10*time.Second),
		MatchWindow:     durVar("REMORA_MATCH_WINDOW", 2*time.Second),
	}

	switch auth := strings.ToLower(get("REMORA_AUTH", "login")); auth {
	case "login":
		c.AuthEnabled = true
		if c.Password == "" {
			errs = append(errs, errors.New("REMORA_PASSWORD (or REMORA_PASSWORD_FILE) is required while REMORA_AUTH=login; set REMORA_AUTH=none only if something in front of remora handles login"))
		}
	case "none":
	default:
		errs = append(errs, fmt.Errorf("REMORA_AUTH: want login or none, got %q", auth))
	}

	if c.Retention == 0 {
		errs = append(errs, errors.New("REMORA_RETENTION_DAYS must be at least 1"))
	}

	if c.AdGuardURL != "" {
		if !strings.HasPrefix(c.AdGuardURL, "http://") && !strings.HasPrefix(c.AdGuardURL, "https://") {
			errs = append(errs, fmt.Errorf("REMORA_ADGUARD_URL: want http:// or https://, got %q", c.AdGuardURL))
		}
		if c.AdGuardUsername == "" || c.AdGuardPassword == "" {
			errs = append(errs, errors.New("REMORA_ADGUARD_USERNAME and REMORA_ADGUARD_PASSWORD are required when REMORA_ADGUARD_URL is set"))
		}
	}

	for _, s := range strings.FieldsFunc(get("REMORA_HOST_IPS", ""), func(r rune) bool { return r == ',' || r == ' ' }) {
		a, err := netip.ParseAddr(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("REMORA_HOST_IPS: %q is not an IP address", s))
			continue
		}
		c.HostIPs = append(c.HostIPs, a)
	}

	return c, errors.Join(errs...)
}
