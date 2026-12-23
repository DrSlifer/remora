// Package config reads remora's startup settings from environment
// variables. Settings that can change while remora runs live on the
// settings page instead.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config is remora's startup configuration.
type Config struct {
	PUID int
	PGID int

	Listen string

	AuthEnabled bool
	Username    string
	Password    string

	DataDir    string
	DockerHost string

	// CgroupDir is where Docker's cgroup folder (/sys/fs/cgroup/docker on
	// the host) is mounted. The hooks attach there and nowhere else.
	CgroupDir string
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
		PUID:       intVar("PUID", 99),
		PGID:       intVar("PGID", 100),
		Listen:     get("REMORA_LISTEN", ":8053"),
		Username:   get("REMORA_USERNAME", "admin"),
		Password:   secret("REMORA_PASSWORD"),
		DataDir:    get("REMORA_DATA_DIR", "/data"),
		DockerHost: get("DOCKER_HOST", "unix:///var/run/docker.sock"),
		CgroupDir:  get("REMORA_CGROUP_DIR", "/docker-cgroup"),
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

	for _, key := range []string{"REMORA_ADGUARD_URL", "REMORA_HOST_IPS", "REMORA_MATCH_WINDOW", "REMORA_ADGUARD_POLL", "REMORA_RETENTION_DAYS"} {
		if getenv(key) != "" {
			errs = append(errs, fmt.Errorf("%s is a remora v1 setting and v2 no longer reads it; remove it from the compose file", key))
		}
	}

	return c, errors.Join(errs...)
}
