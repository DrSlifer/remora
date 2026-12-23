# remora

remora records where your Docker containers connect: which hosts, IPs and
ports each container talks to, the DNS lookups it makes, and the plain-HTTP
requests it sends. It covers bridge-network containers, host-network
containers, and containers that share another container's network (such as
apps behind a VPN container).

It watches Docker containers only. It never sees traffic from the host
itself, and after startup it holds no permission that could.

> **Status:** v2, in progress. The connection, DNS and HTTP request logs,
> the settings page and the hook stats work. Coming next (see
> [`docs/design.md`](docs/design.md)): flags for suspicious connections, IP
> owner names from MaxMind, hourly summaries, a size cap, and per-container
> pages with charts.

## How it works

remora attaches small eBPF programs to Docker's cgroup folder
(`/sys/fs/cgroup/docker`), which holds every container's processes and
nothing else. The kernel runs them only for those processes:

- **Connections:** every TCP connection and UDP destination, with the address
  the app asked for, before Docker's NAT rewrites it. This catches
  connections that skip DNS: hard-coded IPs, DNS over HTTPS, DNS over TLS.
- **Names:** the hostname an app sends when it starts TLS (SNI), the `Host`
  header of plain HTTP requests, and the container's own DNS answers. A
  connection to another container is named after that container, including
  one made through the Docker host's address to a published port or to a
  host-network container. Multicast and broadcast traffic is named after its
  protocol (mDNS, SSDP, Plex GDM discovery, ...).
- **DNS:** queries and replies, including lookups through Docker's resolver at
  `127.0.0.11`, with the result and how long it took.
- **HTTP requests:** method, host and path of plain-HTTP requests. Query
  values are replaced with `***` before saving, because API keys travel
  there; only paging and sorting values (`page`, `pageSize`, `limit`,
  `offset`, `sort`, `sortKey`, `sortDirection`, `order`) are kept. Headers
  and bodies are never stored. HTTPS paths are encrypted, so
  HTTPS shows up by hostname only.

Each container may add up to 10 new destinations a second, in bursts of up
to 200. Past that, the kernel only counts, and remora saves one row per
container every 10 seconds saying how many destinations it didn't list
individually. Destinations already listed are counted as usual. This keeps a
peer-to-peer client or a scanner from flooding the database or the CPU,
without any setup.

The programs never change or drop traffic. They're attached through BPF links,
so if remora stops for any reason, the kernel removes them.

Entries are stored in SQLite in `/data` (`remora2.db`) and kept for 7 days.

## Install

See [`deploy/compose.yaml`](deploy/compose.yaml). The parts that matter:

```yaml
cap_drop: [ALL]
cap_add: [BPF, NET_ADMIN, SETUID, SETGID, CHOWN]
security_opt: [no-new-privileges:true]
volumes:
  - /sys/fs/cgroup/docker:/docker-cgroup:ro
```

remora starts as root with those capabilities, attaches its programs to the
mounted folder, chowns `/data`, then switches to `PUID`/`PGID` and holds no
capabilities at all. Don't set `user:` on the service.

Requirements:

- cgroup v2 (`stat -fc %T /sys/fs/cgroup` prints `cgroup2fs`).
- Docker's `cgroupfs` cgroup driver, which puts containers under
  `/sys/fs/cgroup/docker`. Unraid uses it. Hosts with systemd usually use the
  `systemd` driver, which puts containers next to host services in
  `system.slice`; remora refuses to watch that folder.
- Linux 6.6 or newer is a safe floor (remora is tested on 6.18 and 7.3).

Mount only Docker's folder, never `/sys/fs/cgroup` itself. remora checks the
mount before attaching and every 30 seconds after: if the folder is the root
of the cgroup tree, holds processes of its own, or contains anything other
than containers, remora refuses to start or exits.

remora runs on an ordinary bridge network; publish port 8053 or put it behind
your reverse proxy with the usual labels.

### Docker access

remora reads container names, labels and network addresses from the Docker
API. Prefer a socket proxy that allows only `CONTAINERS`, `NETWORKS`, `EVENTS`
and `INFO`, and set `DOCKER_HOST` to it. Mounting `/var/run/docker.sock`
works too, but the socket gives full control of Docker even when mounted
`:ro`.

### Settings

| Variable | Default | Meaning |
|---|---|---|
| `PUID`, `PGID` | `99`, `100` | user and group remora runs as after startup |
| `TZ` | UTC | time zone for logs |
| `REMORA_LISTEN` | `:8053` | web UI address |
| `REMORA_USERNAME` | `admin` | login name |
| `REMORA_PASSWORD` / `REMORA_PASSWORD_FILE` | (required) | login password |
| `REMORA_AUTH` | `login` | `none` turns the login off, for use behind forward auth |
| `REMORA_DATA_DIR` | `/data` | database folder |
| `REMORA_CGROUP_DIR` | `/docker-cgroup` | where Docker's cgroup folder is mounted |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker API, e.g. `tcp://socket-proxy:2375` |

The label `remora.name` on a container overrides the name remora shows.

The **settings page** holds what can change while remora runs, without a
restart:

- **Hide by default:** containers left out of every page unless you pick them
  in a filter. They're still recorded.
- **Don't record:** containers whose traffic remora ignores. The kernel
  programs skip them before doing anything else.
- **Traffic inside a container:** record connections a container makes to
  itself (off by default).
- **Docker host addresses:** remora learns the host's addresses from
  host-network containers' traffic and from Docker's network gateways; add
  any it misses here.

## Reading the logs

**Connections** groups identical connections from the last few seconds into
one row with a count. Each destination has a type:

| Type | Meaning |
|---|---|
| internet | a public address |
| LAN | a private address that isn't the Docker host or a container |
| Tailscale / CGNAT | `100.64.0.0/10` |
| link-local | `169.254.0.0/16`, `fe80::/10` |
| multicast | `224.0.0.0/4`, `ff00::/8` |
| broadcast | `255.255.255.255`, a Docker network's broadcast address, or UDP to a private address ending in `.255` |
| container | another container |
| Docker host | the host itself, when no container serves that port |
| Docker DNS | `127.0.0.11` |
| inside | the container's own localhost |
| not listed | new destinations past the container's budget, counted but not listed one by one |

The default view shows traffic leaving Docker: internet, LAN, Tailscale /
CGNAT and link-local. The Destination filter picks any other type. The
Containers and Compose projects filters take several at once, either as
"only these" or "hide these".

A destination without a name means the app connected without a DNS lookup
remora saw and sent no hostname. Those are worth a look.

**Hooks** shows how often each kernel program ran and how long it took. The
timings need `kernel.bpf_stats_enabled=1` on the host; switch it on for a
while with `sysctl -w kernel.bpf_stats_enabled=1` and off with `=0`.

## API

`GET /api/connections`, `/api/dns` and `/api/requests` return JSON, newest
first. They take the same parameters as the pages: `container` and `project`
(repeatable), `cmode` and `pmode` (`only` or `hide`), `showhidden=1`, `q`
(text search), `scope` (connections only: `external`, `lan`, `cgnat`,
`link-local`, `multicast`, `broadcast`, `internal`, `host`, `docker-dns`,
`localhost`, `unlisted`, `all`), `range` (`1h`, `24h`, `7d`), `before` (an ID, for
paging) and `limit` (up to 1000).

## Development

The compiled eBPF program is committed (`internal/probe/remora_bpfel.o`), so
`go build` needs no clang. After editing `internal/probe/remora.bpf.c`, run
`go generate ./internal/probe` (needs clang and libbpf headers), then check
that the kernel accepts it with remora's startup capabilities only, and time
the packet hooks:

```sh
go test -c -o /tmp/probe.test ./internal/probe
docker run --rm --cap-drop ALL --cap-add BPF --cap-add NET_ADMIN -e REMORA_LOADTEST=1 \
  -v /tmp/probe.test:/t:ro alpine /t -test.run TestLoadWithStartupCaps -test.v
docker run --rm --privileged -e REMORA_BENCH=1 -v /tmp/probe.test:/t:ro alpine /t -test.run TestHookCost -test.v
```

The load test matters: the kernel accepts more from a privileged loader, so
a privileged test can pass while remora itself would be refused.

[`deploy/test/compose.yaml`](deploy/test/compose.yaml) is a self-contained
test bed: a fake DNS/HTTP/HTTPS server and clients on bridge, host and shared
networks. Nothing in it contacts the internet or your LAN.
