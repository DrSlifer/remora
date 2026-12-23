# remora design (v2)

remora audits where Docker containers connect. It covers Docker containers
only: it never reads traffic from the host, and after startup it has no
permission to.

v1 (up to commit `b481473`) attributed DNS queries to containers by capturing
packets on the Docker bridges and matching them against AdGuard Home's query
log. v2 replaces all of that. The reasons are in "Why v2" at the end.

## Goals

- Show, per container, every destination it connects to: domains, IPs and
  ports, including connections that skip the configured DNS (hard-coded IPs,
  DoH, DoT).
- Cover bridge-network and host-network containers, containers sharing
  another container's network (gluetun members), and container-to-container
  connections.
- Under each domain, list the URLs used where they can be read (plain HTTP).
- Never read host traffic, and hold no capability that could after startup.
- Filters and charts in a web UI.

## Collection

eBPF programs, written with `github.com/cilium/ebpf`. The `bpf2go` output is
committed, so the image stays `FROM scratch` and builds without clang.

- Attached through links to Docker's cgroup folder only,
  `/sys/fs/cgroup/docker` on Unraid, mounted read-only at `/docker-cgroup`.
  The kernel runs them only for processes inside that folder, which holds
  every container, host-network ones included. If remora dies, the kernel
  removes the links.
- remora refuses to start, or exits, when the mounted folder is not cgroup v2,
  is the root of the cgroup tree, holds processes itself, or has a child that
  isn't a container. That last check is what keeps a mount of
  `system.slice` (systemd driver) or of the root from widening the scope.

| Hook | Gives |
|---|---|
| `cgroup/connect4`, `connect6` | every TCP connection and connected UDP socket: destination before NAT |
| `cgroup/sendmsg4`, `sendmsg6` | unconnected UDP: destination, counted in the kernel per destination |
| `cgroup_skb/egress` | DNS queries, TLS ClientHello hostname (SNI), HTTP request line and `Host` |
| `cgroup_skb/ingress` | DNS replies, with error code and latency; the local port of each TCP SYN, which arrives at a listening socket (a server port) |
| `cgroup/sock_release` | bytes and duration per connection (build step 2) |

- The packet hooks read headers straight from the packet, at constant
  offsets (a variable offset into the packet needs `CAP_PERFMON`). IPv4
  headers with options, and headers outside the linear area, take a slower
  path through `bpf_skb_load_bytes`. Measured with the kernel's test-run on
  packets remora ignores: 135–144 ns per run before, 38–52 ns after.
- Ingress reads one byte of TCP flags and stops for anything but a SYN. UDP
  sends keep a per-socket note only for port 53 (needed because Docker
  rewrites `127.0.0.11:53` before the egress hook sees it).
- Per-container budget for new destinations: 10 a second, bursts of 200.
  Past it the kernel only counts; remora saves one "not listed individually"
  row per container and protocol every 10 seconds. Known destinations don't
  use budget. First version; the user may want to refine it later.
- Every hook returns 1 ("allow") on every path. Tests cover non-DNS, IPv6,
  truncated and buffer-full traffic.
- The destination port saved at connect time is used for DNS, because Docker
  rewrites `127.0.0.11:53` before the packet reaches the egress hook.
- dockerd is outside `/docker`, so its forwarded copies of embedded-resolver
  lookups are never seen. The container's own lookup to `127.0.0.11` is.

### Permissions

- Starts as root with `BPF NET_ADMIN SETUID SETGID CHOWN`, attaches the hooks,
  chowns `/data`, then drops to `PUID`/`PGID` with zero capabilities (checked
  in `/proc/self/status`).
- Runs on a normal bridge network with port 8053 published. No `NET_RAW`, no
  host networking, no `pid: host`, no `PERFMON` or `SYS_ADMIN`. With only
  Docker's cgroup folder mounted and only its own network interface visible,
  Docker's folder is the only place the startup capabilities can attach to.
- Docker through a socket proxy allowing `CONTAINERS NETWORKS EVENTS INFO`.
  The plain socket mount stays as a fallback; it gives full control of Docker
  even when mounted `:ro`.

## Naming and flags

- Destination name, best first: TLS hostname (SNI), HTTP `Host` header, then
  that container's own DNS answers containing the IP.
- Owner and country of every external IP: MaxMind GeoLite2 ASN and Country,
  downloaded by remora once an account ID and license key are entered on the
  settings page. Checked twice a week; old copies deleted once replaced
  (MaxMind's EULA requires destroying old copies within 30 days of an
  update). The footer shows MaxMind's credit line while the data is in use.
  Each IP also links to bgp.he.net, opened only when clicked. remora never
  does reverse DNS or sends IPs to any lookup service.
- Flags:
  - connected without a DNS lookup first (the IP was in none of that
    container's DNS answers)
  - DoH or DoT (port 853, or a known DoH hostname or IP)
  - DNS to a server other than Docker's resolver
  - no name at all
  - new destination: the first time this container contacted this domain or IP
- Destination types: internet, LAN, Tailscale/CGNAT (`100.64.0.0/10`),
  link-local, multicast, broadcast, container, Docker host, Docker DNS,
  inside the container. Broadcast is `255.255.255.255`, a Docker network's
  broadcast address, or UDP to a private IPv4 address ending in `.255`. The
  default view shows internet, LAN, Tailscale/CGNAT and link-local.
- Multicast and broadcast rows are named after the protocol of their port
  (mDNS, SSDP, WS-Discovery, LLMNR, NetBIOS, DHCP, Plex GDM, BitTorrent local
  peer discovery). They stay one row per address (decided 2026-12-23).
- Container-to-container connections: both ends named from Docker's network
  info. A connection to the Docker host's address is named after the
  container serving that port: a published port (Docker API), or a port a
  host-network container serves on (from the ingress hook's server-port
  reports, which also cover ports opened before remora started; a bind hook
  would miss those). The host's addresses are learned from host-network
  containers' packets and the bridge gateways, plus a settings field. TCP
  connections are classified when they finish (up to 3 s after opening), so
  a server-port report that arrives meanwhile still applies.
- Same-container localhost traffic: a settings toggle, off by default. Off
  means it is not recorded at all.
- Shared-network groups: containers using `network_mode: container:X` shown
  under X.
- Containers outside the mounted folder are listed as "not watched", found by
  comparing Docker's container list with the cgroup folders.

## URLs

- Plain HTTP: method, host and path. Query values masked (`?apikey=***`),
  except short values of paging and sorting keys (`page`, `pageSize`,
  `limit`, `offset`, `sort`, `sortKey`, `sortDirection`, `order`).
  `user:pass@` stripped. Headers and bodies never stored.
- HTTPS: hostname, port, IP, connection count and bytes. The path is
  encrypted before it leaves the app.

## Storage

- SQLite in `/data`, a new database file (`remora2.db`); the v1 `remora.db`
  is left alone.
- History keyed by container name (or the `remora.name` label), so containers
  recreated by updates keep their history.
- Each container (name, ID, project) is stored once in a `containers` table;
  rows refer to it by number, and protocol, destination type and name
  source are small numbers. Measured 58% smaller than text in every row
  (194 to 81 bytes per row). The first v2 layout converts on first start.
- Raw connection log kept 7 days, hourly summaries 90 days.
- Size cap, 2048 MB by default: past it, the oldest raw rows go first, then
  the oldest summaries, and the UI shows a notice.

## UI

- Overview: connections over time per container, new destinations in the last
  24 h, flagged connections.
- Container page: domains, each expanding into its URLs or its IPs and ports;
  a DNS tab.
- Connection log: checklist filters for containers and compose projects
  ("only these" or "hide these", kept in the URL), destination type, text,
  flag, port and time range.
- Settings page (stored in the database, applies without a restart): hide by
  default (still recorded), don't record (the kernel skips those containers'
  cgroups through a map remora updates after dropping its capabilities, with
  a userspace filter as fallback), localhost toggle, extra Docker host
  addresses. Step 2 adds retention, size cap, MaxMind account ID and key
  (write-only after saving), MaxMind updates.
- Form posts are protected with Go's cross-origin protection, which matters
  with `REMORA_AUTH=none`.
- Hook stats: each hook's run count and time per run
  (`kernel.bpf_stats_enabled=1` needed for the timings).
- Charts with uPlot, served from the image. Login unchanged.
- Environment variables only for what's needed before the UI exists: listen
  address, login, data folder, `DOCKER_HOST`, `PUID`/`PGID`, `TZ`,
  `REMORA_CGROUP_DIR`.

## Deployment

- Compose file with a socket proxy, `mem_limit: 256m`, and the cgroup mount.
- A test compose setup in the repo (`deploy/test/`).

## Build order

1. Collection, a plain connection log and the hook stats page. Desktop tests
   use throwaway containers started with `--cgroup-parent remoratest.slice`
   and a throwaway DNS server; then one hour on Unraid with
   `kernel.bpf_stats_enabled=1`.
   Done 2026-12-22; measured on Unraid: all hooks together about 0.85 s of CPU
   in the first ~30 minutes (300 ns to 12 µs per run), nothing lost.
   Step 1.5 (2026-12-23, from that run): destination types, Docker-host
   naming, filter checklists, the settings page with hide and don't record,
   unmasked paging keys.
   Step 1.6 (2026-12-23, from the full hour: 42.5 s of hook CPU in ~70 min,
   about 1% of a core, and 176 MB of database): direct header reads,
   SYN-only server ports, DNS-only socket notes, the per-container budget,
   and the smaller database layout.
2. Flags, bytes per connection, UDP counts (drain the kernel's per-destination
   counters; today a destination is reported at most once per 30 s, so UDP
   counts are low), hourly summaries, the size cap, retention and MaxMind on
   the settings page.
3. Overview and container pages, charts.

## Known limits

- Encrypted ClientHello hides the hostname.
- QUIC (HTTP/3) shows only as an IP and its owner.
- DNS over TCP isn't parsed; the UDP attempt before it is.
- IPv6 packets with extension headers are skipped by the egress parser.
- Containers with a custom `cgroup_parent`, and hosts using the systemd cgroup
  driver, aren't watched.

## Later

- Full HTTPS URLs through hooks in apps' TLS libraries, as an opt-in feature.
  Needs `pid: host`, `SYS_PTRACE` and `PERFMON` for as long as remora runs,
  and sees secrets.
- GeoLite2 City, for a map or per-city view.
- Incoming connections from the LAN to containers.
- Live tail, and notifications (ntfy, webhook) on new destinations.
- QUIC hostnames (decrypting the Initial packet in userspace).
- An optional "would AdGuard block this?" column.
- A nicer UI.
- systemd cgroup driver support.
- Prometheus `/metrics`.

## Why v2

- AdGuard only ever saw DNS. Hard-coded IPs, DoH and DoT were invisible, and
  so was everything after the lookup.
- On Unraid, Docker forwards embedded-resolver lookups from the host's network
  namespace unless `daemon.json` sets `"dns"`, so bridge capture needed a host
  change that Unraid doesn't keep across reboots.
- Host-network containers couldn't be told apart from the host. The
  `sock_diag` workaround missed 4–57% of lookups in bursts.
- Packet capture needed the host's network and saw host DNS before discarding
  it. The cgroup hooks never run for host processes at all.
