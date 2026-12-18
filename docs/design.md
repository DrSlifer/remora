# remora design

remora shows which Docker container made each DNS query on an Unraid server.

## Problem

AdGuard Home (an LXC at `10.0.1.2` on the Proxmox router box) and OPNsense
(`10.0.1.1`) see every bridge-network container on the Unraid server as the
host IP `10.0.1.10`. Docker NATs (MASQUERADE) container traffic, including the
upstream queries Docker's embedded resolver (`127.0.0.11`) sends from each
container's network namespace, so the container's identity is gone by the
time a query reaches AdGuard.

Constraints:

- Containers do not get LAN IPs.
- No changes to the Unraid host: no iptables rules or routes. One exception,
  found in production and accepted: Docker's `"dns"` daemon setting (see
  "Docker's DNS forwarding" below).
- AdGuard's own config is not changed in v1.

## Approach

remora runs as one container on Unraid in the host's network namespace. It
captures DNS packets on the Docker bridges, where the source address is still
the container's `172.x` IP, and maps that IP to a container through the Docker
API at the moment of the query. It then reads AdGuard's query log API to add
AdGuard's verdict (allowed/blocked, the rule and list) to each query.

Rejected alternatives:

- Skip NAT for traffic to AdGuard plus a static route on the AdGuard LXC:
  needs an iptables rule on the Unraid host.
- A DNS forwarder that sends each container's queries to AdGuard over DoH
  with an AdGuard ClientID: puts remora in the DNS path and needs `dns:` or
  redirect rules for every container.

## v1 behaviour

- Capture DNS (UDP and TCP port 53) on every Docker bridge (`docker0`,
  `br-*`). Bridges created after startup are picked up without a restart.
- Map source IP to container through the Docker API, recording the mapping in
  effect at capture time so a reused IP never relabels old queries.
- Container label: the `remora.name` container label if set, otherwise the
  container name.
- Read AdGuard's query log API and match entries to captured queries by
  domain, query type and time.
- AdGuard entries from `10.0.1.10` with no matching captured query are
  labelled `unraid-host` (the Unraid OS itself or host-network containers).
- AdGuard entries whose client IP equals a container's IP get that container's
  name (covers macvlan containers; none run on the `bond0` macvlan network
  today).
- Store queries in SQLite in remora's appdata folder. Prune entries older
  than 30 days (configurable).
- Web UI: query log filterable by container, domain, result (allowed,
  blocked, errored, or one error kind: NXDOMAIN, SERVFAIL, REFUSED, no answer)
  and AdGuard match (matched, waiting, not in AdGuard, AdGuard only);
  per-container top domains and query counts. Blocked wins over errored.
- A captured query AdGuard hasn't matched yet shows "waiting for AdGuard"
  until the correlator's deadline (`Hold + 2 × poll + overlap`, 45 s by
  default), then "not in AdGuard". Queries sent to a server other than
  AdGuard's address show "sent to <server>".

## Docker's DNS forwarding

Found after the first Unraid deployment captured nothing (2026-12-17).
Docker 29's embedded resolver forwards in one of two ways, shown in each
container's `/etc/resolv.conf` comment:

- `ExtServers: [host(10.0.1.2)]`: the upstream was inherited from the host's
  `/etc/resolv.conf`. dockerd sends the query from the host's network
  namespace, so it leaves `bond0` as `10.0.1.10` without crossing a bridge.
- `ExtServers: [10.0.1.2]`: the upstream came from `daemon.json` `"dns"` or a
  container's `dns:`. dockerd sends from the container's namespace, across
  the bridge, with the container's address.

The first spike used `--dns`, so it only tested the second path. Fix chosen:
`"dns": ["10.0.1.2"]` in `daemon.json`. Rejected: per-container `dns:`
(too many containers), capturing inside every container's namespace (needs
`SYS_ADMIN` and the netns mounts), eBPF, and sidecars joined with
`--net container:` (needs Docker API write access).

Networks with `internal: true` can't resolve outside names in any setup
(Docker 26+, the CVE-2024-29018 fix), so the change doesn't affect them.

## Release 2 (planned): host-network containers

Queries from host-network containers leave the host's own namespace with the
host's address, so the packet can't name the container. Plan: capture
outgoing port 53 packets on the uplink, ask the kernel which socket sent each
one (sock_diag, `INET_DIAG_CGROUP_ID`), and map the cgroup to a container ID
through a read-only mount of the host's `/sys/fs/cgroup`. Sockets found in a
non-container cgroup are `unraid-host`; sockets already closed are
`host-unknown`. Uplink copies of bridge queries (after NAT) must be skipped.
Needs cgroup v2 on Unraid, which is not yet confirmed. See
`spike-results.md`.

## Deployment

- Go binary in a Docker image, published as a public image on `ghcr.io` from a
  public GitHub repo by GitHub Actions. Deployed with a compose file.
- `network_mode: host` (required: the bridges exist only in the host's network
  namespace).
- Privileges (from the spike, see `spike-results.md`): starts as root with
  `NET_RAW`, `SETUID`, `SETGID` and `CHOWN`, opens the capture socket, chowns
  its data folder, joins the Docker
  socket's group when the socket is mounted, then drops to `PUID`/`PGID` and
  holds no capabilities. `TZ` sets log and UI timestamps.
- Docker access through `DOCKER_HOST` (for example a socket proxy that allows
  only containers, networks and events), falling back to a
  `/var/run/docker.sock` mount. Mounting the socket `:ro` makes the file
  read-only, not the API: anything that can reach the socket controls Docker.
  The socket proxy is the recommended setup for that reason.
- The non-root alternative (compose `user:` plus a file capability on the
  binary) was considered and rejected: it needs a pre-created, pre-chowned
  appdata folder and breaks under `no-new-privileges`. The open capture
  socket keeps the same read/inject power in both models, so neither is
  meaningfully safer once running.
- Web UI listens on `:8053` by default; `REMORA_LISTEN` overrides it.
- Login: one user from `REMORA_USERNAME` and `REMORA_PASSWORD` (or
  `REMORA_PASSWORD_FILE`), 30-day session cookie. On by default;
  `REMORA_AUTH=none` disables it for use behind forward auth (for example
  Pocket ID through Traefik). remora refuses to start when login is on and no
  password is set.
- Ship a Traefik file-provider snippet for `remora.lan.example.com`,
  since Traefik labels on a host-network container don't route the usual way.
- AdGuard URL and credentials come from environment variables. AdGuard has no
  read-only accounts, so remora's account can change AdGuard settings even
  though remora only reads.

## Known blind spots (v1)

- Containers using gluetun's network: gluetun resolves DNS itself through the
  VPN tunnel, so their queries never reach a Docker bridge or AdGuard.
- Lookups Docker's embedded resolver answers locally (container-to-container
  names): these never leave the container.
- DoH/DoT from containers: encrypted, and bypasses port 53.

## Later

- Prometheus `/metrics` for Grafana.
- Lookups answered inside Docker.
- Optionally register macvlan containers as named clients in AdGuard.
- DoH/DoT detection, and router-side blocking instructions.
- Attribute all traffic in OPNsense, not only DNS.
- Forgejo repo, Forgejo Actions and registry.

## Order of work

1. This document.
2. Spike on the desktop's Docker with throwaway containers and a throwaway
   AdGuard Home v1.0.2: prove non-root capture on the bridges, IP to container
   mapping, and matching against AdGuard's query log.
3. Build v1, push to GitHub, publish the image.
