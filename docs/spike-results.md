# Spike results (2026-12-17)

> **History:** these spikes shaped v1 (packet capture plus AdGuard matching). v2 replaced that design with eBPF hooks on Docker's cgroup folder; see `design.md`.

Run on the desktop: Docker 29.10.2, AdGuard Home v1.0.2 in a throwaway
container. Test clients were Alpine containers on three user-defined bridge
networks with `--dns 172.17.0.1`, where AdGuard's port 53 was published. So
their queries went through Docker's embedded resolver and NAT before reaching
AdGuard. Everything was removed afterwards.

Correction found in production: `--dns` makes Docker forward from the
container's namespace. Without it (upstream inherited from the host) Docker
forwards from the host's namespace and nothing crosses a bridge. See
"Docker's DNS forwarding" in `design.md`.

## Capture

One `AF_PACKET` / `SOCK_RAW` / `ETH_P_ALL` socket, not bound to any
interface, sees every interface, including bridges created after the socket
was opened (tested with a network created mid-run).

Privilege variants, all with `network_mode: host` and `--cap-drop ALL`:

| Variant | Start | Result |
| --- | --- | --- |
| A | root with `NET_RAW`, `SETUID`, `SETGID`; open socket, then setgroups/setgid/setuid to 99:100 | Works. After the drop the process has `CapEff` and `CapPrm` of 0 and keeps reading. |
| B | `--user 99:100`, `NET_RAW`, binary with file capability `cap_net_raw=ep` | Works. The process holds `NET_RAW` for its lifetime. Would break under `no-new-privileges`. |
| C | `--user 99:100`, `NET_RAW`, no file capability | `socket: operation not permitted`. Docker gives non-root processes no ambient capabilities. |

Each query is seen several times on its way through. For a client at
`172.23.0.2` querying `172.17.0.1:53`:

- the client's veth: pkttype 3 (`PACKET_OTHERHOST`)
- the client's bridge `br-…`: pkttype 0 (`PACKET_HOST`), source still `172.23.0.2`
- after NAT, on the egress interface: source rewritten to the gateway (in
  production this is `bond0` with source `10.0.1.10`)

The response comes back on the client's bridge with pkttype 4
(`PACKET_OUTGOING`) and destination `172.23.0.2`. The DNS ID and source port
survive Docker's embedded resolver unchanged.

Rule for v1: a query is a UDP/TCP packet with destination port 53, received on
a bridge interface with pkttype `PACKET_HOST`. Its response is the packet to
the same IP and port with the same DNS ID, pkttype `PACKET_OUTGOING`. Ignore
veths and non-bridge interfaces.

Not tested: DNS over TCP. The design still covers it.

## IP to container

`GET /containers/json` returns each container's IP per network and its
labels, including `remora.name`. Host-network containers have no IP and
can't be attributed.

## AdGuard Home v1.0.2 query log

`GET /control/querylog?limit=N&search=…` with HTTP basic auth (the web UI
user). Entries are newest first. Fields remora needs:

- `time`: RFC 3339 with nanoseconds
- `client`: the IP AdGuard saw (here the NAT gateway; in production `10.0.1.10`)
- `question.name`, `question.type`
- `reason`: e.g. `NotFilteredNotFound`, `FilteredBlackList`
- `rules[]`: `filter_list_id` and `text`. ID 0 is the user's custom rules,
  other IDs map to `GET /control/filtering/status` → `filters[].id`/`name`.
- `answer[]`, `status`, `cached`, `upstream`

Matching: AdGuard's `time` and the capture timestamp were within 1 ms on the
same machine. In production the clocks of the Unraid host and the AdGuard
LXC differ, so match on client `10.0.1.10` plus name and type, within a time
window, nearest first.

A blocked query returned `0.0.0.0` with `reason: FilteredBlackList` and the
matching rule text.

## Design consequence

Variant A is the v1 privilege model. remora starts as root, opens the capture
socket, joins the Docker socket's group, drops to `PUID`/`PGID`, and then holds
no capabilities at all. It needs `NET_RAW`, `SETUID` and `SETGID` at start,
all three in Docker's default set.

# Host-network attribution spike (2026-12-18)

Run on the desktop: Docker 29.10.2, systemd cgroup driver, cgroup v2. A Go
program in a `--network host --cap-drop ALL --cap-add NET_RAW` container read
outgoing DNS with `AF_PACKET` and, for each query, asked the kernel for the
sending socket with a sock_diag request, reading `INET_DIAG_CGROUP_ID`.
Clients were host-network containers querying unique names against a local
test DNS server on a bridge. No wrong-container attributions in any run.

Correctly attributed queries, 2000 per client:

| Client | ~1 ms server | 25 µs server |
| --- | --- | --- |
| glibc `getent ahosts` | 100% | 99.0–99.3% |
| musl `getent ahosts` | 100% | 99.2–99.3% |
| Python asyncio `getaddrinfo`, 1000 concurrent | 100% | 90.9–96.2% |
| Go resolver, sequential | 99.8% | 98.1–99.2% |
| Go resolver, 16 concurrent | 99.4% | 42.8–78.5% |

All clients reached 100% against a 20 ms server. The ranges cover one or
four `PACKET_FANOUT_HASH` capture sockets; four helps under bursts.

- Misses: the client had already closed its socket by the time the packet
  was read. The lookup itself takes about 5 µs; the delay is the packet
  waiting in the capture queue.
- The lookup needs no capability: it works after dropping to uid 65534.
- UDP gotcha: `udp_dump_one` treats `idiag_src`/`idiag_sport` as the remote
  end. Ask with src = server:53 and dst = local address and port, and check
  the returned port, or a different socket bound to port 53 comes back.
- TCP: look up on the SYN. A client that closes first leaves a TIME_WAIT
  socket with no cgroup ID.
- Unconnected UDP sockets (musl) are still found.
- cgroup ID to path: the ID is the inode of the cgroup2 directory. remora's
  private cgroup namespace shows one directory, so 0 of 1200 resolved. A
  read-only mount of the host's `/sys/fs/cgroup`, or `--cgroupns host`,
  works. Paths look like `/system.slice/docker-<id>.scope` (systemd driver)
  or `/docker/<id>` (cgroupfs driver); match 64 hex characters.
- sock_diag destroy notifications need no capability but carry no cgroup ID,
  so they can't recover misses.
- Not tested: c-ares (used by Home Assistant's aiohttp), IPv6, capture on a
  physical NIC, cgroup v1 hosts.