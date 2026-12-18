# Spike results (2026-12-17)

Run on the desktop: Docker 29.10.2, AdGuard Home v1.0.2 in a throwaway
container. Test clients were Alpine containers on three user-defined bridge
networks with `--dns 172.17.0.1`, where AdGuard's port 53 was published. So
their queries went through Docker's embedded resolver and NAT before reaching
AdGuard, as on Unraid. Everything was removed afterwards.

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
