# remora

remora shows which Docker container made each DNS query.

AdGuard Home, Pi-hole and your router see every container on a Docker host as
the host's own IP, because Docker NATs container traffic on the way out.
remora runs on the Docker host, watches DNS on the Docker bridges before NAT
rewrites the source address, and labels each query with the container that
sent it. If you run AdGuard Home, remora also reads its query log, so you can
see which filter rule blocked each query.

It sits outside the DNS path and adds no iptables rules or routes. If remora
stops, DNS keeps working. It needs one Docker daemon setting, described under
Install.

## How it works

- One packet socket in the host's network namespace sees every Docker bridge,
  including bridges created later. A kernel filter passes only port 53.
- A query counts when the host receives it on a bridge interface, where its
  source is still the container's address. The Docker API maps that address
  to a container at the moment of the query, so a reused IP never relabels
  old queries.
- AdGuard Home's query log is polled and each entry from this host is matched
  to a captured query by name, type and time. The clock offset between the two
  machines is learned from matches.
- AdGuard entries from this host that match no captured query are labelled
  `unraid-host`: the host OS itself, or containers using `network_mode: host`.
- Queries are stored in SQLite in `/data` and pruned after 30 days.

## Install

### First: give Docker an explicit DNS server

Set Docker's default DNS server to your resolver, then restart Docker:

```json
{ "dns": ["192.168.1.2"] }
```

in `/etc/docker/daemon.json`, or the equivalent `--dns 192.168.1.2` dockerd
flag. Without it remora sees no queries from containers on user-defined
networks.

Why: Docker's embedded resolver (`127.0.0.11`) forwards a container's queries
in one of two ways. When the upstream server is inherited from the host's
`/etc/resolv.conf`, `docker exec <container> cat /etc/resolv.conf` shows
`ExtServers: [host(192.168.1.2)]`, and dockerd sends the query from the
host's own network namespace. It never crosses a Docker bridge, so remora
can't see which container asked. When the server comes from `daemon.json`
(or a container's own `dns:` setting) it shows as `ExtServers:
[192.168.1.2]`, and dockerd sends the query from inside the container's
namespace, across the bridge, where remora sees the container's address.
After restarting Docker, check a container's `/etc/resolv.conf`: it should
show `ExtServers: [192.168.1.2]`.

On Unraid the root filesystem lives in RAM, so an edit to
`/etc/docker/daemon.json` is lost at reboot unless something re-applies it.

Networks created with `internal: true` are unaffected: Docker won't resolve
outside names for them in either setup.

### The container

See [`deploy/compose.yaml`](deploy/compose.yaml). The parts that matter:

```yaml
network_mode: host
cap_drop: [ALL]
cap_add: [NET_RAW, SETUID, SETGID, CHOWN]
security_opt: [no-new-privileges:true]
```

remora starts as root only to open its capture socket and chown `/data`. It
then switches to `PUID`/`PGID` and holds no capabilities. Don't set `user:`
on the service; remora refuses to start without root.

For AdGuard Home, create a separate user for remora. AdGuard has no read-only
accounts, so that user can change AdGuard's settings, though remora only
reads the query log and filter list names.

The UI listens on port 8053 on every host interface. To put it behind
Traefik, use [`deploy/traefik-remora.yml`](deploy/traefik-remora.yml): labels
don't route the usual way for a host-network container.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `PUID`, `PGID` | `99`, `100` | User and group remora runs as after startup. |
| `TZ` | UTC | Time zone for the UI and logs. |
| `REMORA_LISTEN` | `:8053` | Web UI address. |
| `REMORA_AUTH` | `login` | `none` turns the login off, for use behind forward auth. |
| `REMORA_USERNAME` | `admin` | Login username. |
| `REMORA_PASSWORD` / `REMORA_PASSWORD_FILE` | | Login password. Required while `REMORA_AUTH=login`. |
| `REMORA_DATA_DIR` | `/data` | Where `remora.db` lives. |
| `REMORA_RETENTION_DAYS` | `30` | Queries older than this are deleted. |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker API. A socket proxy needs CONTAINERS, NETWORKS and EVENTS. |
| `REMORA_ADGUARD_URL` | | AdGuard Home web UI address including its port, e.g. `http://192.168.1.2:3000`. Leave unset to skip AdGuard. |
| `REMORA_ADGUARD_USERNAME` / `REMORA_ADGUARD_PASSWORD` (`_FILE`) | | AdGuard Home login. |
| `REMORA_ADGUARD_POLL` | `10s` | How often to read AdGuard's query log. |
| `REMORA_HOST_IPS` | auto | Addresses AdGuard sees for this host, comma separated. Auto-detect uses every non-Docker interface address. |
| `REMORA_MATCH_WINDOW` | `2s` | Largest time difference for matching a query to an AdGuard entry, after clock offset. |

## Reading the query log

The Result column shows `allowed`, `blocked`, the DNS error code (for example
`NXDOMAIN` or `SERVFAIL`), or `no answer` when nothing came back within 5
seconds. Blocked wins: a query AdGuard blocks with NXDOMAIN shows as blocked.
Hover the result to see AdGuard's reason in plain words.

Under the result, when AdGuard is configured:

- **waiting for AdGuard**: remora captured the query but hasn't found it in
  AdGuard's log yet. It reads the log every `REMORA_ADGUARD_POLL` and keeps
  looking for about 45 seconds with the default settings.
- **not in AdGuard**: remora stopped looking and never found it. Usually the
  query went to a different server.
- **AdGuard only**: in AdGuard's log from this host, but not captured on a
  bridge (the host itself or a host-network container).
- **sent to 1.1.1.1**: the query went to a server other than the one in
  `REMORA_ADGUARD_URL`.

## What remora can't see

- **Containers behind a VPN container** (for example `network_mode: service:gluetun`).
  gluetun resolves DNS itself through the tunnel, so those queries never reach
  a Docker bridge or AdGuard.
- **Lookups Docker answers itself.** Container-to-container names are answered
  by Docker's embedded resolver and never leave the container.
- **DNS over HTTPS or TLS** from an app straight to an outside resolver.
- **DNS over TCP split across packets.** Single-segment TCP messages are
  captured; reassembly is not implemented.

## API

`GET /api/queries` returns the query log as JSON, newest first. Parameters:

| Parameter | Values |
| --- | --- |
| `container` | a label, as shown in the Container column |
| `domain` | substring of the name |
| `status` | `allowed`, `blocked`, `errored`, `nxdomain`, `servfail`, `refused`, `noanswer` |
| `adguard` | `matched`, `waiting`, `missing`, `only` |
| `range` | `1h`, `24h` (default), `7d`, `30d` |
| `before` | a record ID, for paging |
| `limit` | up to 1000 |

Each record has `adguard_matched` (true when AdGuard's log has the query),
`adguard_status` (`matched`, `waiting`, `not_in_adguard` or `adguard_only`;
absent without AdGuard), AdGuard's raw `adguard_reason` and
`adguard_reason_text` in plain words.

`GET /healthz` needs no login.

## Development

```sh
go test ./...
docker build -t remora .
```

Tested against Docker 29 and AdGuard Home v1.0.2. Design notes are in
[`docs/`](docs).
