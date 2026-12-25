# mDNS Observatory

Passive mDNS/DNS-SD observability for multi-VLAN networks: capture sensors per
VLAN ship parsed mDNS traffic to a central collector, which serves a live
dashboard of packet rates, talkers, the service catalog, unanswered queries,
and health alerts (chatty devices, non-255 TTL → reflected/proxied traffic).

Built for UniFi deployments with heavy mDNS device fleets (Sonos, Apple TV,
smart TVs, Josh.ai).

![dashboard](docs/img/dashboard.png)

## Architecture

```
┌─────────────┐  HTTP   ┌───────────────┐
│ sensor      │───────→ │ collector     │
│ (per VLAN)  │ JSON    │  SQLite + API │
│ AF_PACKET   │         │  :8053        │
└─────────────┘         └──────┬────────┘
                               └──→ dashboard (browser)
```

- **sensor** — raw-socket capture of UDP/5353, parses with dnslib, batches to
  the collector every 2s. Runs with `network_mode: host` so it sees all
  multicast on the host LAN. Docker on x86 Synology works as-is.
- **collector** — FastAPI + SQLite. Ingest, retention (72h default), service
  catalog state, alerting rules, dashboard UI on port 8053.

## Deploy on Synology (Container Manager / Docker)

**Zero-clone deploy** — grab `deploy/docker-compose.yml`, then:

1. Add a shared sensor token to `.env` next to the compose file (the file is made
   owner-only; an existing token is kept):
   `grep -qs '^SENSOR_TOKEN=.' .env || (umask 077; printf '\nSENSOR_TOKEN=%s\n' "$(openssl rand -hex 32)" >> .env; chmod 600 .env)`
2. If the GHCR packages are public, skip this. Otherwise, one-time:
   `docker login ghcr.io -u <github-user>` with a PAT (`read:packages` scope)
   so the NAS can pull the private images.
3. Find the interface carrying your primary VLAN: `ip link` on the NAS —
   commonly `eth0`, or `ovs_eth0` when bonded/Open vSwitch. Set it as
   `INTERFACE` in the compose file.
4. `docker compose up -d`
5. Open `http://<synology-ip>:8053`.

Images are built and published to GHCR automatically on every push to `main`
(`.github/workflows/build-images.yml`).

Compose pins images to an immutable commit-SHA tag by default. To upgrade, set
`IMAGE_TAG=<full commit sha from main>` (for example, in a `.env` next to the
compose file), then run `docker compose pull && docker compose up -d`; avoid
`:latest`, which tracks main without review.

**Dev/local build** — the root `docker-compose.yml` pulls published images by
default; uncomment the `build:` lines to build from source instead
(`docker compose up -d --build`). `deploy/docker-compose.yml` is an identical
standalone copy for hosts that never clone the repo.

The sensor only sees traffic on the VLAN(s) its interface is on. For the other
VLANs later, either create VLAN subinterfaces on the NAS (`eth0.20` etc.) and
run one sensor per interface, or move sensors to a mirror/monitor port on a
switch configured as a trunk.

### On UniFi itself

UDM Pro/Max runs UniFi OS with Docker available — a sensor can run directly on
the gateway, where every VLAN bridge (`br0`, `br20`, …) is visible:

```
SENSOR_TOKEN=<same-token-as-collector> INTERFACE=br20 COLLECTOR_URL=http://<collector>:8053 docker run --net=host ...
```
With `SENSOR_TOKEN` set, the collector URL must use `https://` unless it is a
loopback address.

## What the dashboard shows

- **Rates** — mDNS packets/sec now and trend (queries vs responses/min).
- **Top talkers** — devices generating the most mDNS traffic, annotated with
  UniFi client names/AP when enrichment is on. Devices sending with IP
  TTL ≠ 255 are flagged — routed/re-originated rather than native multicast.
- **Service catalog** — every advertised instance (`_airplay._tcp`, `_sonos._tcp`,
  …) with host, port, addresses, VLAN, last-seen. Rows show **stale** when a
  record ages past its TTL (device vanished) and **goodbye** when it left
  gracefully — the "shut off politely vs. crashed" distinction.
- **Top queried names** — what devices are looking for; "unknown" marks queries
  no service answers (classic discovery-failure symptom).
- **Multicast groups** — live estimate of who belongs to 224.0.0.251,
  239.255.255.250 and other groups, per VLAN — from IGMP/MLD reports.
- **Joins / leaves** — IGMP+MLD membership feed (join, leave, query).
- **UPnP / SSDP devices** — per-USN catalog: every service type each device
  advertises, description URL, server string, Sonos `X-RINCON` household IDs,
  and whether it sent `ssdp:byebye`.
- **SSDP activity** — M-SEARCH, NOTIFY, and response feed — "did the
  controller's search get answered?"
- **Goodbyes** — graceful departures: mDNS TTL=0 records and `ssdp:byebye`.
- **Alerts** — chatty devices (>5 pps), name conflicts (two devices claiming
  one instance, with each claimant's IP/MAC/VLAN), reflector loops (proxy
  echoing onto the origin VLAN), proxied/re-originated traffic summaries,
  unanswered query storms, and TTL anomalies with native-vs-reflected
  correlation.
- **Activity** — live packet feed.
- **UniFi status pill** — header shows enrichment health: client count and
  poll age, or the concrete error when it can't reach the controller.

## Local demo (no real LAN needed)

```
pip install dnslib
export SENSOR_TOKEN="$(openssl rand -hex 32)"
DASHBOARD_TOKEN=dev DB_PATH=/tmp/mdns.db SENSOR_TOKEN="$SENSOR_TOKEN" python3 collector/app.py &
SENSOR_TOKEN="$SENSOR_TOKEN" INTERFACE=eth0 COLLECTOR_URL=http://127.0.0.1:8053 python3 sensor/sensor.py &
python3 tools/simulator.py --rate 3 # synthetic Sonos/ATV/Josh traffic
# open http://localhost:8053 and enter the token "dev" in the prompt
```

For an intentionally unauthenticated local demo, use `DASHBOARD_AUTH=off`
instead of `DASHBOARD_TOKEN=dev`.

## Security notes

- **Sensor transport** — a sensor refuses to send `SENSOR_TOKEN` over plain
  HTTP to a non-loopback collector. HTTPS is supported, with an optional
  `COLLECTOR_CA_BUNDLE` for the proxy's CA. The dashboard itself remains plain
  HTTP unless you put it behind a TLS reverse proxy.
- **Dashboard/API reads require auth by default** — `/api/*` reads are refused
  with 401 until `DASHBOARD_TOKEN` is set. `DASHBOARD_AUTH=off` explicitly opts
  out. `/`, `/static`, and `/healthz` stay open; sensor ingest paths keep their
  own `SENSOR_TOKEN` gate.
- **Host-header allowlist** — `ALLOWED_HOSTS` defaults to `localhost`; IP-literal
  hosts are always allowed. This blocks DNS rebinding; add your NAS hostname if
  you browse by name.
- **Ingest requires authentication** — set the same `SENSOR_TOKEN` on the
  collector and sensors. Unset returns 503, a mismatched `X-Sensor-Token`
  returns 401, and non-JSON content types return 415 (blocking cross-site
  `text/plain` POSTs) on `/api/events` and `/api/heartbeat`.
- **Sensor privileges** — runs as non-root uid 1000 and needs
  `network_mode: host` to sniff. `NET_RAW` is granted via a file capability on
  the Python interpreter; all other capabilities are dropped. Its root
  filesystem is read-only.
- **Collector runs non-root** inside its container (uid 1000).

## Remote sensors over TLS

Put a TLS reverse proxy on the collector host and bind collector port 8053 to
loopback so it is not published directly on the LAN. Set
`COLLECTOR_BIND_IP=127.0.0.1` in the shell or `.env` before starting Compose.
The local sensor can still reach the collector at `127.0.0.1`; if you bind to
one LAN IP instead, the local sensor's URL must use that IP.

> **Loopback publish caveat:** Docker Engine versions before 28.0 (as shipped
> with older Synology Container Manager versions) can allow hosts on the same
> LAN segment to reach ports published on `127.0.0.1`. Check the Engine version
> with `docker version`. On those versions, also block TCP 8053 from the LAN in
> the NAS firewall (Synology: Control Panel → Security → Firewall), or run the
> TLS proxy as a Compose service on the collector's network and remove the
> collector's `ports:` mapping entirely.

For Caddy, an internal CA is convenient for a private collector hostname:

```caddyfile
collector.lan {
    tls internal
    reverse_proxy 127.0.0.1:8053
}
```

Export Caddy's root CA from its data directory at
`pki/authorities/local/root.crt` and provide it to each remote sensor.

An nginx alternative:

```nginx
server {
    listen 443 ssl;
    ssl_certificate /etc/nginx/certs/collector.crt;
    ssl_certificate_key /etc/nginx/certs/collector.key;

    location / {
        proxy_pass http://127.0.0.1:8053;
    }
}
```

Configure remote sensors with `COLLECTOR_URL=https://collector.lan`,
`SENSOR_TOKEN` matching the collector, and `COLLECTOR_CA_BUNDLE` pointing to
the mounted CA file. Because the sensor container has a read-only root
filesystem, mount the CA read-only, for example:
`./collector-ca.crt:/certs/ca.crt:ro`, and set
`COLLECTOR_CA_BUNDLE=/certs/ca.crt`.

## What it captures

- **mDNS** (UDP 5353, IPv4+IPv6): queries, responses, service announcements
- **IGMP/MLD** (IP proto 2 / ICMPv6): membership reports, leaves, and queries —
  the "who joined/left a multicast group" feed, including v2/v3 group records
- **SSDP/UPnP** (UDP 1900 multicast + unicast, plus Sonos broadcast 1900/6969):
  M-SEARCH, NOTIFY alive/byebye, and unicast responses — device catalog keyed
  by USN, with Sonos `X-RINCON` household IDs
- **Goodbyes**: mDNS TTL=0 records and `ssdp:byebye` — graceful departures vs.
  devices that vanish silently (shown stale after their records age out)

## Config

| Var | Component | Default | Purpose |
|---|---|---|---|
| `COLLECTOR_URL` | sensor | — | where to POST events |
| `COLLECTOR_CA_BUNDLE` | sensor | unset | CA bundle used to verify the collector's TLS certificate |
| `COLLECTOR_BIND_IP` | compose | unset (all interfaces) | host IP to publish collector port 8053 on |
| `INTERFACE` | sensor | — | interface to sniff |
| `SENSOR_ID` | sensor | hostname | label in dashboard |
| `SENSOR_TOKEN` | both | required | shared secret for ingest auth (`X-Sensor-Token` header) |
| `DASHBOARD_TOKEN` | collector | unset | shared secret for dashboard/API reads; unset means reads are refused |
| `DASHBOARD_AUTH` | collector | on | set to `off` to explicitly allow unauthenticated dashboard/API reads |
| `ALLOWED_HOSTS` | collector | localhost | comma-separated dashboard hostnames; IP-literal hosts always work |
| `BIND_HOST` | collector | 0.0.0.0 | interface address for the collector listener |
| `BATCH_SECONDS` / `BATCH_MAX` | sensor | 2 / 500 | flush tuning |
| `CHATTY_PPS` | collector | 5 | pps threshold for chatty alert |
| `RETENTION_HOURS` | collector | 72 | packet/question/answer retention |
| `DB_PATH` | collector | /data/mdns.db | SQLite location |
| `UNIFI_HOST` | collector | – | e.g. `https://192.168.1.1` — enables UniFi enrichment |
| `UNIFI_API_KEY` | collector | – | Integrations-page API key → Integration API (recent firmware) |
| `UNIFI_USER` / `UNIFI_PASS` | collector | – | local account login → classic API (any firmware) |
| `UNIFI_SITE` | collector | default | controller site name |
| `UNIFI_POLL_SECONDS` | collector | 60 | how often to refresh the client list |

UniFi enrichment is optional. With credentials set, the collector polls the
controller and labels talkers, group members, UPnP devices and goodbyes with
each client's UniFi name and AP/switch — and a status pill in the dashboard
header shows whether the poll is working. Two auth modes, tried in order:

- `UNIFI_API_KEY` — keys from Settings → Control Plane → Integrations. These
  authenticate the official Integration API
  (`/proxy/network/integration/v1/`); the same key is also tried against the
  classic `stat/sta` endpoint. Needs recent UniFi OS/Network app.
- `UNIFI_USER` / `UNIFI_PASS` — a local (non-MFA) controller account logs in
  and the classic API is used. Works on every firmware; a "View only" local
  admin is enough.

Without credentials everything still works, just unlabeled.

## Testing

`tests/` has parser unit tests (`python -m pytest tests/`).
`docs/TESTING.md` is a full verification plan — lab checks plus real-network
procedures for Sonos/IoT discovery problems (missing speakers, unanswered
M-SEARCHes, graceful-vs-crash departures, IGMP membership flaps).

## API

`/api/summary` · `/api/timeseries` · `/api/talkers` · `/api/services` ·
`/api/questions` · `/api/activity` · `/api/igmp` · `/api/memberships` ·
`/api/ssdp` · `/api/upnp` · `/api/goodbyes` · `/api/alerts` ·
`/api/reflectors` · `/api/unifi` · `POST /api/events` (sensor ingest)

## Project layout

```
sensor/sensor.py            AF_PACKET capture + parsers (mDNS/IGMP/MLD/SSDP)
collector/app.py            FastAPI + SQLite: ingest, retention, API, alerts
collector/unifi.py          UniFi controller enrichment client
collector/static/index.html dashboard (no build step, no CDN)
tools/simulator.py          synthetic traffic generator for demos/tests
tests/                      parser unit tests
deploy/docker-compose.yml   standalone pull-only deploy file
```

## Roadmap hooks

- Propagation matrix: correlate service announcements across VLAN sensors to
  verify the UniFi mDNS proxy reflects each service (the same-VLAN
  reflector_loop case already alerts).
- UniFi per-port multicast counters to spot flooding vs. IGMP-snooping
  confinement (enrichment already pulls client names/AP/port).
- Query↔response correlation: "device X asked for Y and never saw an answer."
