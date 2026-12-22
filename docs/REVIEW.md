# Security & reliability review — 2026-12

Scope: full source review of collector (`app.py`, `unifi.py`), sensor (`sensor.py`),
dashboard (`static/index.html`), deploy files, and CI, at commit `675c1fe`.
Threat model: self-hosted LAN observability tool; the dashboard is unauthenticated
by design on a trusted LAN (README states this). Severity is relative to that model.

## Verified strengths

- All SQL is parameterized; no injection found in any endpoint.
- Auth secrets compared in constant time — originally `hmac.compare_digest`, hardened to `_secret_eq` (UTF-8 byte compare) during re-review so a non-ASCII credential fails closed with a clean 401 instead of a 500.
- Collector image runs non-root (uid 1000); CI permissions scoped to
  `contents: read` + `packages: write`; dependency pins are exact (`==`).
- Dashboard escapes HTML entities via `esc()` on every interpolated field
  (one URL-scheme hole remains — S1).
- No secrets in the repo or git history (scanned).
- Sensor drops gracefully on parse errors from dnslib; IGMP/SSDP parsers have
  length guards (one gap remains — R3).

## Findings

### Security

| id | sev | finding | fix |
|----|-----|---------|-----|
| S1 | Medium | **Stored XSS via SSDP LOCATION.** `index.html` renders `<a href="${esc(d.location)}">`; `esc()` escapes quotes but not URL schemes, and `location` comes from attacker-controllable SSDP headers. A `javascript:`/`data:` URL executes on click in the dashboard origin. | Scheme allowlist (http/https only); anything else renders as plain text. |
| S2 | Medium | **Unbounded, unvalidated ingest.** `POST /api/events` has no body-size limit and no batch cap; one malformed event (`g["group"]`, `q["name"]`, `a["ttl"]` KeyErrors) rolls back the *whole batch* (500) and the sensor then drops it entirely — a data-loss amplifier. A giant body can stall the single write lock. | Body-size cap, batch-size cap, per-event error tolerance (skip bad event, count errors), `sensor_id`/`interface` length caps. |
| S3 | Low | **Client-controlled timestamps.** `ts` comes from the sensor unvalidated; a future `ts` makes rows immortal (retention never prunes them) and skews charts. | Clamp future timestamps to `now + skew` at ingest; count clamps. |
| S4 | Medium | **UniFi TLS verification unconditionally off.** `unifi.py::_ssl_ctx()` sets `CERT_NONE` + `check_hostname=False` for *all* controller traffic, including the login POST that carries `UNIFI_USER`/`UNIFI_PASS` — a MITM can harvest controller credentials. Documented tradeoff (self-signed UDM certs), but credentials make it worse than "read-only telemetry". | Opt-in verification: `UNIFI_VERIFY=true` + `UNIFI_CA_BUNDLE=/path/ca.pem`; loud startup warning while unverified. Default unchanged (self-signed UDM keeps working). |
| S5 | Low (documented tradeoff) | **No auth on dashboard/API.** `SENSOR_TOKEN` guards ingest only; anyone on the LAN can read all telemetry and the dashboard. README documents LAN-only trust. | Optional `DASHBOARD_TOKEN` (off by default, backward compatible): gates `/api/*` except `/healthz`, static assets, and the sensor ingest paths (`/api/events`, `/api/heartbeat`). The dashboard reads the credential from the URL query once, keeps it in `sessionStorage`, and forwards it as an `X-Dashboard-Token` header (keeps it out of access logs). Compare hardened to `_secret_eq` on re-review. |
| S6 | Low | **Sensor container runs as root.** Needs `NET_RAW` for AF_PACKET, but nothing else needs root. | `cap_drop: [ALL]` + `cap_add: [NET_RAW]` + `no-new-privileges` in compose. |
| S7 | Low | **Compose lacks hardening/healthchecks.** No `cap_drop`, `no-new-privileges`, `read_only`, or healthchecks; images pinned to `:latest` only (CI also pushes SHA tags). | Add hardening + healthchecks to both compose files; document SHA-tag pinning. |
| S8 | Info | CI actions pinned to major tags (`@v4`), not SHAs. | Note only; SHA pinning is a maintainer call. |
| S9 | Info | Ingest errors return `str(e)` to the caller (internal detail leak). Acceptable on a LAN; now also logged server-side. | Log server-side; keep response shape. |
| S10 | Medium | **Known-vulnerable pinned dependencies.** `pip-audit` on the pinned requirements: `requests==2.32.3` (PYSEC-2026-1872, -2275) and transitive `starlette==0.41.3` via `fastapi==0.115.6` (8 PYSECs: -161, -1941, -1942, -2280, -2281, -248, -249). | Bump pins: `requests==2.34.2`, `fastapi==0.168.3` (pulls starlette ≥1.x); re-audit clean. |

### Reliability

| id | sev | finding | fix |
|----|-----|---------|-----|
| R1 | High | **Sensor drops batches on any flush failure** (`sensor.py` flush loop prints "N events dropped" and discards). One bad event → collector 500 → whole batch lost forever. | Requeue failed batches (bounded deque, drop-oldest); treat 401 as permanent (drop + loud log), transient errors as retry. |
| R2 | High | **Sensor queue is unbounded** (`_queue = []`). Collector down for hours → unbounded memory growth on the NAS. | `deque(maxlen=N)`, count drops. |
| R3 | High | **Sensor capture loop can crash.** `parse_packet` is unguarded in the main loop; a truncated IPv4 frame reaches `socket.inet_ntoa` with a short slice (the length check happens *after*), raising and killing the loop → container restart → data loss. | try/except per packet with a parse-error counter. |
| R4 | Medium | **No final flush on shutdown.** SIGTERM exits with up to `BATCH_MAX` queued events lost. | Flush remaining queue on SIGINT/SIGTERM (bounded wait). |
| R5 | High | **Housekeeping is ingest-coupled and incomplete — the "month of data" problem.** The retention sweep (app.py:275) runs *only inside the ingest path* and covers only the 6 event tables. `services`, `hosts`, `upnp_devices` are **never** pruned (every device ever seen persists forever), pruning stops entirely when sensors stop, and there is no `VACUUM` — the SQLite file grows to its high-water mark and never shrinks. | Background housekeeping thread (startup + hourly): prune event tables by `ts`, catalog tables by `last_seen` (`CATALOG_RETENTION_HOURS`, default 7d), WAL checkpoint every cycle, `VACUUM` when the file exceeds `VACUUM_AFTER_MB`. Indexes on `services/hosts/upnp_devices(last_seen)` to keep pruning cheap. Expose state via `/api/status` + dashboard. |
| R6 | Low | No `busy_timeout` on SQLite connections — ingest writer vs. housekeeping writer can hit `database is locked`. | `PRAGMA busy_timeout` on all connections. |
| R7 | Low | `db()` calls `os.makedirs(os.path.dirname(DB_PATH))` — crashes with `FileNotFoundError` when `DB_PATH` has no directory component (e.g. `mdns.db`). | Guard empty dirname. |
| R8 | Medium | **`/api/activity` correlated subqueries are broken and slow.** `LIMIT 3` inside `GROUP_CONCAT(...)` limits the aggregate's *output rows* (always 1) — a no-op; it concatenates every matching row. And `abs(q.ts - p.ts) < 0.01` cannot use an index → per-row scan. | Rewrite as inner subquery with `ts BETWEEN p.ts-0.01 AND p.ts+0.01 LIMIT 3`; add `(src_ip, ts)` indexes on `questions`/`answers`. |
| R9 | Low | `/api/memberships` scans the full `igmp_events` table every 5s poll (bounded by retention, but wasteful). | Add a `hours` window param (default 24). |
| R10 | Low | `/api/summary` does a full `packets` scan `GROUP BY sensor_id` every 5s poll. | Maintain a `sensors` registry table on ingest; summary reads it directly. |

### Observability

| id | finding | fix |
|----|---------|-----|
| O1 | No `/healthz`; no Docker `HEALTHCHECK` or compose healthcheck. | `/healthz` endpoint + image/compose healthchecks. |
| O2 | **No sensor liveness.** Collector cannot distinguish "sensor idle" from "sensor dead"; the only signal is stale `last_seen` from a full table scan. | Sensor sends a heartbeat every 30s (even when idle, carrying queue depth + drop counters); collector keeps a `sensors` registry (first/last seen, heartbeat, events, drops); dashboard health strip with per-sensor online/warn/offline dots. |
| O3 | No system status visibility (DB size, retention config, last housekeeping run, ingest error counts). | `/api/status` + header system pill. |
| O4 | No server-side logging at all (print-only sensor; ingest errors returned to caller but never logged). | `logging` with levels; log ingest errors, housekeeping results, sensor state changes. |
| O5 | Sensor reports nothing about itself (drops/queue invisible). | Heartbeat carries `queued`/`dropped`/`errors`; dashboard shows them. |
| O6 | Deprecated `@app.on_event("startup")`. | Migrate to lifespan context manager; housekeeping thread stops cleanly on shutdown. |

### UI / usability ("as much useful info as possible without overloading")

| id | finding | fix |
|----|---------|-----|
| U1 | Flat wall of 11 equally-weighted cards; everything competes. | Progressive disclosure: Traffic + Alerts always visible; Service catalog always visible with filter; Multicast, SSDP/UPnP, and Queries/raw-activity collapse into `<details>` sections (state persisted). |
| U2 | No sensor-health or system-health visibility. | Header strip: per-sensor status dots (online/warn/offline from heartbeats), DB size, retention config, last housekeeping run. |
| U3 | 13 API calls every 5s regardless of tab visibility. | Split polling: fast (5s) summary/timeseries/talkers/alerts/services/status; slow (15s) detail endpoints; all paused when the tab is hidden. |
| U4 | Service catalog shows every stale/gone service forever (opacity 45%) — the "month of data" in the UI. | Hide stale/gone by default with a count badge + toggle; text filter box. |
| U5 | S1 XSS (above). | Scheme allowlist on the UPnP location link. |

## Remediation plan (branch `fix/housekeeping-ui-security`)

1. **docs** — this review + plan.
2. **collector: housekeeping** — `collector/housekeeping.py` (prune events + catalogs, WAL checkpoint, VACUUM over threshold, background loop with stop event, startup sweep); wire into lifespan; new indexes (`services/hosts/upnp_devices.last_seen`, `questions/answers (src_ip, ts)`); `busy_timeout`; dirname guard. *(R5–R7, part of R10)*
3. **collector: observability** — `sensors` registry table upserted on ingest + heartbeat; `/healthz`; `/api/status` (db size, retention config, housekeeping state, ingest counters); sensor liveness in `/api/summary`; logging; lifespan migration. *(O1–O4, O6, R10)*
4. **collector: ingest hardening** — body-size + batch caps (413/400), per-event error tolerance, `ts` clamp, sensor_id/interface caps, server-side error logging, optional `DASHBOARD_TOKEN` gate. *(S2, S3, S5, S9)*
5. **collector: query fixes** — activity subquery rewrite + memberships window. *(R8, R9)*
6. **sensor: reliability** — bounded queue with drop counting, requeue-on-failure with 401 handling, per-packet parse guard, heartbeat with self-reported stats, graceful final flush, friendly missing-env errors. *(R1–R4, O5)*
7. **unifi: TLS** — `UNIFI_VERIFY` / `UNIFI_CA_BUNDLE` opt-in verification + startup warning. *(S4)*
8. **UI** — progressive-disclosure layout, header health strip, split/visibility-aware polling, catalog filter + hide-stale toggle, XSS scheme fix. *(U1–U5)*
9. **deploy** — collector `HEALTHCHECK`; compose healthchecks, `cap_drop`/`cap_add`/`no-new-privileges`/`read_only` for sensor, new env vars documented in both compose files. *(O1, S6, S7)*
10. **tests** — collector ingest tolerance/clamp/caps/token gate, housekeeping pruning, sensor queue/requeue/parse-guard; run full suite + live smoke test + browser UI check.
11. **docs** — README (new env vars, endpoints, hardening notes) + TESTING.md.

Then: re-review the branch with a usability focus (live smoke test + browser walkthrough).

## Out of scope (noted, not changed)

- CI action SHA pinning (maintainer call; S8).
- Dashboard authentication beyond the optional token (LAN trust model is a documented design choice).
- `:latest` image tag policy in compose (documented; SHA tags exist in CI).

## Remediation status — branch `fix/housekeeping-ui-security`

All findings are addressed on this branch except where noted below. Verification:
**24/24 tests pass** (`test_parsers.py`, `test_sensor_reliability.py`,
`test_unifi_tls.py`); `pip-audit` with full dependency resolution is **clean** for
both requirements files; a **live smoke test** against a seeded collector and a
**real-browser walkthrough** of the reworked dashboard passed.

Commits (oldest → newest): `fb36bf7` review · `b07034c` dependency bumps ·
`2364533` collector housekeeping + ingest hardening · `070a6bd` sensor reliability ·
`4772d67` security hardening · `8db54fb` dashboard rework · `fcc3f6f` re-review remediation (auth hardening, ingest exemption, housekeeping error surfacing, UI polish).

| id | status | where / note |
|----|--------|--------------|
| S1 | fixed | `8db54fb` `safeUrl()` http(s)-only allowlist; non-http(s) LOCATION renders as plain text. |
| S2 | fixed | `2364533` ingest body-size + batch caps (413/400), per-event tolerance, id/interface length caps. |
| S3 | fixed | `2364533` `_clamp_ts()` clamps future `ts` to now+300s. |
| S4 | fixed | `4772d67` TLS verification ON by default; `UNIFI_TLS_VERIFY` / `UNIFI_CA_BUNDLE` opt-out with a one-time warning; actionable errors; 7 TLS tests. |
| S5 | fixed | `2364533` opt-in `DASHBOARD_TOKEN` gates `/api/*`; `/healthz`, static, and the sensor ingest paths (`/api/events`, `/api/heartbeat`) are exempt so enabling it cannot break sensors (`fcc3f6f`). The dashboard reads the credential from the URL query into `sessionStorage` and forwards it as an `X-Dashboard-Token` header. Constant-time compare hardened to `_secret_eq` (UTF-8 bytes) in `fcc3f6f` — a non-ASCII credential now returns a clean 401 instead of a 500. |
| S6 | fixed | `4772d67` sensor image non-root (uid 1000); compose `cap_drop: ALL` + `cap_add: NET_RAW` + `no-new-privileges`. |
| S7 | fixed | `4772d67` compose healthcheck (`/healthz`), `cap_drop`, `no-new-privileges`; both compose files byte-identical. |
| S8 | deferred | CI action SHA pinning left to maintainers (see Out of scope). |
| S9 | fixed | `2364533` ingest errors logged server-side; 500 responses no longer leak `str(e)`. |
| S10 | fixed | `b07034c` `requests==2.34.2`, `fastapi==0.133.1`, `uvicorn==0.54.0`, `dnslib==0.9.26`. Full dep-resolved `pip-audit` clean — fastapi 0.133.1 resolves **starlette 1.9.0**, clearing the 8 starlette PYSECs from the original finding. The plan's `fastapi==0.168.3` target was superseded by `0.133.1`, the pin verified against the live app + test suite; both audit clean. |
| R1–R4 | fixed | `070a6bd` bounded deque queue (drop-oldest + counter), requeue-on-failure (4xx drop / 5xx+network retry, capped backoff), per-packet parse guard, graceful `drain_final` on shutdown, 30s heartbeat. 10 new tests. |
| R5 | fixed | `2364533` background housekeeping (startup + hourly): prunes event tables by `ts` and catalog tables (`services`/`hosts`/`upnp_devices`) by `last_seen` on the same `RETENTION_HOURS` window; gone services age out 1h after goodbye; `VACUUM` when freelist > 25% of pages; `last_seen` + composite indexes. (Plan's separate `CATALOG_RETENTION_HOURS` / `VACUUM_AFTER_MB` were simplified to one retention window + a freelist-ratio threshold.) |
| R6 | fixed | `2364533` `PRAGMA busy_timeout=5000` on every connection. |
| R7 | fixed | `2364533` `db()` guards an empty dirname. |
| R8 | fixed | `2364533` `/api/activity` rewritten with a window-function `row_number()` cap (3 per packet); `(src_ip, ts)` indexes added. |
| R9 | partial | igmp indexes added (`2364533`): `ts`, `group_addr`, composite `(src_ip, group_addr, vlan)` covering the memberships GROUP BY; memberships rides the 15 s slow poll and retention bounds the table. The plan's `hours` window param was **not** added, and `(src_mac, ts)` indexes live on `packets`/`answers`, not `igmp_events` — the original row overstated both. |
| R10 | fixed | `sensors` registry upserted on heartbeat (`2364533`) **and on every ingest batch** (re-review fix — a busy sensor no longer reads as offline); `/api/summary`'s unbounded `GROUP BY sensor_id` scan removed (dead payload); the registry is served by `/api/status`. |
| O1 | fixed | `2364533` `/healthz` (auth-exempt) + compose healthcheck. |
| O2 | fixed | `070a6bd`+`2364533` sensor heartbeat (30s) → `sensors` registry; dashboard health strip with per-sensor online/warn/offline dots. |
| O3 | fixed | `2364533` `/api/status` (db size, retention, housekeeping state, sensors, UniFi). |
| O4 | fixed | `070a6bd`+`2364533` `logging` throughout sensor + collector. |
| O5 | **partial** | Liveness is reported (heartbeat → health-strip dots). The sensor's drop / queue-depth / parse-error counters are logged locally but **not yet** shipped in the heartbeat or shown in the dashboard. See follow-up. |
| O6 | **deferred** | Housekeeping still starts via `@app.on_event("startup")` as a daemon thread (dies with the process), not a lifespan context manager. Functionally clean; Low/Info cosmetic. |
| U1–U5 | fixed | `8db54fb` progressive disclosure (Traffic / Alerts / Service catalog always visible; 5 collapsible sections, state persisted to localStorage); header health strip; fast 5s / slow 15s polling paused when the tab is hidden; catalog text filter + hide-stale/gone toggle + live count badge; `safeUrl()` scheme allowlist (= S1). |

### Re-review round (usability + robustness, `fcc3f6f`)

An independent re-review of the branch (fresh context) confirmed the fixes above
and surfaced further issues, all addressed in `fcc3f6f`:

| id | sev | finding | fix |
|----|-----|---------|-----|
| RR1 | High | The `DASHBOARD_TOKEN` gate 401'd sensor ingest (`/api/events`, `/api/heartbeat`), so enabling the dashboard credential silently broke every sensor — the sensor treats 4xx as "drop" and discards the batch. | Sensor ingest paths exempt from the dashboard middleware (`SENSOR_INGEST_PATHS`); ingest stays gated by the sensor credential only. Verified: ingest 200 with the dashboard credential set. |
| RR2 | High | A busy sensor reads as offline — heartbeats starve under ingest load and liveness came only from heartbeats. | The `sensors` registry is upserted on every ingest batch as well as on heartbeat. |
| RR3 | Med | Housekeeping failures were invisible and retried every cycle (silent growth + log spam). | Housekeeping error persisted into `/api/status` (`last_housekeeping.error`) and retries throttled. |
| RR4 | Low | Dead hot-path payloads: `/api/status` `tables` COUNT(*) loop and `/api/summary` unbounded `GROUP BY sensor_id`, both unused by the UI. | Removed; sensor liveness sourced solely from the registry. |
| RR5 | Low | `/api/reflectors` (suspected reflectors/proxies) implemented but never surfaced in the UI. | Wired into the Multicast section as a "Suspected reflectors / proxies" card. |
| RR6 | Low | A dashboard credential passed in the URL query was not forwarded on subsequent fetches, so a reload 401'd. | Credential read once from the URL query into `sessionStorage`, forwarded as an `X-Dashboard-Token` header (keeps it out of access logs). |
| RR7 | Low | A non-ASCII auth credential (operator env var or client header) 500'd every request instead of a clean 401 — `hmac.compare_digest` raises `TypeError` on non-ASCII `str` operands. | `_secret_eq()` constant-time UTF-8 byte compare at all four auth call sites; non-ASCII now 401s. Verified 401-not-500. |
| RR8 | Low | UI polish: catalog table overflowed on narrow screens; timestamp showed time only; slow-panel refresh failures were silent. | `overflow-x:auto` on cards; full date+time stamp; a "details stale" pill on slow-refresh failure. |

Verification: 24/24 unit tests plus a 17-check live smoke test (auth gate, ingest
exemption while the dashboard credential is set, reflectors aggregate, non-ASCII
credential 401-not-500) all pass.

### Per-host troubleshooting drill-down (post re-review)

mDNS troubleshooting almost always starts from a *device* — "why can't I see this
Chromecast?", "what is this IP flooding the VLAN?", "is this host the reflector?",
"who is announcing this name?", "did this device depart cleanly?" — but every panel
in the dashboard answers a different slice of that, so diagnosing one host meant
cross-referencing Talkers, Activity, IGMP, SSDP/UPnP, Goodbyes and Alerts by hand.
The data was all there (every event table carries `src_ip`/`src_mac`/`vlan`/`ts`
with `(src_ip, ts)`-leading indexes); it was just not exposed per host.

- **`GET /api/host?ip=|mac=&minutes=`** (`collector/app.py`) aggregates one device's
  whole footprint in one call: all-time profile (volume, queries/responses, avg TTL
  + `ttl_not_255` reflector signal, VLAN spread, first/last-seen bookends), the
  window's counters, top names queried/answered, IGMP/SSDP/goodbye activity, the
  last 25 packets, and any alerts whose detail mentions the host. `cond` is one of
  two fixed column literals (never user input) with bound values; MAC match is
  case-insensitive (`LOWER(src_mac)`) so either stored spelling resolves. UniFi
  enrichment is a free in-memory lookup.
- **Dashboard**: every IP/MAC identifier in Talkers, Activity, IGMP, Memberships,
  Reflectors, Service catalog, UPnP, SSDP and Goodbyes is now a clickable
  `.hostlink` that opens a modal drill-down fed by `/api/host`. One delegated click
  handler; the modal closes on ✕, backdrop click, or Escape. No new dependencies —
  still zero-build vanilla JS.
- **Tests**: `tests/test_host_endpoint.py` (7 contract tests) pins the endpoint —
  profile/counters, case-insensitive MAC lookup, empty-not-error for unknown IPs,
  TTL-anomaly alert surfacing, goodbye capture, and window limiting.

Verification: 31/31 unit tests pass; the drill-down was exercised end-to-end in a
real browser (click IP → modal with profile + top names + recent packets + related
alerts; click MAC → resolves; Escape/✕/backdrop close).

### Auth-failure UX + UI truthfulness fixes (usability re-review)

The usability re-review's one blocker, confirmed in source and fixed in
`collector/static/index.html`:

- **False "healthy" on auth failure (blocker).** `j()` returned `r.json()` without
  checking `r.ok`, so a 401 from the dashboard-token middleware (`{ok:false}`)
  parsed as data: the alerts panel showed its green "no alerts — network looks
  healthy" state while storage/stats read `undefined` — a dashboard that silently
  lied about an unauthorized collector. `j()` now throws on `!r.ok` (attaching
  `err.status`); one `onFetchError()` handler catches 401s from the fast/slow
  refreshes and the host modal, shows an in-page auth banner (token prompt →
  `sessionStorage`), and sets the health pills to `● unauthorized` / `● no data`
  instead of green. Verified end-to-end in a real browser: no token → banner +
  "unauthorized", no false "healthy"; token entered → data loads, banner clears.
- **Token no longer lingers in the URL.** The `?token=*** bootstrap now strips it
  from the address bar (`history.replaceState`) right after capturing it into
  `sessionStorage`, so it does not persist in browser history; the token travels
  as the `X-Dashboard-Token` header, not a query param.
- **Smaller truthfulness fixes:** IGMP `query` no longer renders as a green "join"
  pill (it is an `info` pill — a query is not a membership action); the reflector
  card is retitled "Chatty multicast sources" (its ≥3-names-in-10m net is broader
  than the reflector *alert* heuristic, so the old heading overclaimed a diagnosis
  the data doesn't support; a tooltip explains when chatty ≠ reflector); `ago()`
  clamps clock-skewed future timestamps to "just now" instead of negative ages.

### Follow-ups (not blocking)

- **O5** — ship the sensor's `queued` / `dropped` / `parse_errors` counters in the
  heartbeat, store them on the `sensors` table (guarded `ALTER TABLE` for existing
  DBs), and surface them as a health-strip tooltip. Turns the liveness dot into a
  liveness + health indicator.
- **O6** — migrate startup to a lifespan context manager if the `on_event`
  deprecation warning ever matters; the daemon thread already dies cleanly with
  the process.
- **Docker runtime** — non-root sensor + `NET_RAW` capture and the collector
  healthcheck could not be validated on this host (no Docker daemon); validate on
  the target Synology host before relying on them in production.