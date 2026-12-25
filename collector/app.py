#!/usr/bin/env python3
"""mDNS Observatory collector + dashboard API.

Receives batched events from sensors, stores them in SQLite, and serves
a dashboard plus JSON API.
"""

import hmac
import ipaddress
import json
import logging
import math
import os
import re
import sqlite3
import threading
import time
from contextlib import closing
from typing import Optional

import sonos
import unifi
from fastapi import FastAPI, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

DB_PATH = os.environ.get("DB_PATH", "/data/mdns.db")
CHATTY_PPS = float(os.environ.get("CHATTY_PPS", "5"))  # src sustaining >this pps over a minute is "chatty"
RETENTION_HOURS = int(os.environ.get("RETENTION_HOURS", "72"))
# Housekeeping: how often the background sweep prunes old rows (seconds).
HOUSEKEEPING_SECONDS = float(os.environ.get("HOUSEKEEPING_SECONDS", "3600"))
# Ingest guards: reject oversized batches, and clamp future-dated timestamps
# so a skewed sensor clock can't create rows retention could never age out.
MAX_INGEST_BYTES = int(os.environ.get("MAX_INGEST_BYTES", str(8 * 1024 * 1024)))
MAX_INGEST_EVENTS = int(os.environ.get("MAX_INGEST_EVENTS", "5000"))
MAX_EVENT_RECORDS = int(os.environ.get("MAX_EVENT_RECORDS", "1000"))
TS_MAX_SKEW_SECONDS = float(os.environ.get("TS_MAX_SKEW_SECONDS", "300"))
DEFAULT_RECORD_TTL = 4500
# Required shared secret: sensors must send it as X-Sensor-Token.
SENSOR_TOKEN = os.environ.get("SENSOR_TOKEN", "")
_SRV_RDATA = re.compile(r"(.*):(\d{1,5})(?: \(pri=\d+,w=\d+\))?", re.S)
# Dashboard/API reads fail closed unless DASHBOARD_TOKEN is set or
# DASHBOARD_AUTH=off explicitly opts out; the static dashboard stays open.
DASHBOARD_TOKEN = os.environ.get("DASHBOARD_TOKEN", "")
DASHBOARD_AUTH_DISABLED = os.environ.get("DASHBOARD_AUTH", "on").strip().lower() in (
    "off", "false", "0", "no", "disabled"
)
ALLOWED_HOSTS = [
    host.strip() for host in os.environ.get("ALLOWED_HOSTS", "localhost").split(",")
    if host.strip()
]


def _secret_eq(a: str, b: str) -> bool:
    """Constant-time secret compare that tolerates non-ASCII input.

    hmac.compare_digest raises TypeError on non-ASCII str operands, so a
    non-ASCII token (operator-set env var, or a client header/query value)
    would 500 the request instead of returning a clean 401. Comparing UTF-8
    bytes stays constant-time and fails closed on mismatch; surrogatepass
    absorbs lone surrogates from odd encodings without raising.
    """
    return hmac.compare_digest(
        a.encode("utf-8", "surrogatepass"), b.encode("utf-8", "surrogatepass")
    )


def _sensor_ingest_guard(request: Request):
    if not SENSOR_TOKEN:
        return JSONResponse(
            {"ok": False, "error": "SENSOR_TOKEN not configured on collector"},
            status_code=503,
        )
    if not _secret_eq(request.headers.get("x-sensor-token", ""), SENSOR_TOKEN):
        return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401)
    media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media_type != "application/json":
        return JSONResponse(
            {"ok": False, "error": "Content-Type must be application/json"},
            status_code=415,
        )
    return None


def _sensor_stats(body: dict) -> Optional[dict]:
    """Sensor-side capture counters (dropped / parse_errors / sent) carried on
    an ingest or heartbeat body. Returns None when the sensor didn't report
    stats (older sensor build) so the stored values are left untouched;
    otherwise a dict with each key set to an int or None."""
    stats = body.get("stats")
    if not isinstance(stats, dict):
        return None

    def _int(key):
        v = stats.get(key)
        if v is None:
            return None
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    return {"dropped": _int("dropped"), "parse_errors": _int("parse_errors"),
            "sent": _int("sent")}


log = logging.getLogger("mdns.collector")
if not DASHBOARD_TOKEN:
    if DASHBOARD_AUTH_DISABLED:
        log.warning(
            "dashboard auth disabled via DASHBOARD_AUTH=off — /api/* readable by anyone who can reach the collector"
        )
    else:
        log.warning(
            "DASHBOARD_TOKEN not set — /api/* reads refused; set DASHBOARD_TOKEN or DASHBOARD_AUTH=off"
        )
app = FastAPI(title="mDNS Observatory")
_local = threading.local()
# RLock: the housekeeping sweep is re-entered from the ingest path (same thread).
_write_lock = threading.RLock()
_START_TIME = time.time()

# Tables pruned by ts (event streams) vs last_seen (catalog rows folded from
# events — without pruning they grow for as long as the process runs).
EVENT_TABLES = ("packets", "questions", "answers", "igmp_events", "ssdp_events", "goodbyes")
_last_housekeeping = {"at": 0.0, "deleted": 0, "vacuumed": False, "runs": 0, "error": False}

# Sensor ingest authenticates with SENSOR_TOKEN (its own gate inside the
# handler), NOT the dashboard token. Exempt these paths from the dashboard
# gate so enabling DASHBOARD_TOKEN doesn't 401 every sensor — the sensor
# treats a 4xx as "drop" and would silently lose all captured data.
SENSOR_INGEST_PATHS = frozenset({"/api/events", "/api/heartbeat"})


@app.middleware("http")
async def dashboard_auth(request: Request, call_next):
    """Fail closed on dashboard/API reads unless auth is explicitly disabled.

    When DASHBOARD_TOKEN is set, every /api/* call except sensor ingest needs
    X-Dashboard-Token or Authorization: Bearer. Without a token, reads are
    refused unless DASHBOARD_AUTH=off. Health, static files, and sensor-ingest
    endpoints stay open so the dashboard prompt loads and sensors keep reporting.

    Query-string tokens are NOT accepted: they leak into access logs, browser
    history, and proxy logs. The dashboard bootstraps from ?token=*** once,
    stores it in sessionStorage, then sends it as a header on every request.
    """
    path = request.url.path
    if path == "/healthz" or path in SENSOR_INGEST_PATHS or not path.startswith("/api/"):
        return await call_next(request)
    if DASHBOARD_TOKEN:
        supplied = request.headers.get("x-dashboard-token", "")
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer ") and _secret_eq(auth[7:], DASHBOARD_TOKEN):
            return await call_next(request)
        if _secret_eq(supplied, DASHBOARD_TOKEN):
            return await call_next(request)
        return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401)
    if DASHBOARD_AUTH_DISABLED:
        return await call_next(request)
    return JSONResponse(
        {"ok": False, "error": "dashboard_token_unset"}, status_code=401
    )


def _is_ip_literal_host(host: str) -> bool:
    """Return whether a Host value contains an IP literal and optional port."""
    def valid_port(port: str) -> bool:
        return (
            port.isascii()
            and port.isdigit()
            and len(port) <= 5
            and int(port) <= 65535
        )

    if not host or host != host.strip():
        return False
    if host.startswith("["):
        closing = host.find("]")
        if closing < 0:
            return False
        address, suffix = host[1:closing], host[closing + 1:]
        if suffix and (not suffix.startswith(":") or not valid_port(suffix[1:])):
            return False
        try:
            ipaddress.ip_address(address)
            return True
        except ValueError:
            return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    address, separator, port = host.rpartition(":")
    if not separator or not valid_port(port):
        return False
    try:
        return ipaddress.ip_address(address).version == 4
    except ValueError:
        return False


class HostGuard:
    """Allow configured hostnames while permitting IP-literal hosts."""

    def __init__(self, app, allowed_hosts):
        self.app = app
        self.trusted_hosts = TrustedHostMiddleware(
            app, allowed_hosts=allowed_hosts, www_redirect=False
        )

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        if scope.get("path") in SENSOR_INGEST_PATHS:
            await self.app(scope, receive, send)
            return
        raw_host = next(
            (value for name, value in scope.get("headers", ()) if name == b"host"),
            b"",
        )
        host = raw_host.decode("latin-1")
        if _is_ip_literal_host(host):
            await self.app(scope, receive, send)
            return
        await self.trusted_hosts(scope, receive, send)


app.add_middleware(HostGuard, allowed_hosts=ALLOWED_HOSTS)


def db() -> sqlite3.Connection:
    if not hasattr(_local, "conn"):
        dirname = os.path.dirname(DB_PATH)
        if dirname:  # a bare filename (DB_PATH=mdns.db) has no directory part
            os.makedirs(dirname, exist_ok=True)
        _local.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _local.conn.row_factory = sqlite3.Row
        _local.conn.execute("PRAGMA journal_mode=WAL")
        _local.conn.execute("PRAGMA busy_timeout=5000")
    return _local.conn


def init_db():
    with closing(sqlite3.connect(DB_PATH)) as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL, sensor_id TEXT, interface TEXT, vlan INTEGER,
                src_mac TEXT, src_ip TEXT, dst_ip TEXT, ip_ttl INTEGER,
                is_response INTEGER, unicast INTEGER, parse_error INTEGER, size INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(ts);
            CREATE INDEX IF NOT EXISTS idx_packets_src ON packets(src_ip, ts);

            CREATE TABLE IF NOT EXISTS questions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL, sensor_id TEXT, vlan INTEGER,
                src_ip TEXT, src_mac TEXT, name TEXT, qtype TEXT, unicast_wanted INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_questions_ts ON questions(ts);
            CREATE INDEX IF NOT EXISTS idx_questions_name ON questions(name);

            CREATE TABLE IF NOT EXISTS answers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL, sensor_id TEXT, vlan INTEGER,
                src_ip TEXT, src_mac TEXT, name TEXT, rtype TEXT,
                ttl INTEGER, rdata TEXT, section TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_answers_ts ON answers(ts);
            CREATE INDEX IF NOT EXISTS idx_answers_name ON answers(name);

            CREATE TABLE IF NOT EXISTS igmp_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL, sensor_id TEXT, vlan INTEGER,
                src_ip TEXT, src_mac TEXT, dst_ip TEXT,
                group_addr TEXT, action TEXT, record TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_igmp_ts ON igmp_events(ts);
            CREATE INDEX IF NOT EXISTS idx_igmp_group ON igmp_events(group_addr);

            CREATE TABLE IF NOT EXISTS service_sightings (
                instance TEXT NOT NULL, sensor_id TEXT NOT NULL, vlan INTEGER NOT NULL,
                type TEXT, host TEXT, port INTEGER, txt TEXT,
                first_seen REAL NOT NULL, last_seen REAL NOT NULL,
                ptr_seen REAL, ptr_ttl INTEGER,
                srv_seen REAL, srv_ttl INTEGER,
                txt_seen REAL, txt_ttl INTEGER,
                goodbye_at REAL,
                PRIMARY KEY (instance, sensor_id, vlan)
            );
            CREATE TABLE IF NOT EXISTS host_sightings (
                hostname TEXT NOT NULL, sensor_id TEXT NOT NULL, vlan INTEGER NOT NULL,
                address TEXT NOT NULL, last_seen REAL NOT NULL, ttl INTEGER,
                PRIMARY KEY (hostname, sensor_id, vlan, address)
            );

            CREATE TABLE IF NOT EXISTS ssdp_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL, sensor_id TEXT, vlan INTEGER,
                src_ip TEXT, src_mac TEXT, dst_ip TEXT, dport INTEGER,
                method TEXT, st TEXT, nts TEXT, usn TEXT,
                location TEXT, server TEXT, mcast INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_ssdp_ts ON ssdp_events(ts);
            CREATE INDEX IF NOT EXISTS idx_ssdp_usn ON ssdp_events(usn);

            CREATE TABLE IF NOT EXISTS upnp_devices (
                usn TEXT PRIMARY KEY,
                sts TEXT, src_ip TEXT, src_mac TEXT,
                location TEXT, server TEXT,
                first_seen REAL, last_seen REAL,
                vlan INTEGER, last_nts TEXT
            );

            CREATE TABLE IF NOT EXISTS goodbyes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL, sensor_id TEXT, vlan INTEGER,
                src_ip TEXT, src_mac TEXT,
                proto TEXT, what TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_goodbyes_ts ON goodbyes(ts);

            -- composite indexes for the hot read paths: activity join
            -- (src_ip, ts window), memberships grouping, reflector/TTL
            -- heuristics keyed on src_mac.
            CREATE INDEX IF NOT EXISTS idx_questions_src_ts ON questions(src_ip, ts);
            CREATE INDEX IF NOT EXISTS idx_answers_src_ts ON answers(src_ip, ts);
            CREATE INDEX IF NOT EXISTS idx_packets_mac_ts ON packets(src_mac, ts);
            CREATE INDEX IF NOT EXISTS idx_answers_mac_ts ON answers(src_mac, ts);
            CREATE INDEX IF NOT EXISTS idx_igmp_member ON igmp_events(src_ip, group_addr, vlan);

            -- sensor liveness (heartbeat upserts); lets the dashboard show which
            -- sensors are alive without scanning the packets table.
            CREATE TABLE IF NOT EXISTS sensors (
                sensor_id TEXT PRIMARY KEY,
                interface TEXT,
                last_seen REAL
            );

            -- catalog tables are upserted by PK so they don't grow unbounded on
            -- their own, but stale devices linger; these indexes keep the
            -- housekeeping last_seen sweeps off full scans.
            CREATE INDEX IF NOT EXISTS idx_service_sightings_last_seen ON service_sightings(last_seen);
            CREATE INDEX IF NOT EXISTS idx_host_sightings_last_seen ON host_sightings(last_seen);
            CREATE INDEX IF NOT EXISTS idx_upnp_last_seen ON upnp_devices(last_seen);
            """
        )
        _migrate_catalog(c)
        for table, additions in (
            ("ssdp_events", (("household_id", "TEXT"), ("sport", "INTEGER"),
                             ("discovery_port", "INTEGER"))),
            ("upnp_devices", (("household_id", "TEXT"),
                              ("discovery_mask", "INTEGER NOT NULL DEFAULT 0"))),
            ("service_sightings", (("txt_entries", "TEXT"), ("src_ip", "TEXT"), ("src_mac", "TEXT"))),
        ):
            columns = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
            for column, declaration in additions:
                if column not in columns:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")
        # Sensor-side capture counters (O5): without them an operator can't tell
        # "the device went quiet" from "the sensor stopped capturing / is
        # dropping frames". stats_ts stays NULL until a sensor reports stats, so
        # the UI can tell "no stats yet" apart from "reported zero drops".
        for _col, _decl in (("dropped", "INTEGER DEFAULT 0"),
                            ("parse_errors", "INTEGER DEFAULT 0"),
                            ("sent", "INTEGER DEFAULT 0"),
                            ("stats_ts", "REAL")):
            try:
                c.execute(f"ALTER TABLE sensors ADD COLUMN {_col} {_decl}")
            except sqlite3.OperationalError:
                pass
        c.commit()


def _migrate_catalog(c):
    columns = {r[1] for r in c.execute("PRAGMA table_info(services)")}
    if not columns:
        return
    goodbye = "CASE WHEN gone THEN last_seen END" if "gone" in columns else "NULL"
    with c:
        c.execute(f"""
            INSERT OR IGNORE INTO service_sightings
                (instance, sensor_id, vlan, type, host, port, txt, first_seen, last_seen,
                 ptr_seen, srv_seen, txt_seen, goodbye_at)
            SELECT instance, COALESCE(sensor_id, 'unknown'), COALESCE(vlan, 0),
                   type, host, port, txt, COALESCE(first_seen, last_seen), last_seen,
                   CASE WHEN type IS NOT NULL THEN last_seen END,
                   CASE WHEN host IS NOT NULL THEN last_seen END,
                   CASE WHEN txt IS NOT NULL THEN last_seen END, {goodbye}
              FROM services WHERE instance IS NOT NULL AND last_seen IS NOT NULL
        """)
        c.execute("DROP TABLE services")
        # The legacy host/address lists have no reliable observation scope.
        c.execute("DROP TABLE IF EXISTS hosts")


def housekeeping() -> dict:
    """Prune aged rows from every table, then VACUUM when it pays for itself.

    Event tables age out by ``ts``; catalog tables
    age out by ``last_seen`` — without that they grow for as long as the
    process runs. VACUUM only runs when free pages exceed a quarter of the
    file, so the write amplification is worth the reclaimed disk.
    """
    now = time.time()
    cutoff = now - RETENTION_HOURS * 3600
    c = db()
    deleted = 0
    vacuumed = False
    try:
        with _write_lock:
            for table in EVENT_TABLES:
                deleted += c.execute(f"DELETE FROM {table} WHERE ts < ?", (cutoff,)).rowcount
            # gone services age out an hour after their goodbye; live ones get
            # the full retention window.
            c.execute(
                "DELETE FROM service_sightings WHERE last_seen < ? OR goodbye_at < ?",
                (cutoff, now - 3600),
            )
            c.execute("DELETE FROM host_sightings WHERE last_seen < ?", (cutoff,))
            c.execute("DELETE FROM upnp_devices WHERE last_seen < ?", (cutoff,))
            c.commit()
            page_count = c.execute("PRAGMA page_count").fetchone()[0]
            freelist = c.execute("PRAGMA freelist_count").fetchone()[0]
            if page_count and freelist * 4 > page_count:
                c.execute("VACUUM")
                vacuumed = True
    except Exception:
        log.exception("housekeeping sweep failed")
        try:
            c.rollback()
        except sqlite3.Error:
            pass
        # Record the failure so /api/status surfaces it (the dashboard shows a
        # "sweep error" pill) AND so the inline ingest sweep doesn't re-fire the
        # failing sweep on every request — advancing `at` throttles the retry.
        _last_housekeeping.update(at=now, error=True)
        return dict(_last_housekeeping)
    _last_housekeeping.update(
        at=now, deleted=deleted, vacuumed=vacuumed, error=False,
        runs=_last_housekeeping["runs"] + 1,
    )
    log.info("housekeeping: pruned %d row(s), vacuum=%s", deleted, vacuumed)
    return dict(_last_housekeeping)


def _housekeeping_loop():
    while True:
        time.sleep(HOUSEKEEPING_SECONDS)
        housekeeping()


@app.on_event("startup")
def startup():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if not SENSOR_TOKEN:
        log.warning("SENSOR_TOKEN is not configured; sensor ingest will be unavailable")
    init_db()
    housekeeping()  # sweep leftovers from previous runs before serving traffic
    threading.Thread(target=_housekeeping_loop, name="housekeeping", daemon=True).start()
    unifi.start()


def _clamp_ts(value, now: float) -> float:
    """Clamp a client-supplied timestamp. A skewed sensor clock must not be
    able to create future-dated rows that retention could never age out."""
    try:
        ts = float(value)
    except (OverflowError, TypeError, ValueError):
        return now
    if not math.isfinite(ts):
        return now
    return min(ts, now + TS_MAX_SKEW_SECONDS)


def _coerce_int(value, lo: int, hi: int) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError
    if isinstance(value, int):
        result = value
    elif isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise ValueError
        result = int(value)
    elif isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
        result = int(value)
    else:
        raise ValueError
    if not lo <= result <= hi:
        raise ValueError
    return result


def _validate_event(ev: dict) -> tuple[bool, str]:
    """Check that an event has the minimum required fields to be stored.
    
    Returns (is_valid, error_message). Validation happens before any database
    writes so a malformed event never leaves partial rows behind.
    """
    if not isinstance(ev, dict):
        return False, "event is not an object"
    kind = ev.get("kind")
    if kind not in ("mdns", "igmp", "ssdp"):
        return False, f"unknown event kind: {kind}"
    if not ev.get("src_mac") or not ev.get("src_ip"):
        return False, "missing src_mac or src_ip"
    if kind == "mdns":
        questions = ev.get("questions", [])
        answers = ev.get("answers", [])
        if not isinstance(questions, list):
            return False, "questions must be a list"
        if not isinstance(answers, list):
            return False, "answers must be a list"
        if len(questions) + len(answers) > MAX_EVENT_RECORDS:
            return False, f"too many records (max {MAX_EVENT_RECORDS})"
        for q in questions:
            if not isinstance(q, dict) or "name" not in q:
                return False, "malformed question: missing name"
        for a in answers:
            if not isinstance(a, dict) or "name" not in a or "rtype" not in a:
                return False, "malformed answer: missing name or rtype"
    elif kind == "igmp":
        groups = ev.get("groups", [])
        if not isinstance(groups, list):
            return False, "groups must be a list"
        if len(groups) > MAX_EVENT_RECORDS:
            return False, f"too many records (max {MAX_EVENT_RECORDS})"
        for g in groups:
            if not isinstance(g, dict) or "group" not in g:
                return False, "malformed igmp group: missing group address"
    for field, lo, hi in (
        ("vlan", 0, 4095),
        ("ip_ttl", 0, 255),
        ("size", 0, 1_000_000),
        ("sport", 0, 65535),
        ("dport", 0, 65535),
    ):
        value = ev.get(field)
        if field == "vlan" and value is None:
            value = 0
        try:
            ev[field] = _coerce_int(value, lo, hi)
        except (OverflowError, TypeError, ValueError):
            return False, f"{field} must be an integer in range"
    if kind == "mdns":
        for answer in ev.get("answers", []):
            try:
                answer["ttl"] = _coerce_int(answer.get("ttl"), 0, 2**32 - 1)
            except (OverflowError, TypeError, ValueError):
                return False, "ttl must be an integer in range"
    return True, ""


def _store_event(c, ev: dict, sensor_id: str, interface: str, now: float):
    """Insert one parsed event (or its derived rows). Raises on malformed
    input; the caller counts the failure and moves on."""
    ts = _clamp_ts(ev.get("ts"), now)
    vlan = ev.get("vlan") or 0
    if ev.get("kind") == "igmp":
        for g in ev.get("groups", []):
            c.execute(
                "INSERT INTO igmp_events (ts,sensor_id,vlan,src_ip,src_mac,dst_ip,group_addr,action,record) VALUES (?,?,?,?,?,?,?,?,?)",
                (ts, sensor_id, vlan, ev.get("src_ip"), ev.get("src_mac"), ev.get("dst_ip"), g["group"], g["action"], g["record"]),
            )
        return
    if ev.get("kind") == "ssdp":
        household = ev.get("rincon") or None
        sport, dport = ev.get("sport"), ev.get("dport")
        discovery_port = 6969 if 6969 in (sport, dport) else 1900 if 1900 in (sport, dport) else None
        c.execute(
            """INSERT INTO ssdp_events
               (ts,sensor_id,vlan,src_ip,src_mac,dst_ip,dport,method,st,nts,usn,location,server,mcast,
                sport,discovery_port,household_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (ts, sensor_id, vlan, ev.get("src_ip"), ev.get("src_mac"), ev.get("dst_ip"),
             dport, ev.get("method"), ev.get("st"), ev.get("nts"),
             ev.get("usn"), ev.get("location"), ev.get("server"),
             1 if ev.get("mcast") else 0, sport, discovery_port, household),
        )
        usn = ev.get("usn")
        if usn:
            base = usn.split("::")[0]  # uuid before the service suffix
            row = c.execute("SELECT sts FROM upnp_devices WHERE usn=?", (base,)).fetchone()
            sts = set(json.loads(row[0])) if row else set()
            if ev.get("st"):
                sts.add(ev["st"])
            c.execute(
                """INSERT INTO upnp_devices
                       (usn,sts,src_ip,src_mac,location,server,first_seen,last_seen,vlan,last_nts,
                        household_id,discovery_mask)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(usn) DO UPDATE SET sts=excluded.sts,
                     src_ip=CASE WHEN excluded.last_seen >= last_seen THEN excluded.src_ip ELSE src_ip END,
                     src_mac=CASE WHEN excluded.last_seen >= last_seen THEN excluded.src_mac ELSE src_mac END,
                     location=COALESCE(excluded.location, location),
                     server=COALESCE(excluded.server, server),
                     first_seen=MIN(first_seen, excluded.first_seen),
                     vlan=CASE WHEN excluded.last_seen >= last_seen THEN excluded.vlan ELSE vlan END,
                     last_nts=CASE WHEN excluded.last_seen >= last_seen THEN excluded.last_nts ELSE last_nts END,
                     last_seen=MAX(last_seen, excluded.last_seen),
                     household_id=COALESCE(excluded.household_id, household_id),
                     discovery_mask=discovery_mask | excluded.discovery_mask""",
                (base, json.dumps(sorted(sts)), ev.get("src_ip"), ev.get("src_mac"),
                 ev.get("location"), ev.get("server"), ts, ts, vlan, ev.get("nts"),
                 household, {1900: 1, 6969: 2}.get(discovery_port, 0)),
            )
        if ev.get("nts") == "ssdp:byebye":
            c.execute(
                "INSERT INTO goodbyes (ts,sensor_id,vlan,src_ip,src_mac,proto,what) VALUES (?,?,?,?,?,?,?)",
                (ts, sensor_id, vlan, ev.get("src_ip"), ev.get("src_mac"), "ssdp", ev.get("st") or usn),
            )
        return
    is_resp = 1 if ev.get("is_response") else 0
    c.execute(
        """INSERT INTO packets
           (ts,sensor_id,interface,vlan,src_mac,src_ip,dst_ip,ip_ttl,is_response,unicast,parse_error,size)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            ts, sensor_id, interface, vlan, ev.get("src_mac"), ev.get("src_ip"),
            ev.get("dst_ip"), ev.get("ip_ttl"), is_resp,
            1 if ev.get("unicast") else 0, 1 if ev.get("parse_error") else 0,
            ev.get("size"),
        ),
    )
    for q in ev.get("questions", []):
        c.execute(
            "INSERT INTO questions (ts,sensor_id,vlan,src_ip,src_mac,name,qtype,unicast_wanted) VALUES (?,?,?,?,?,?,?,?)",
            (ts, sensor_id, vlan, ev.get("src_ip"), ev.get("src_mac"), q["name"], q["qtype"], 1 if q.get("unicast_wanted") else 0),
        )
    answers = ev.get("answers", [])
    for a in answers:
        c.execute(
            "INSERT INTO answers (ts,sensor_id,vlan,src_ip,src_mac,name,rtype,ttl,rdata,section) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (ts, sensor_id, vlan, ev.get("src_ip"), ev.get("src_mac"), a["name"], a["rtype"], a.get("ttl"), a["rdata"], a["section"]),
        )
        # RFC 6762 goodbye: records re-announced with TTL 0
        if a.get("ttl") == 0 and a["rtype"] in ("PTR", "SRV"):
            what = a["rdata"] if a["rtype"] == "PTR" else a["name"]
            c.execute(
                "INSERT INTO goodbyes (ts,sensor_id,vlan,src_ip,src_mac,proto,what) VALUES (?,?,?,?,?,?,?)",
                (ts, sensor_id, vlan, ev.get("src_ip"), ev.get("src_mac"), "mdns", what),
            )
    if is_resp:
        update_services(c, ts, sensor_id, vlan, answers, ev["src_ip"], ev["src_mac"])


@app.post("/api/events")
async def ingest(request: Request):
    guard_response = _sensor_ingest_guard(request)
    if guard_response is not None:
        return guard_response
    body, error = await _read_json_body(request)
    if error:
        return error
    sensor_id = str(body.get("sensor_id", "unknown"))[:64]
    interface = str(body.get("interface", ""))[:64]
    events = body.get("events", [])
    if not isinstance(events, list):
        return JSONResponse({"ok": False, "error": "events must be a list"}, status_code=400)
    if len(events) > MAX_INGEST_EVENTS:
        return JSONResponse(
            {"ok": False, "error": f"batch too large (max {MAX_INGEST_EVENTS} events)"},
            status_code=413,
        )
    c = db()
    now = time.time()
    accepted = rejected = 0
    try:
        with _write_lock:  # one writer at a time — SQLite serializes writes anyway
            for ev in events:
                if not isinstance(ev, dict):
                    rejected += 1
                    continue
                # Validate before writing: malformed events never touch the DB.
                ok, err = _validate_event(ev)
                if not ok:
                    rejected += 1
                    log.warning("dropped malformed event from %s: %s", sensor_id, err)
                    continue
                try:
                    _store_event(c, ev, sensor_id, interface, now)
                    accepted += 1
                except Exception:
                    rejected += 1
                    log.warning("dropped malformed event from %s", sensor_id, exc_info=True)
            # Liveness: any ingest marks the sensor alive. Heartbeats only fire
            # when the sensor queue is idle, so a continuously busy sensor would
            # otherwise look offline to the dashboard while actively reporting.
            c.execute(
                """INSERT INTO sensors (sensor_id, interface, last_seen) VALUES (?,?,?)
                   ON CONFLICT(sensor_id) DO UPDATE SET
                     interface=excluded.interface, last_seen=excluded.last_seen""",
                (sensor_id, interface, now),
            )
            # Capture counters the sensor reported with this batch (O5). Lets the
            # dashboard tell "device went quiet" (sensor alive, sent climbing,
            # ~0 drops) from "sensor is losing frames" (dropped/parse_errors
            # climbing). Only written when the sensor actually sent stats, so an
            # older sensor never clobbers stored values with NULLs.
            stats = _sensor_stats(body)
            if stats is not None:
                c.execute(
                    """UPDATE sensors SET dropped=?, parse_errors=?, sent=?, stats_ts=?
                       WHERE sensor_id=?""",
                    (stats["dropped"], stats["parse_errors"], stats["sent"], now,
                     sensor_id),
                )
            c.commit()
            # The housekeeping thread owns the periodic sweep; this inline
            # sweep only fires when the thread hasn't run for a full interval
            # (e.g. it died), so an idle collector still prunes.
            if now - _last_housekeeping["at"] > HOUSEKEEPING_SECONDS:
                housekeeping()
    except Exception as e:
        c.rollback()
        log.exception("ingest failed")
        return JSONResponse({"ok": False, "error": "internal error"}, status_code=500)
    return {"ok": True, "received": len(events), "accepted": accepted, "rejected": rejected}


async def _read_json_body(request: Request):
    """Read and decode a bounded JSON object from a request stream."""
    length = request.headers.get("content-length")
    if length is not None:
        try:
            length_value = int(length)
        except ValueError:
            return None, JSONResponse(
                {"ok": False, "error": "invalid content-length"}, status_code=400
            )
        if length_value < 0:
            return None, JSONResponse(
                {"ok": False, "error": "invalid content-length"}, status_code=400
            )
        if length_value > MAX_INGEST_BYTES:
            return None, JSONResponse(
                {"ok": False, "error": "payload too large"}, status_code=413
            )
    try:
        body_bytes = bytearray()
        async for chunk in request.stream():
            body_bytes.extend(chunk)
            if len(body_bytes) > MAX_INGEST_BYTES:
                return None, JSONResponse(
                    {"ok": False, "error": "payload too large"}, status_code=413
                )
    except Exception:
        return None, JSONResponse(
            {"ok": False, "error": "invalid request body"}, status_code=400
        )
    try:
        body = json.loads(bytes(body_bytes))
    except (ValueError, RecursionError):
        return None, JSONResponse(
            {"ok": False, "error": "invalid JSON body"}, status_code=400
        )
    if not isinstance(body, dict):
        return None, JSONResponse(
            {"ok": False, "error": "expected a JSON object"}, status_code=400
        )
    return body, None


@app.post("/api/heartbeat")
async def heartbeat(request: Request):
    """Sensor liveness ping — recorded even when no events were captured."""
    guard_response = _sensor_ingest_guard(request)
    if guard_response is not None:
        return guard_response
    body, error = await _read_json_body(request)
    if error:
        return error
    sensor_id = str(body.get("sensor_id", "unknown"))[:64]
    interface = str(body.get("interface", ""))[:64]
    c = db()
    now = time.time()
    with _write_lock:
        c.execute(
            """INSERT INTO sensors (sensor_id, interface, last_seen) VALUES (?,?,?)
               ON CONFLICT(sensor_id) DO UPDATE SET
                 interface=excluded.interface, last_seen=excluded.last_seen""",
            (sensor_id, interface, now),
        )
        # Heartbeats are the only report an idle sensor sends, so they carry the
        # capture counters too (O5) — otherwise a quiet sensor's stats would go
        # stale while a busy sensor's (reported per batch) stay fresh.
        stats = _sensor_stats(body)
        if stats is not None:
            c.execute(
                """UPDATE sensors SET dropped=?, parse_errors=?, sent=?, stats_ts=?
                   WHERE sensor_id=?""",
                (stats["dropped"], stats["parse_errors"], stats["sent"], now,
                 sensor_id),
            )
        c.commit()
    return {"ok": True}


@app.get("/healthz")
def healthz():
    """Liveness probe for Docker healthchecks — no auth, no DB required."""
    return {"ok": True, "uptime_s": round(time.time() - _START_TIME, 1)}


@app.get("/api/status")
def status():
    """Operational status for the dashboard health strip."""
    c = db()
    # Per-table row counts used to run nine COUNT(*) full scans on every 5s
    # dashboard poll and nothing consumed the result — dropped. Sensor liveness
    # comes from the `sensors` registry below (upserted on ingest + heartbeat).
    try:
        db_bytes = os.path.getsize(DB_PATH)
    except OSError:
        db_bytes = 0
    sensors = [dict(r) for r in c.execute(
        "SELECT sensor_id, interface, last_seen, dropped, parse_errors, sent, stats_ts "
        "FROM sensors ORDER BY sensor_id"
    )]
    # uptime_s is surfaced by the dashboard (storage pill tooltip). `unifi` is
    # deliberately NOT included: the dashboard polls /api/unifi for the UniFi
    # pill, so embedding unifi.status() here was a redundant poll every 5s.
    return {
        "uptime_s": round(time.time() - _START_TIME, 1),
        "retention_hours": RETENTION_HOURS,
        "housekeeping": dict(_last_housekeeping),
        "db_bytes": db_bytes,
        "sensors": sensors,
    }


def base_service_type(name):
    marker = "._sub."
    subtype = name.lower().find(marker)
    return name[subtype + len(marker):] if subtype != -1 else name


def update_services(c, ts, sensor_id, vlan, answers, src_ip, src_mac):
    """Fold records into observations without sharing state between sensors or VLANs."""
    for a in answers:
        name, rtype, rdata = a["name"].rstrip("."), a["rtype"], a["rdata"]
        ttl = a.get("ttl")
        if rtype == "PTR" and name.endswith(".local"):
            inst = rdata.rstrip(".")
            record, fields = "ptr", {"type": base_service_type(name)}
        elif rtype == "SRV":
            inst = name
            match = _SRV_RDATA.fullmatch(rdata)
            if match and int(match.group(2)) <= 65535:
                host, port = match.group(1).rstrip("."), int(match.group(2))
            else:
                host, port = rdata.rstrip("."), None
            record, fields = "srv", {"host": host, "port": port}
        elif rtype == "TXT":
            inst = name
            entries = a.get("txt_entries")
            record, fields = "txt", {
                "txt": rdata, "txt_entries": json.dumps(entries) if isinstance(entries, list) else None,
            }
        elif rtype in ("A", "AAAA"):
            c.execute(
                """INSERT INTO host_sightings (hostname, sensor_id, vlan, address, last_seen, ttl)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(hostname, sensor_id, vlan, address) DO UPDATE SET
                     last_seen=excluded.last_seen, ttl=excluded.ttl
                   WHERE excluded.last_seen > host_sightings.last_seen
                      OR (excluded.last_seen = host_sightings.last_seen
                          AND (host_sightings.ttl IS NOT 0 OR excluded.ttl = 0))""",
                (name, sensor_id, vlan, rdata, ts, ttl),
            )
            continue
        else:
            continue

        if ttl == 0 and record != "txt":
            c.execute("""
                INSERT INTO service_sightings (instance, sensor_id, vlan, first_seen, last_seen, goodbye_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(instance, sensor_id, vlan) DO UPDATE SET
                    last_seen=MAX(last_seen, excluded.last_seen), goodbye_at=excluded.goodbye_at
                WHERE excluded.goodbye_at >= MAX(COALESCE(ptr_seen, 0), COALESCE(srv_seen, 0),
                                                  COALESCE(goodbye_at, 0))
            """, (inst, sensor_id, vlan, ts, ts, ts))
            continue

        seen = f"{record}_seen"
        fields.update({seen: ts, f"{record}_ttl": ttl})
        if inst.lower().endswith(sonos.INSTANCE_SUFFIX):
            fields.update(src_ip=src_ip, src_mac=src_mac)
        if record != "txt":
            goodbye_guard = "AND (goodbye_at IS NULL OR excluded.last_seen > goodbye_at)"
            revive = ", goodbye_at=NULL"
        else:
            goodbye_guard = ""
            revive = ""
        c.execute(f"""
            INSERT INTO service_sightings
                (instance, sensor_id, vlan, first_seen, last_seen, {", ".join(fields)})
            VALUES (?, ?, ?, ?, ?, {", ".join("?" for _ in fields)})
            ON CONFLICT(instance, sensor_id, vlan) DO UPDATE SET
                first_seen=MIN(first_seen, excluded.first_seen),
                last_seen=MAX(last_seen, excluded.last_seen),
                {", ".join(f"{key}=excluded.{key}" for key in fields)}{revive}
            WHERE ({seen} IS NULL OR excluded.{seen} >= {seen}) {goodbye_guard}
        """, (inst, sensor_id, vlan, ts, ts, *fields.values()))


# ---------- API ----------

@app.get("/api/summary")
def summary():
    c = db()
    now = time.time()
    row = lambda q, *a: c.execute(q, a).fetchone()

    p1m = row("SELECT COUNT(*) n FROM packets WHERE ts > ?", now - 60)["n"]
    p5m = row("SELECT COUNT(*) n FROM packets WHERE ts > ?", now - 300)["n"]
    talkers = row("SELECT COUNT(DISTINCT src_ip) n FROM packets WHERE ts > ?", now - 300)["n"]
    services = row(
        "SELECT COUNT(DISTINCT instance) n FROM service_sightings WHERE last_seen > ?", now - 86400
    )["n"]
    # Per-sensor liveness lives in the `sensors` registry (served by /api/status,
    # upserted on every ingest + heartbeat). The old unbounded GROUP BY over
    # `packets` here was a full scan on every 5s poll that nothing consumed.
    return {
        "pps_1m": round(p1m / 60, 2),
        "pps_5m": round(p5m / 300, 2),
        "talkers_5m": talkers,
        "services_24h": services,
    }


@app.get("/api/timeseries")
def timeseries(minutes: int = Query(60, le=1440)):
    c = db()
    since = time.time() - minutes * 60
    rows = c.execute(
        """SELECT CAST(ts/60 AS INT)*60 AS minute,
                  SUM(CASE WHEN is_response=1 THEN 1 ELSE 0 END) responses,
                  SUM(CASE WHEN is_response=0 THEN 1 ELSE 0 END) queries
           FROM packets WHERE ts > ? GROUP BY minute ORDER BY minute""",
        (since,),
    ).fetchall()
    return {"series": [{"t": r["minute"], "queries": r["queries"], "responses": r["responses"]} for r in rows]}


@app.get("/api/talkers")
def talkers(minutes: int = Query(60, le=1440)):
    c = db()
    since = time.time() - minutes * 60
    rows = c.execute(
        """SELECT src_ip, src_mac, COUNT(*) packets,
                  SUM(is_response) responses,
                  COUNT(*) - SUM(is_response) queries,
                  ROUND(AVG(ip_ttl),1) avg_ttl,
                  SUM(CASE WHEN ip_ttl != 255 THEN 1 ELSE 0 END) ttl_not_255,
                  COUNT(DISTINCT vlan) vlans
           FROM packets WHERE ts > ?
           GROUP BY src_ip ORDER BY packets DESC LIMIT 50""",
        (since,),
    ).fetchall()
    total = sum(r["packets"] for r in rows) or 1
    return {
        "talkers": [
            {**dict(r), "share": round(100 * r["packets"] / total, 1),
             "client": unifi.lookup(mac=r["src_mac"], ip=r["src_ip"])} for r in rows
        ]
    }


def service_sightings(c, now, since=0):
    return c.execute("""
        WITH sightings AS (
            SELECT *, srv_seen + COALESCE(srv_ttl, :default_ttl) AS srv_expires_at
              FROM service_sightings WHERE last_seen >= :since
        )
        SELECT s.instance, s.type,
               CASE WHEN s.srv_expires_at > :now THEN s.host END AS host,
               CASE WHEN s.srv_expires_at > :now THEN s.port END AS port,
               s.txt, s.first_seen, s.last_seen,
               s.sensor_id, s.vlan, (s.goodbye_at IS NOT NULL) AS gone,
               CASE WHEN s.ptr_seen IS NOT NULL THEN s.ptr_ttl
                    WHEN s.srv_seen IS NOT NULL THEN s.srv_ttl
                    ELSE s.txt_ttl END AS ttl,
               COALESCE(s.ptr_seen + COALESCE(s.ptr_ttl, :default_ttl),
                        s.srv_expires_at,
                        s.txt_seen + COALESCE(s.txt_ttl, :default_ttl),
                        s.last_seen + :default_ttl) AS expires_at,
               (SELECT json_group_array(address) FROM host_sightings h
                WHERE h.hostname = s.host AND h.sensor_id = s.sensor_id AND h.vlan = s.vlan
                  AND s.srv_expires_at > :now
                  AND h.last_seen + COALESCE(h.ttl, :default_ttl) > :now) AS addresses
          FROM sightings s
         ORDER BY s.instance, s.last_seen DESC, s.sensor_id, s.vlan
    """, {"default_ttl": DEFAULT_RECORD_TTL, "now": now, "since": since})


def primary_sighting_rank(sighting, now):
    status = 2 if sighting["gone"] else 1 if sighting["expires_at"] <= now else 0
    missing_endpoint = status == 0 and not (sighting["host"] or sighting["addresses"])
    return status, missing_endpoint, -sighting["last_seen"]


@app.get("/api/services")
def services():
    now = time.time()
    by_instance = {}
    for row in service_sightings(db(), now):
        sighting = {**dict(row), "addresses": sorted(json.loads(row["addresses"])),
                    "stale": row["expires_at"] <= now}
        by_instance.setdefault(row["instance"], []).append(sighting)

    catalog = []
    for sightings in by_instance.values():
        # Keep a single compatibility row, but do not hide a service still
        # visible elsewhere because its most recent observation was a goodbye.
        primary = min(sightings, key=lambda s: primary_sighting_rank(s, now))
        catalog.append({**primary, "first_seen": min(s["first_seen"] for s in sightings),
                        "sightings": sightings})
    return {"services": sorted(catalog, key=lambda s: (s["type"] or "", s["instance"]))}


@app.get("/api/map/matrix")
def propagation_matrix(
    service_type: str = "", search: str = "", include_stale: bool = True,
    window: int = Query(60, ge=1, le=1440),
):
    """Passive mDNS observations and sensor coverage, with window in minutes."""
    c = db()
    now = time.time()
    since = now - window * 60
    sensors = {r["sensor_id"] for r in c.execute("SELECT sensor_id FROM sensors")}
    traffic = c.execute("""
        SELECT sensor_id, vlan, MAX(last_seen) AS last_seen FROM (
            SELECT sensor_id, vlan, MAX(ts) AS last_seen FROM packets GROUP BY sensor_id, vlan
            UNION ALL
            SELECT sensor_id, vlan, MAX(ts) FROM igmp_events GROUP BY sensor_id, vlan
            UNION ALL
            SELECT sensor_id, vlan, MAX(ts) FROM ssdp_events GROUP BY sensor_id, vlan
        ) GROUP BY sensor_id, vlan
    """)
    columns = {}

    def point(vlan, sensor_id):
        return f"vlan:{vlan}" if vlan else f"sensor:{sensor_id}"

    for n in unifi.networks():
        vlan = n["vlan"]
        columns[point(vlan, None)] = {
            "vlan": vlan, "label": n["name"] or f"VLAN {vlan}", "sensor_ids": set(),
        }
    reporting = set()
    for r in traffic:
        vlan, sensor_id = r["vlan"] or None, r["sensor_id"]
        reporting.add(sensor_id)
        label = f"VLAN {vlan}" if vlan else f"{sensor_id} · VLAN unknown"
        col = columns.setdefault(point(vlan, sensor_id), {"vlan": vlan, "label": label, "sensor_ids": set()})
        if r["last_seen"] >= since:
            col["sensor_ids"].add(sensor_id)
    for sensor_id in sensors - reporting:
        columns[point(None, sensor_id)] = {
            "vlan": None, "label": f"{sensor_id} · VLAN unknown", "sensor_ids": set(),
        }

    for key, column in columns.items():
        column.update(id=key, coverage="covered" if column["sensor_ids"] else "no_sensor",
                      sensor_ids=sorted(column["sensor_ids"]))
    ordered = sorted(columns.values(), key=lambda col: (col["vlan"] is None, col["vlan"] or 0, col["id"]))
    grouped = {}
    for r in service_sightings(c, now, since):
        key = point(r["vlan"], r["sensor_id"])
        if key not in columns or r["sensor_id"] not in columns[key]["sensor_ids"]:
            continue
        sighting = dict(r)
        sighting["addresses"] = json.loads(r["addresses"])
        sighting["status"] = "departed" if r["gone"] else "stale" if r["expires_at"] <= now else "active"
        grouped.setdefault(r["instance"], {}).setdefault(key, []).append(sighting)

    def rank(sighting):
        return ("active", "stale", "departed").index(sighting["status"]), -sighting["last_seen"]

    result = []
    types = set()
    multi_vlan = single_vlan = 0
    search = search.strip().casefold()
    service_type = service_type.rstrip(".").casefold()
    for instance, by_point in grouped.items():
        sightings = [s for values in by_point.values() for s in values]
        if not include_stale and not any(s["status"] == "active" for s in sightings):
            continue
        primary = min(sightings, key=lambda s: primary_sighting_rank(s, now))
        type_name = next((s["type"] for s in sorted(sightings, key=rank) if s["type"]), None)
        if type_name:
            types.add(type_name)
        if service_type and service_type != (type_name or "").casefold():
            continue
        ip = min(primary["addresses"], default=None)
        client = unifi.lookup(ip=ip) if ip else None
        fields = [instance, type_name, client and client.get("name")] + [
            value for s in sightings for value in [s["host"], *s["addresses"]]
        ]
        if search and not any(search in value.casefold() for value in fields if value):
            continue
        cells = {}
        for column in ordered:
            values = by_point.get(column["id"])
            if values:
                selected = min(values, key=rank)
                cells[column["id"]] = {
                    "state": "observed", "status": selected["status"],
                    "last_seen": max(s["last_seen"] for s in values),
                    "ttl": selected["ttl"],
                    "addresses": sorted({ip for s in values for ip in s["addresses"]}),
                    "sensor_ids": sorted({s["sensor_id"] for s in values}),
                }
            else:
                cells[column["id"]] = {
                    "state": "not_observed" if column["coverage"] == "covered" else "no_sensor_coverage",
                }
        vlan_count = sum(columns[key]["vlan"] is not None for key in by_point)
        multi_vlan += vlan_count > 1
        single_vlan += vlan_count == 1
        result.append({"instance": instance, "type": type_name, "host": primary["host"],
                       "primary_ip": ip, "client": client, "cells": cells})
    return {
        "window_minutes": window, "columns": ordered, "service_types": sorted(types),
        "services": sorted(result, key=lambda s: (s["type"] or "", s["instance"])),
        "summary": {
            "total_services": len(result),
            "covered_vlans": sum(col["vlan"] is not None and col["coverage"] == "covered" for col in ordered),
            "uncovered_vlans": sum(col["vlan"] is not None and col["coverage"] == "no_sensor" for col in ordered),
            "multi_vlan_services": multi_vlan, "single_vlan_services": single_vlan,
        },
    }


@app.get("/api/questions")
def questions(minutes: int = Query(30, le=1440)):
    """Top queried names and whether a matching service is known."""
    c = db()
    since = time.time() - minutes * 60
    rows = c.execute(
        """SELECT name, qtype, COUNT(*) n, COUNT(DISTINCT src_ip) askers,
                  MAX(ts) last_asked
           FROM questions WHERE ts > ?
           GROUP BY name, qtype ORDER BY n DESC LIMIT 50""",
        (since,),
    ).fetchall()
    known = {r[0] for r in c.execute(
        "SELECT type FROM service_sightings UNION SELECT instance FROM service_sightings"
    )}
    hosts = {r[0] for r in c.execute("SELECT DISTINCT hostname FROM host_sightings")}
    out = []
    for r in rows:
        name = r["name"].rstrip(".")
        answered = name in known or name in hosts or (
            r["qtype"] == "PTR" and base_service_type(name) in known
        )
        out.append({**dict(r), "known_answer": answered})
    return {"questions": out}


@app.get("/api/activity")
def activity(limit: int = Query(50, le=500)):
    c = db()
    # LIMIT inside GROUP_CONCAT applies to the aggregate row, not the rows —
    # it never truncated. Rank with a window function and cap at 3 per packet.
    # Order by proximity to the packet's timestamp so the 3 closest questions/answers
    # are selected (more likely to be from the same packet burst).
    rows = c.execute(
        """SELECT p.ts, p.sensor_id, p.vlan, p.src_ip, p.src_mac, p.is_response, p.ip_ttl,
                  (SELECT GROUP_CONCAT(part) FROM (
                      SELECT (q.name || '/' || q.qtype) AS part,
                             row_number() OVER (ORDER BY abs(q.ts - p.ts)) rn
                      FROM questions q
                      WHERE q.src_ip = p.src_ip AND abs(q.ts - p.ts) < 0.01
                  ) WHERE rn <= 3) qs,
                  (SELECT GROUP_CONCAT(part) FROM (
                      SELECT (a.rtype || ' ' || a.name) AS part,
                             row_number() OVER (ORDER BY abs(a.ts - p.ts)) rn
                      FROM answers a
                      WHERE a.src_ip = p.src_ip AND abs(a.ts - p.ts) < 0.01
                  ) WHERE rn <= 3) ans
           FROM packets p ORDER BY p.ts DESC LIMIT ?""",
        (limit,),
    ).fetchall()
    return {"activity": [dict(r) for r in rows]}


@app.get("/api/igmp")
def igmp(minutes: int = Query(60, le=1440)):
    """Recent IGMP/MLD membership events (joins, leaves, queries)."""
    c = db()
    since = time.time() - minutes * 60
    rows = c.execute(
        """SELECT ts, sensor_id, vlan, src_ip, src_mac, group_addr, action, record
           FROM igmp_events WHERE ts > ? ORDER BY ts DESC LIMIT 200""",
        (since,),
    ).fetchall()
    return {"events": [dict(r) for r in rows]}


@app.get("/api/memberships")
def memberships():
    """Current multicast group membership estimate: per (src_ip, group, observation point),
    the latest membership event wins; router queries are not membership events."""
    c = db()
    rows = c.execute(
        """SELECT src_ip, group_addr, vlan, untagged_sensor FROM (
               SELECT src_ip, group_addr, COALESCE(vlan, 0) AS vlan, action,
                      CASE WHEN COALESCE(vlan, 0) = 0 THEN sensor_id END AS untagged_sensor,
                      ROW_NUMBER() OVER (
                          PARTITION BY src_ip, group_addr, COALESCE(vlan, 0),
                                       CASE WHEN COALESCE(vlan, 0) = 0 THEN sensor_id END
                          ORDER BY ts DESC, id DESC
                      ) AS latest
               FROM igmp_events WHERE action IN ('join', 'report', 'leave')
           ) WHERE latest = 1 AND action IN ('join', 'report')"""
    ).fetchall()
    groups = {}
    for r in rows:
        groups.setdefault((r["group_addr"], r["vlan"], r["untagged_sensor"] or ""), []).append(r["src_ip"])
    summary = [
        {"group": group, "vlan": vlan, "members": len(ips), "member_ips": sorted(ips),
         **({"sensor_id": sensor_id} if sensor_id else {}),
         "members_named": [unifi.lookup(ip=ip) or ip for ip in sorted(ips)]}
        for (group, vlan, sensor_id), ips in sorted(groups.items())
    ]
    return {"groups": summary}


@app.get("/api/alerts")
def alerts():
    c = db()
    now = time.time()
    out = []
    # chatty: > CHATTY_PPS sustained over the last minute
    for r in c.execute(
        """SELECT src_ip, src_mac, COUNT(*) n FROM packets
           WHERE ts > ? GROUP BY src_ip HAVING n > ? ORDER BY n DESC""",
        (now - 60, CHATTY_PPS * 60),
    ):
        out.append({
            "severity": "high",
            "kind": "chatty_device",
            "hosts": [{"ip": r["src_ip"], "mac": r["src_mac"]}],
            "detail": f"{r['src_ip']} ({r['src_mac']}) sent {r['n']} mDNS packets in the last minute",
        })
    # proxy/reflector detection — three behavioral signals, no vendor claims:
    #   a) the MAC appears on >1 VLAN (only a gateway/L3 device can),
    #   b) it announces many distinct service names AND sends mostly TTL<255
    #      (re-originated packets — real devices send mDNS at TTL 255),
    #   c) it announces many names across MANY VLANs (belt & suspenders).
    # These MACs are proxies (the UDM reflector, HomeKit hubs, other mDNS
    # relays) and are excluded from conflict counting + labeled as proxied.
    window = now - 600
    many_names = {r[0] for r in c.execute(
        "SELECT src_mac FROM answers WHERE ts > ? GROUP BY src_mac HAVING COUNT(DISTINCT name) >= 8", (window,))}
    low_ttl = {r[0] for r in c.execute(
        "SELECT src_mac FROM packets WHERE ts > ? GROUP BY src_mac HAVING AVG(ip_ttl) < 250", (window,))}
    multi_vlan = {r[0] for r in c.execute(
        "SELECT src_mac FROM packets WHERE ts > ? GROUP BY src_mac HAVING COUNT(DISTINCT vlan) > 1", (window,))}
    reflectors = multi_vlan | (many_names & low_ttl)
    # non-255 IP TTL → routed/reflected (or non-compliant) traffic. L2 switches
    # never touch TTL, so either the stack is non-compliant or the packet was
    # re-originated by a router/proxy.
    proxied = []
    proxied_hosts = []
    for r in c.execute(
        """SELECT src_ip, MAX(src_mac) src_mac, COUNT(*) n,
                  MIN(ip_ttl) lo, MAX(ip_ttl) hi FROM packets
           WHERE ts > ? AND ip_ttl != 255 GROUP BY src_ip ORDER BY n DESC LIMIT 10""",
        (now - 600,),
    ):
        native = c.execute(
            "SELECT 1 FROM packets WHERE src_ip=? AND ip_ttl=255 AND ts > ? LIMIT 1",
            (r["src_ip"], now - 600),
        ).fetchone()
        if r["src_mac"] in reflectors:
            proxied.append(f"{r['src_ip']} ({r['src_mac']}, TTL {r['lo']}–{r['hi']}, {r['n']} pkts)")
            proxied_hosts.append({"ip": r["src_ip"], "mac": r["src_mac"]})
            continue
        if native:
            why = ("it also sends TTL=255 packets natively → the device itself has a "
                   "non-RFC-compliant stack (TTL is only decremented by routers)")
        else:
            why = ("no TTL=255 packets seen from this source → the traffic is re-originated "
                   "(reflected/proxied across a router) rather than native multicast")
        out.append({
            "severity": "medium",
            "kind": "ttl_not_255",
            "hosts": [{"ip": r["src_ip"], "mac": r["src_mac"]}],
            "detail": f"{r['src_ip']} ({r['src_mac']}) sent {r['n']} mDNS packets at IP TTL {r['lo']}–{r['hi']}; {why}",
        })
    if proxied:
        out.append({
            "severity": "info",
            "kind": "proxied_traffic",
            "hosts": proxied_hosts,
            "detail": f"{len(proxied)} source(s) re-originate multicast announcements (mDNS reflector, hub, or relay — expected infrastructure traffic): " + "; ".join(proxied),
        })
    # unicast-destined mdns to port 5353 is fine; flag storms of queries with no answers
    for r in c.execute(
        """SELECT name, COUNT(*) n, COUNT(DISTINCT src_ip) askers, MAX(qtype = 'PTR') AS has_ptr
           FROM questions
           WHERE ts > ? GROUP BY name HAVING n > 60 ORDER BY n DESC LIMIT 10""",
        (now - 600,),
    ):
        name = r["name"].rstrip(".")
        base = base_service_type(name) if r["has_ptr"] else name
        known = c.execute(
            "SELECT 1 FROM service_sightings WHERE instance=? OR type IN (?, ?) LIMIT 1",
            (name, name, base),
        ).fetchone()
        if not known:
            out.append({
                "severity": "medium",
                "kind": "unanswered_queries",
                "detail": f"'{r['name']}' queried {r['n']} times by {r['askers']} device(s) in 10 min with no known service advertising it",
            })
    # name conflicts / reflector loops: same PTR instance from >1 source,
    # analyzed per (instance, vlan). A reflector MAC on the SAME vlan as a
    # real source is the proxy echoing onto the segment it learned the
    # service on — that doubles multicast on the origin VLAN (a real bug,
    # reported as reflector_loop). A reflector MAC appearing only on OTHER
    # vlans is the healthy cross-VLAN mirror and raises no alert — that's
    # what the propagation-matrix view is for. Two+ non-reflector sources on
    # one instance is a genuine name conflict.
    rows = c.execute(
        """SELECT rdata, vlan, src_mac, GROUP_CONCAT(DISTINCT src_ip) ips
           FROM answers WHERE rtype='PTR' AND ts > ?
           GROUP BY rdata, vlan, src_mac""",
        (now - 600,),
    ).fetchall()
    by_inst = {}
    for r in rows:
        by_inst.setdefault(r["rdata"], []).append(r)
    for inst, rs in sorted(by_inst.items()):
        real = [r for r in rs if r["src_mac"] not in reflectors]
        if len({r["src_mac"] for r in real}) > 1:
            pairs = ", ".join(f"{r['ips']}/{r['src_mac']} vlan{r['vlan']}" for r in real)
            # link each conflicting device so the drill-down can jump between them
            hosts = [{"ip": (r["ips"] or "").split(",")[0].strip() or None,
                      "mac": r["src_mac"]} for r in real]
            out.append({
                "severity": "high",
                "kind": "name_conflict",
                "hosts": hosts,
                "detail": f"instance '{inst}' claimed by {len({r['src_mac'] for r in real})} different devices ({pairs}) — two devices share one friendly name; legitimate in stereo pairs/groups, otherwise a real conflict",
            })
            continue
        for r in rs:
            if r["src_mac"] in reflectors and any(x["vlan"] == r["vlan"] for x in real):
                out.append({
                    "severity": "medium",
                    "kind": "reflector_loop",
                    "hosts": [{"mac": r["src_mac"]}],
                    "detail": f"'{inst}' echoed by the reflector (vlan {r['vlan']}, {r['src_mac']}) back onto the VLAN where a device announces it natively — doubles multicast on that segment; known UniFi reflector misbehavior",
                })
                break
    return {"alerts": out}


@app.get("/api/ssdp")
def ssdp(minutes: int = Query(60, le=1440)):
    """Recent SSDP/UPnP events: M-SEARCH, NOTIFY alive/byebye, responses."""
    c = db()
    since = time.time() - minutes * 60
    rows = c.execute(
        """SELECT ts, sensor_id, vlan, src_ip, src_mac, dst_ip, sport, dport,
                  method, st, nts, usn, location, server, mcast, household_id, discovery_port
           FROM ssdp_events WHERE ts > ? ORDER BY ts DESC LIMIT 300""",
        (since,),
    ).fetchall()
    return {"events": [{**dict(r), "client": unifi.lookup(mac=r["src_mac"], ip=r["src_ip"])} for r in rows]}


@app.get("/api/upnp")
def upnp():
    """UPnP device catalog keyed by USN uuid: what each device advertises,
    its description URL and server string, and whether it said byebye."""
    c = db()
    rows = c.execute("SELECT * FROM upnp_devices ORDER BY src_ip").fetchall()
    return {
        "devices": [
            {**{k: v for k, v in dict(r).items() if k not in ("sts", "discovery_mask")},
             "sts": json.loads(r["sts"]) if r["sts"] else [],
             "discovery_ports": [port for bit, port in ((1, 1900), (2, 6969))
                                 if r["discovery_mask"] & bit],
             "bye": r["last_nts"] == "ssdp:byebye",
             "client": unifi.lookup(mac=r["src_mac"], ip=r["src_ip"])}
            for r in rows
        ]
    }


@app.get("/api/sonos")
def sonos_diagnostics(minutes: int = Query(60, ge=1, le=1440)):
    """Sonos discovery evidence observed in the selected window; no device requests."""
    c = db()
    since = time.time() - minutes * 60
    mdns = c.execute("""
        SELECT s.*, (SELECT json_group_array(h.address) FROM host_sightings h
                      WHERE h.hostname = s.host AND h.sensor_id = s.sensor_id AND h.vlan = s.vlan
                        AND h.last_seen >= :since AND h.ttl IS NOT 0) AS addresses
          FROM service_sightings s
         WHERE s.last_seen >= :since AND substr(lower(s.instance), -length(:suffix)) = :suffix
           AND (s.ptr_seen >= :since OR s.srv_seen >= :since
                OR (s.txt_seen >= :since AND s.txt_ttl IS NOT 0))
    """, {"since": since, "suffix": sonos.INSTANCE_SUFFIX}).fetchall()
    ssdp = c.execute("""
        SELECT e.vlan, e.sensor_id, e.src_ip, e.src_mac, e.usn, e.st, e.server, e.location,
               COALESCE(e.household_id, u.household_id) AS household_id,
               COALESCE(e.discovery_port,
                        CASE WHEN e.dport IN (1900, 6969) THEN e.dport END) AS discovery_port,
               MAX(e.ts) AS last_seen
          FROM ssdp_events e LEFT JOIN upnp_devices u
            ON u.usn = CASE WHEN instr(e.usn, '::') > 0 THEN substr(e.usn, 1, instr(e.usn, '::') - 1)
                            ELSE e.usn END
         WHERE e.ts >= ? AND e.method IN ('notify', 'response')
           AND (e.nts IS NULL OR e.nts != 'ssdp:byebye')
         GROUP BY e.vlan, e.sensor_id, e.src_ip, e.src_mac, e.usn, e.st, e.server, e.location,
                  COALESCE(e.household_id, u.household_id),
                  COALESCE(e.discovery_port, CASE WHEN e.dport IN (1900, 6969) THEN e.dport END)
    """, (since,)).fetchall()
    return {"window_minutes": minutes, "households": sonos.households(mdns, ssdp, unifi.lookup)}


@app.get("/api/goodbyes")
def goodbyes(minutes: int = Query(120, le=1440)):
    """Graceful departures: mDNS TTL=0 records and SSDP ssdp:byebye."""
    c = db()
    since = time.time() - minutes * 60
    rows = c.execute(
        "SELECT * FROM goodbyes WHERE ts > ? ORDER BY ts DESC LIMIT 200", (since,)
    ).fetchall()
    return {"goodbyes": [{**dict(r), "client": unifi.lookup(mac=r["src_mac"], ip=r["src_ip"])} for r in rows]}


@app.get("/api/unifi")
def unifi_status():
    return unifi.status()


@app.get("/api/reflectors")
def reflector_sources():
    """Sources that look like multicast proxies: what each suspicious MAC is,
    how many VLANs/IPs it fronts, how many service names it announces."""
    c = db()
    since = time.time() - 600
    rows = c.execute(
        """SELECT p.src_mac, GROUP_CONCAT(DISTINCT p.src_ip) ips,
                  COUNT(DISTINCT p.vlan) vlans, COUNT(*) pkts,
                  ROUND(AVG(p.ip_ttl),1) avg_ttl,
                  (SELECT COUNT(DISTINCT a.name) FROM answers a
                    WHERE a.src_mac = p.src_mac AND a.ts > ?) names
           FROM packets p WHERE p.ts > ?
           GROUP BY p.src_mac HAVING names >= 3 ORDER BY names DESC""",
        (since, since),
    ).fetchall()
    return {"sources": [{**dict(r), "client": unifi.lookup(mac=r["src_mac"])} for r in rows]}


@app.get("/api/host")
def host_detail(ip: str = "", mac: str = "", minutes: int = Query(1440, ge=1, le=10080)):
    """Per-host drill-down: one device's whole mDNS footprint in a single view.

    mDNS troubleshooting almost always starts from a device — "why can't I see
    this Chromecast?", "what is this IP flooding the VLAN?", "is this host the
    reflector?" — and answering that today means cross-referencing the talkers,
    activity, IGMP, SSDP and alerts panels by hand. This aggregates everything
    the collector has seen from one src_ip/src_mac: an all-time profile with
    first/last-seen bookends, windowed activity counters, the top names it
    queried and answered, IGMP/SSDP/goodbye activity, recent packets and the
    alerts that mention this host. `cond` is one of two fixed column literals
    (never user input); every value is a bound parameter, so the dynamic WHERE
    is not injectable.
    """
    ip = (ip or "").strip()
    mac = (mac or "").strip().lower()
    if not ip and not mac:
        return JSONResponse({"ok": False, "error": "ip or mac required"}, status_code=400)
    # MAC match is case-insensitive: sensors may store either case, and the
    # dashboard passes back the stored spelling. MAC lookups scan regardless
    # (the packets index leads on src_ip), so LOWER() costs nothing here.
    cond = "src_ip = ?" if ip else "LOWER(src_mac) = ?"
    val = ip or mac
    c = db()
    since = time.time() - minutes * 60
    wcond = cond + " AND ts > ?"
    wp = (val, since)

    # All-time profile + bookends (COUNT(*) always returns a row; MIN/MAX(ts)
    # and AVG are NULL when the host has no packets yet).
    prof = c.execute(
        "SELECT COUNT(*) total, COALESCE(SUM(is_response),0) responses,"
        " COUNT(*) - COALESCE(SUM(is_response),0) queries,"
        " ROUND(AVG(ip_ttl),1) avg_ttl, COALESCE(SUM(ip_ttl != 255),0) ttl_not_255,"
        " MIN(ts) first_seen, MAX(ts) last_seen, COUNT(DISTINCT vlan) vlans"
        " FROM packets WHERE " + cond, (val,)).fetchone()
    # Identities: every IP/MAC/VLAN combination this host has been seen on.
    ident = c.execute(
        "SELECT src_ip, src_mac, GROUP_CONCAT(DISTINCT vlan) vlans, COUNT(*) n"
        " FROM packets WHERE " + cond + " GROUP BY src_ip, src_mac ORDER BY n DESC LIMIT 8",
        (val,)).fetchall()
    # Windowed activity counters + top names.
    act = c.execute(
        "SELECT COUNT(*) pkts, COALESCE(SUM(is_response),0) responses,"
        " COUNT(*) - COALESCE(SUM(is_response),0) queries FROM packets WHERE " + wcond,
        wp).fetchone()
    top_q = c.execute(
        "SELECT name, COUNT(*) n FROM questions WHERE " + wcond +
        " GROUP BY name ORDER BY n DESC LIMIT 8", wp).fetchall()
    top_a = c.execute(
        "SELECT name, COUNT(*) n FROM answers WHERE " + wcond +
        " GROUP BY name ORDER BY n DESC LIMIT 8", wp).fetchall()
    igmp = c.execute("SELECT COUNT(*) n FROM igmp_events WHERE " + wcond, wp).fetchone()["n"]
    ssdp = c.execute("SELECT COUNT(*) n FROM ssdp_events WHERE " + wcond, wp).fetchone()["n"]
    goodbyes = c.execute(
        "SELECT proto, what, COUNT(*) n FROM goodbyes WHERE " + wcond +
        " GROUP BY proto, what ORDER BY n DESC LIMIT 8", wp).fetchall()
    recent = c.execute(
        "SELECT ts, vlan, src_ip, is_response, ip_ttl FROM packets WHERE " + wcond +
        " ORDER BY ts DESC LIMIT ?", wp + (25,)).fetchall()

    # Related alerts: alerts() embeds src_ip/src_mac inside its detail strings.
    # Token-match the host so e.g. 192.168.1.1 does not match 192.168.1.10.
    related = []
    for a in alerts()["alerts"]:
        d = a["detail"]
        toks = d.replace("(", " ").replace(")", " ").replace(",", " ").replace("/", " ").split()
        hit = (bool(ip) and any(t.strip(".:") == ip for t in toks)) or \
              (bool(mac) and mac in d.lower())
        if hit:
            related.append(a)

    primary_ip = (ident[0]["src_ip"] if ident else ip) or None
    primary_mac = (ident[0]["src_mac"] if ident else mac) or None
    client = unifi.lookup(mac=primary_mac, ip=primary_ip)
    return {
        "ip": primary_ip,
        "mac": primary_mac,
        "client": client,
        "window_minutes": minutes,
        "all_time": dict(prof) if prof else {},
        "window": dict(act) if act else {},
        "identities": [dict(r) for r in ident],
        "igmp_events": igmp,
        "ssdp_events": ssdp,
        "top_queried": [dict(r) for r in top_q],
        "top_answered": [dict(r) for r in top_a],
        "goodbyes": [dict(r) for r in goodbyes],
        "recent": [dict(r) for r in recent],
        "alerts": related,
    }


# ---------- dashboard ----------

STATIC = os.path.join(os.path.dirname(__file__), "static")


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


app.mount("/static", StaticFiles(directory=STATIC), name="static")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        app,
        host=os.environ.get("BIND_HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", "8053")),
    )
