#!/usr/bin/env python3
"""Optional UniFi controller enrichment.

Polls the controller's client list on a timer and keeps a MAC/IP -> client
record cache the API endpoints use to label talkers, group members and UPnP
devices with their UniFi name, AP/switch and network.

Two auth modes, tried in order:

1. UNIFI_API_KEY — keys created on UniFi OS Settings -> Control Plane ->
   Integrations authenticate the official Integration API
   (/proxy/network/integration/v1/...). Requires recent UniFi OS/Network
   app; the same key is also tried against the classic stat/sta endpoint
   as a fallback (accepted on some firmware).
2. UNIFI_USER + UNIFI_PASS — a local UniFi account logs in via
   /api/auth/login and the classic /api/s/<site>/stat/sta endpoint is used
   (works on every firmware, needs a real login account).

Environment:
    UNIFI_HOST          e.g. https://192.168.1.1   (no trailing path)
    UNIFI_API_KEY       integrations-page API key          (optional)
    UNIFI_USER          local account username             (optional)
    UNIFI_PASS          local account password             (optional)
    UNIFI_SITE          site slug or display name          (default: default)
    UNIFI_POLL_SECONDS  poll interval                      (default: 60)
    UNIFI_CA_BUNDLE     PEM bundle to trust for the controller's cert (optional;
                        keeps TLS verification ON — the secure way to handle a
                        self-signed controller)
    UNIFI_TLS_VERIFY    "false" disables controller TLS verification (default:
                        true). Insecure — credentials travel unverified.

Everything is a no-op when no credentials are configured.
"""

import http.cookiejar
import json
import logging
import os
import ssl
import threading
import time
import urllib.parse
import urllib.request

UNIFI_HOST = os.environ.get("UNIFI_HOST", "").rstrip("/")
UNIFI_API_KEY = os.environ.get("UNIFI_API_KEY", "")
UNIFI_USER = os.environ.get("UNIFI_USER", "")
UNIFI_PASS = os.environ.get("UNIFI_PASS", "")
UNIFI_SITE = os.environ.get("UNIFI_SITE", "default")
POLL_SECONDS = float(os.environ.get("UNIFI_POLL_SECONDS", "60"))

# TLS verification for the controller connection is ON by default. UniFi
# controllers ship self-signed certs, so either point UNIFI_CA_BUNDLE at the
# controller's CA (keeps verification on — preferred), or set
# UNIFI_TLS_VERIFY=false to disable it (insecure: the API key / login
# credentials then travel unverified).
UNIFI_TLS_VERIFY = (
    os.environ.get("UNIFI_TLS_VERIFY", "true").strip().lower()
    not in ("0", "false", "no", "off")
)
UNIFI_CA_BUNDLE = os.environ.get("UNIFI_CA_BUNDLE", "")
_tls_warned = False
log = logging.getLogger("mdns.unifi")

_cache = {"by_mac": {}, "by_ip": {}, "updated": 0.0, "count": 0, "error": None,
          "site": None, "opener": None, "mode": None, "networks": []}
_lock = threading.Lock()


def enabled() -> bool:
    return bool(UNIFI_HOST and (UNIFI_API_KEY or (UNIFI_USER and UNIFI_PASS)))


def _ssl_ctx():
    """TLS context for the controller connection.

    Verifies by default. UniFi controllers ship self-signed certs, so either:
      - point UNIFI_CA_BUNDLE at the controller's CA/cert (verification stays
        ON — the secure way to handle a self-signed controller), or
      - set UNIFI_TLS_VERIFY=false to disable verification (insecure: the API
        key / login credentials then travel unverified — not recommended).
    """
    global _tls_warned
    if not UNIFI_TLS_VERIFY:
        # Verification is explicitly off: don't load a CA bundle at all, so a
        # stale/bad UNIFI_CA_BUNDLE can't break the disabled-verification path.
        if not _tls_warned:
            log.warning("UNIFI_TLS_VERIFY=false — controller TLS verification "
                        "DISABLED; API key / login credentials travel unverified")
            _tls_warned = True
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    try:
        return ssl.create_default_context(cafile=UNIFI_CA_BUNDLE or None)
    except OSError as e:
        # Almost always a missing/unreadable UNIFI_CA_BUNDLE. Fail loudly with
        # an actionable message (still an OSError, so it fails closed) instead
        # of a bare "[Errno 2]" that gives the operator nothing to act on.
        target = repr(UNIFI_CA_BUNDLE) if UNIFI_CA_BUNDLE else "the system CA bundle"
        raise OSError(
            f"could not load TLS CA bundle ({target}): {e}. Fix the path, or set "
            "UNIFI_TLS_VERIFY=false to disable verification."
        ) from e


def _get(url, opener=None):
    headers = {"Accept": "application/json"}
    if UNIFI_API_KEY:
        headers["X-API-KEY"] = UNIFI_API_KEY
    req = urllib.request.Request(url, headers=headers)
    if opener is None:
        with urllib.request.urlopen(req, timeout=8, context=_ssl_ctx()) as r:
            return json.loads(r.read())
    with opener.open(req, timeout=8) as r:
        return json.loads(r.read())


def _resolve_site_key():
    """UNIFI_SITE may be the API slug ('default') or display name
    ('EMF UDM'). Resolve via self/sites to the slug."""
    if _cache["site"]:
        return _cache["site"]
    for base in ("/proxy/network", ""):
        try:
            data = _get(f"{UNIFI_HOST}{base}/api/self/sites")
            for s in data.get("data", []):
                if s.get("name") == UNIFI_SITE or (s.get("desc") or "").lower() == UNIFI_SITE.lower():
                    _cache["site"] = s["name"]
                    return s["name"]
            break
        except Exception:
            continue
    return UNIFI_SITE


def _login_opener():
    """Cookie-jar opener logged in via /api/auth/login (local account)."""
    if _cache["opener"]:
        return _cache["opener"]
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj),
        urllib.request.HTTPSHandler(context=_ssl_ctx()),
    )
    req = urllib.request.Request(
        f"{UNIFI_HOST}/api/auth/login",
        data=json.dumps({"username": UNIFI_USER, "password": UNIFI_PASS}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with opener.open(req, timeout=8) as r:
        r.read()
    _cache["opener"] = opener
    return opener


def _fetch_networks(url, vlan_key, opener=None, paginated=False):
    offset = 0
    networks = []
    try:
        while True:
            page_url = f"{url}?offset={offset}&limit=100" if paginated else url
            page = _get(page_url, opener=opener)
            rows = page.get("data", [])
            for row in rows:
                vlan = row.get(vlan_key)
                if (vlan is None and not paginated and row.get("purpose") == "corporate"
                        and row.get("vlan_enabled") is False):
                    vlan = 1
                if row.get("enabled") is not False and str(vlan).isdigit() and 1 <= int(vlan) <= 4094:
                    networks.append({"vlan": int(vlan), "name": row.get("name")})
            offset += len(rows)
            if not paginated or not rows or offset >= page.get("totalCount", offset):
                return networks
    except Exception as e:
        log.debug("UniFi network inventory unavailable: %s", e)
        return None


def _fetch_integration():
    """Official Integration API — the surface integrations-page keys are for."""
    sites = _get(f"{UNIFI_HOST}/proxy/network/integration/v1/sites").get("data", [])
    if not sites:
        raise RuntimeError("no sites returned")
    site = None
    for s in sites:
        if s.get("name") == UNIFI_SITE or (s.get("desc") or "").lower() == UNIFI_SITE.lower() or s.get("meta", {}).get("desc") == UNIFI_SITE:
            site = s
            break
    site = site or sites[0]
    _cache["site"] = site.get("id") or site.get("name")
    site_url = f"{UNIFI_HOST}/proxy/network/integration/v1/sites/{_cache['site']}"
    data = _get(f"{site_url}/clients")
    out = []
    for cl in data.get("data", []):
        out.append({
            "name": cl.get("name") or cl.get("hostname") or "",
            "ap": cl.get("uplinkDeviceName") or cl.get("uplink_device_name") or cl.get("ap_name"),
            "network": cl.get("networkName") or cl.get("network"),
            "essid": cl.get("essid"),
            "wired": cl.get("isWired") if "isWired" in cl else cl.get("type") == "WIRED",
            "ip": cl.get("ipAddress") or cl.get("ip"),
            "mac": cl.get("macAddress") or cl.get("mac"),
        })
    return out, _fetch_networks(f"{site_url}/networks", "vlanId", paginated=True)


def _fetch_classic(opener=None):
    """Classic Network API stat/sta."""
    site = urllib.parse.quote(_resolve_site_key(), safe="")
    for base in ("/proxy/network", ""):
        url = f"{UNIFI_HOST}{base}/api/s/{site}/stat/sta"
        try:
            data = _get(url, opener=opener)
            clients = [{
                "name": cl.get("name") or cl.get("hostname") or "",
                "ap": cl.get("ap_name") or cl.get("last_uplink_name") or cl.get("uplink_name"),
                "network": cl.get("network"),
                "essid": cl.get("essid"),
                "wired": cl.get("is_wired"),
                "ip": cl.get("ip"),
                "mac": (cl.get("mac") or "").lower(),
            } for cl in data.get("data", [])]
            networks = _fetch_networks(f"{UNIFI_HOST}{base}/api/s/{site}/rest/networkconf",
                                       "vlan", opener=opener)
            return clients, networks
        except Exception:
            continue
    raise RuntimeError("stat/sta unreachable")


def _fetch_clients():
    errs = []
    if UNIFI_API_KEY:
        try:
            return _fetch_integration()
        except Exception as e:
            errs.append(f"integration API: {e}")
        try:
            return _fetch_classic()
        except Exception as e:
            errs.append(f"classic API w/ key: {e}")
    if UNIFI_USER and UNIFI_PASS:
        try:
            return _fetch_classic(opener=_login_opener())
        except Exception as e:
            _cache["opener"] = None  # force re-login next poll (expired session)
            errs.append(f"classic API w/ login: {e}")
    raise RuntimeError("; ".join(errs) if errs else "no credentials configured")


def _poll():
    while True:
        try:
            clients, networks = _fetch_clients()
            by_mac, by_ip = {}, {}
            for rec in clients:
                m = (rec.pop("mac", None) or "").lower()
                if m:
                    by_mac[m] = rec
                if rec.get("ip"):
                    by_ip[rec["ip"]] = rec
            with _lock:
                _cache.update(
                    {"by_mac": by_mac, "by_ip": by_ip,
                     "updated": time.time(), "count": len(clients), "error": None}
                )
                if networks is not None:
                    _cache["networks"] = networks
        except Exception as e:
            msg = str(e)
            if "CERTIFICATE_VERIFY_FAILED" in msg or "certificate verify failed" in msg.lower():
                msg += (" (set UNIFI_CA_BUNDLE to your controller's CA to keep "
                        "verification on, or UNIFI_TLS_VERIFY=false to disable it)")
            with _lock:
                _cache["error"] = msg
        time.sleep(POLL_SECONDS)


def start():
    if enabled():
        threading.Thread(target=_poll, daemon=True).start()


def lookup(mac=None, ip=None):
    """Return the UniFi client record for a MAC or IP, else None."""
    with _lock:
        if mac:
            rec = _cache["by_mac"].get(mac.lower())
            if rec:
                return rec
        if ip:
            return _cache["by_ip"].get(ip)
    return None


def networks():
    with _lock:
        return [dict(network) for network in _cache["networks"]]


def status() -> dict:
    with _lock:
        return {
            "enabled": enabled(),
            "host": UNIFI_HOST if enabled() else "",
            "clients": _cache["count"],
            "updated": _cache["updated"] or None,
            "error": _cache["error"],
        }
