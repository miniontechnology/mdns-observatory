"""Contract tests for the per-host drill-down endpoint GET /api/host.

/api/host is the troubleshooting pivot: given one IP or MAC it returns that
device's whole mDNS footprint in one view — all-time profile (volume, TTL
health, VLAN spread, first/last seen), windowed counters, top names it
queried/answered, IGMP/SSDP/goodbye activity, a recent packet sample, and the
alerts that mention it. These tests pin that contract so the dashboard's
host drill-down cannot silently regress.
"""
import importlib
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "collector"))

_ENV_KEYS = (
    "DB_PATH", "SENSOR_TOKEN", "DASHBOARD_AUTH", "ALLOWED_HOSTS",
    "DASHBOARD_TOKEN", "UNIFI_HOST",
)


@pytest.fixture()
def client(tmp_path):
    """A fresh app bound to a throwaway DB (token-authenticated ingest, no UniFi).

    DB_PATH must be set before `app` is imported (it is read at import time),
    so the module is imported fresh per test and restored afterwards.
    """
    saved = {k: os.environ.get(k) for k in _ENV_KEYS}
    os.environ["DB_PATH"] = str(tmp_path / "test.db")
    os.environ["SENSOR_TOKEN"] = "test-token"
    for k in ("DASHBOARD_TOKEN", "UNIFI_HOST"):
        os.environ.pop(k, None)
    os.environ["DASHBOARD_AUTH"] = "off"
    os.environ["ALLOWED_HOSTS"] = "testserver"
    sys.modules.pop("app", None)
    app_mod = importlib.import_module("app")
    from fastapi.testclient import TestClient
    try:
        # context manager fires startup -> init_db() creates the schema
        with TestClient(app_mod.app) as c:
            yield c
    finally:
        for k in _ENV_KEYS:
            prior = saved[k]
            if prior is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prior
        sys.modules.pop("app", None)


def _ingest(client, events):
    r = client.post("/api/events", json={
        "sensor_id": "test-sensor", "interface": "eth0", "events": events},
        headers={"X-Sensor-Token": "test-token"})
    assert r.status_code == 200, r.text
    return r.json()


def _mdns(ip, mac, ttl=255, is_response=1, questions=None, answers=None, vlan=1):
    return {
        "kind": "mdns", "vlan": vlan, "src_ip": ip, "src_mac": mac,
        "ip_ttl": ttl, "is_response": is_response, "size": 100,
        "questions": questions or [], "answers": answers or [], "ts": time.time(),
    }


def test_host_requires_ip_or_mac(client):
    assert client.get("/api/host").status_code == 400


def test_host_profile_and_counters(client):
    _ingest(client, [
        _mdns("192.168.1.50", "aa:bb:cc:dd:ee:ff", is_response=1,
              questions=[{"name": "printer._http._tcp.local", "qtype": "PTR", "unicast_wanted": 0}],
              answers=[{"name": "printer._http._tcp.local", "rtype": "PTR", "ttl": 120,
                        "rdata": "canon", "section": "answer"}]),
        _mdns("192.168.1.50", "aa:bb:cc:dd:ee:ff", is_response=0,
              questions=[{"name": "home.local", "qtype": "A", "unicast_wanted": 0}]),
    ])
    d = client.get("/api/host", params={"ip": "192.168.1.50"}).json()
    assert d["ip"] == "192.168.1.50"
    assert d["mac"] == "aa:bb:cc:dd:ee:ff"
    assert d["all_time"]["total"] == 2
    assert d["all_time"]["queries"] == 1
    assert d["all_time"]["responses"] == 1
    assert d["all_time"]["ttl_not_255"] == 0
    assert d["window"]["pkts"] == 2
    names = {q["name"] for q in d["top_queried"]}
    assert {"printer._http._tcp.local", "home.local"} <= names
    assert d["top_answered"][0]["name"] == "printer._http._tcp.local"
    assert len(d["recent"]) == 2


def test_host_mac_lookup_is_case_insensitive(client):
    # A sensor that stores the MAC upper-case must still be reachable by the
    # lower-case spelling the dashboard sends (LOWER(src_mac) match).
    _ingest(client, [_mdns("10.0.0.5", "AA:BB:CC:11:22:33")])
    d = client.get("/api/host", params={"mac": "aa:bb:cc:11:22:33"}).json()
    assert d["ip"] == "10.0.0.5"
    assert d["all_time"]["total"] == 1


def test_host_unknown_ip_is_empty_not_error(client):
    r = client.get("/api/host", params={"ip": "10.99.99.99"})
    assert r.status_code == 200
    d = r.json()
    assert d["all_time"]["total"] == 0
    assert d["recent"] == []
    assert d["alerts"] == []


def test_host_ttl_anomaly_is_flagged(client):
    # A host that never sends TTL=255 is the reflector/proxy signal; the alert
    # that mentions it must surface in the host's related-alerts list.
    _ingest(client, [_mdns("192.168.1.99", "11:22:33:44:55:66", ttl=60, is_response=1,
              answers=[{"name": "evil.local", "rtype": "A", "ttl": 2,
                        "rdata": "10.0.0.1", "section": "answer"}])])
    d = client.get("/api/host", params={"ip": "192.168.1.99"}).json()
    assert d["all_time"]["ttl_not_255"] == 1
    assert any("192.168.1.99" in a["detail"] for a in d["alerts"])


def test_host_goodbye_recorded(client):
    _ingest(client, [
        _mdns("192.168.1.50", "aa:bb:cc:dd:ee:ff"),
        # SSDP graceful departure
        {"kind": "ssdp", "vlan": 1, "src_ip": "192.168.1.50", "src_mac": "aa:bb:cc:dd:ee:ff",
         "method": "NOTIFY", "st": "upnp:rootdevice", "usn": "uuid:x::upnp:rootdevice",
         "nts": "ssdp:byebye"},
    ])
    d = client.get("/api/host", params={"ip": "192.168.1.50"}).json()
    assert any(g["proto"] == "ssdp" for g in d["goodbyes"])


def test_host_window_limits_recent(client):
    # minutes=1 window must not count packets older than the window.
    old = time.time() - 7200  # 2 hours ago
    _ingest(client, [
        {**_mdns("192.168.1.50", "aa:bb:cc:dd:ee:ff"), "ts": old},
        _mdns("192.168.1.50", "aa:bb:cc:dd:ee:ff"),  # now
    ])
    d = client.get("/api/host", params={"ip": "192.168.1.50", "minutes": 60}).json()
    assert d["all_time"]["total"] == 2       # all-time sees both
    assert d["window"]["pkts"] == 1          # 60-min window sees only the recent one