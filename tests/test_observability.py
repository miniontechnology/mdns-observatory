"""Observability extras introduced with the housekeeping/UI/security pass.

Covers three things the dashboard now relies on but that had no contract test:

* the sensor capture counters (``stats``) round-tripping through ingest and
  heartbeat into ``GET /api/status`` — the "is my sensor dropping frames?"
  signal shown on the sensor pill;
* the ``hosts[]`` list the alert endpoints now carry so the dashboard can link
  an alert straight to the offending device's drill-down;
* the pruned API surface (``packets_1m``, ``status.unifi``, ``memberships.left``,
  ``alerts.generated_at``) staying gone, so the UI never re-grows a dependency
  on a field nothing renders.
"""
import importlib
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "collector"))

_ENV_KEYS = ("DB_PATH", "SENSOR_TOKEN", "DASHBOARD_TOKEN", "UNIFI_HOST")


@pytest.fixture()
def client(tmp_path):
    """Fresh app on a throwaway DB with auth disabled (open ingest + dashboard)."""
    saved = {k: os.environ.get(k) for k in _ENV_KEYS}
    os.environ["DB_PATH"] = str(tmp_path / "test.db")
    for k in ("SENSOR_TOKEN", "DASHBOARD_TOKEN", "UNIFI_HOST"):
        os.environ.pop(k, None)
    sys.modules.pop("app", None)
    app_mod = importlib.import_module("app")
    from fastapi.testclient import TestClient
    try:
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


def _ingest(client, events, sensor_id="test-sensor", interface="eth0", stats=None):
    body = {"sensor_id": sensor_id, "interface": interface, "events": events}
    if stats is not None:
        body["stats"] = stats
    r = client.post("/api/events", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def _mdns(ip, mac, ttl=255, is_response=1, questions=None, answers=None, vlan=1):
    return {
        "kind": "mdns", "vlan": vlan, "src_ip": ip, "src_mac": mac,
        "ip_ttl": ttl, "is_response": is_response, "size": 100,
        "questions": questions or [], "answers": answers or [], "ts": time.time(),
    }


# --- sensor capture stats ---------------------------------------------------

def test_sensor_stats_roundtrip(client):
    """A stats block on ingest is stored and surfaced by /api/status."""
    _ingest(client, [_mdns("192.168.1.50", "aa:bb:cc:dd:ee:ff")],
            stats={"dropped": 3, "parse_errors": 1, "sent": 42})
    st = client.get("/api/status").json()
    sensor = next(s for s in st["sensors"] if s["sensor_id"] == "test-sensor")
    assert sensor["dropped"] == 3
    assert sensor["parse_errors"] == 1
    assert sensor["sent"] == 42
    assert sensor["stats_ts"] is not None


def test_sensor_stats_absent_does_not_clobber(client):
    """An older sensor that sends no stats leaves stored counters untouched."""
    _ingest(client, [_mdns("192.168.1.50", "aa:bb:cc:dd:ee:ff")],
            stats={"dropped": 5, "parse_errors": 0, "sent": 10})
    _ingest(client, [_mdns("192.168.1.51", "aa:bb:cc:dd:ee:01")])  # no stats key
    st = client.get("/api/status").json()
    sensor = next(s for s in st["sensors"] if s["sensor_id"] == "test-sensor")
    assert sensor["dropped"] == 5   # preserved, not reset to NULL/0
    assert sensor["sent"] == 10


def test_sensor_stats_via_heartbeat(client):
    """An idle sensor reports counters on the heartbeat, not just on ingest."""
    client.post("/api/heartbeat", json={"sensor_id": "idle", "interface": "eth0"})
    st = client.get("/api/status").json()
    sensor = next(s for s in st["sensors"] if s["sensor_id"] == "idle")
    assert sensor["stats_ts"] is None  # liveness only, no stats yet

    client.post("/api/heartbeat", json={"sensor_id": "idle", "interface": "eth0",
                                        "stats": {"dropped": 0, "parse_errors": 2, "sent": 7}})
    st = client.get("/api/status").json()
    sensor = next(s for s in st["sensors"] if s["sensor_id"] == "idle")
    assert sensor["sent"] == 7
    assert sensor["parse_errors"] == 2
    assert sensor["stats_ts"] is not None


# --- alert host links -------------------------------------------------------

def test_ttl_alert_carries_hosts(client):
    """A TTL-anomaly alert carries hosts[] so the dashboard can link the device."""
    _ingest(client, [_mdns("192.168.1.99", "11:22:33:44:55:66", ttl=60)])
    alerts = client.get("/api/alerts").json()["alerts"]
    ttl_alerts = [a for a in alerts if a["kind"] == "ttl_not_255"]
    assert ttl_alerts, "expected a ttl_not_255 alert for a TTL=60 source"
    a = ttl_alerts[0]
    assert a.get("hosts"), "alert should carry hosts[] for drill-down links"
    assert any(h.get("ip") == "192.168.1.99" for h in a["hosts"])


# --- pruned API surface -----------------------------------------------------

def test_pruned_fields_absent(client):
    """The unused API surface stays gone so the UI can't re-grow a dependency."""
    _ingest(client, [_mdns("192.168.1.50", "aa:bb:cc:dd:ee:ff")])
    assert "packets_1m" not in client.get("/api/summary").json()
    assert "unifi" not in client.get("/api/status").json()
    assert "left" not in client.get("/api/memberships").json()
    assert "generated_at" not in client.get("/api/alerts").json()