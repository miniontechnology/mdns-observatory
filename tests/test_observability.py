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
import json
import os
import sqlite3
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "collector"))

_ENV_KEYS = (
    "DB_PATH", "SENSOR_TOKEN", "DASHBOARD_TOKEN", "DASHBOARD_AUTH",
    "ALLOWED_HOSTS", "UNIFI_HOST",
)


_SENSOR_HEADERS = {"X-Sensor-Token": "test-token", "Content-Type": "application/json"}


@pytest.fixture()
def client(tmp_path):
    """Fresh app on a throwaway DB with token-authenticated ingest."""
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
    r = client.post("/api/events", json=body, headers={"X-Sensor-Token": "test-token"})
    assert r.status_code == 200, r.text
    return r.json()


def _mdns(ip, mac, ttl=255, is_response=1, questions=None, answers=None, vlan=1):
    return {
        "kind": "mdns", "vlan": vlan, "src_ip": ip, "src_mac": mac,
        "ip_ttl": ttl, "is_response": is_response, "size": 100,
        "questions": questions or [], "answers": answers or [], "ts": time.time(),
    }


_INSTANCE = "Living Room._sonos._tcp.local."
_HOST = "speaker.local."


def _rr(name, rtype, rdata, ttl=120):
    record = {"name": name, "rtype": rtype, "rdata": rdata, "section": "answer"}
    if ttl is not None:
        record["ttl"] = ttl
    return record


def _announcement(vlan, ts, address="192.0.2.50", ttl=120):
    event = _mdns(address, "aa:bb:cc:dd:ee:ff", vlan=vlan, answers=[
        _rr("_sonos._tcp.local.", "PTR", _INSTANCE, ttl),
        _rr(_INSTANCE, "SRV", f"{_HOST}:1400 (pri=0,w=0)"),
        _rr(_INSTANCE, "TXT", "model=Demo"),
        _rr(_HOST, "A", address),
        _rr(_HOST, "AAAA", "2001:db8::50"),
    ])
    return {**event, "ts": ts}


def test_catalog_keeps_sightings_and_addresses_scoped(client):
    assert client.get("/api/services").json() == {"services": []}
    now = time.time()
    for sensor_id, vlan, address in (
        ("east", 10, "192.0.2.50"), ("east", 20, "192.0.2.51"), ("west", 10, "192.0.2.52"),
    ):
        result = _ingest(client, [_announcement(vlan, now, address)], sensor_id=sensor_id)
        assert result["accepted"] == 1

    service, = client.get("/api/services").json()["services"]
    assert service["instance"] == _INSTANCE.rstrip(".")
    assert service["type"] == "_sonos._tcp.local"
    assert service["host"] == _HOST.rstrip(".")
    assert service["port"] == 1400
    assert service["txt"] == "model=Demo"
    assert service["gone"] == 0 and not service["stale"]
    assert service["addresses"] == ["192.0.2.50", "2001:db8::50"]
    assert {
        (s["sensor_id"], s["vlan"]): s["addresses"] for s in service["sightings"]
    } == {
        ("east", 10): ["192.0.2.50", "2001:db8::50"],
        ("east", 20): ["192.0.2.51", "2001:db8::50"],
        ("west", 10): ["192.0.2.52", "2001:db8::50"],
    }
    assert client.get("/api/summary").json()["services_24h"] == 1


@pytest.mark.parametrize("ptr_order", [(0, 1), (1, 0), (1,)])
def test_catalog_uses_base_type_for_subtype_ptrs(client, ptr_order):
    base_type = "_airplay._tcp.local."
    instance = f"Living Room.{base_type}"
    records = [_rr(base_type, "PTR", instance), _rr("_tv._sub." + base_type, "PTR", instance)]
    event = _mdns("192.0.2.50", "aa:bb:cc:dd:ee:ff", answers=[records[i] for i in ptr_order])
    _ingest(client, [event])

    service, = client.get("/api/services").json()["services"]
    assert service["type"] == base_type.rstrip(".")
    result = client.get("/api/map/matrix", params={"service_type": base_type}).json()
    assert result["service_types"] == [base_type.rstrip(".")]
    assert [row["instance"] for row in result["services"]] == [instance.rstrip(".")]


def test_subtype_browse_query_checks_catalog_for_base_type(client):
    known = "_tv._sub._airplay._tcp.local."
    unknown = "_printer._sub._ipp._tcp.local."
    event = _mdns("192.0.2.50", "aa:bb:cc:dd:ee:ff", is_response=0, questions=[
        {"name": name, "qtype": "PTR"} for name in (known, unknown)
    ])
    assert _ingest(client, [event] * 61)["accepted"] == 61
    assert not any(q["known_answer"] for q in client.get("/api/questions").json()["questions"])

    advertisement = _mdns("192.0.2.51", "aa:bb:cc:dd:ee:aa", answers=[
        _rr(known, "PTR", "Living Room._airplay._tcp.local."),
    ])
    _ingest(client, [advertisement])

    questions = client.get("/api/questions").json()["questions"]
    assert {q["name"]: q["known_answer"] for q in questions} == {known: True, unknown: False}
    alert, = [a for a in client.get("/api/alerts").json()["alerts"] if a["kind"] == "unanswered_queries"]
    assert unknown in alert["detail"]


def test_expired_srv_endpoint_does_not_outlive_active_ptr(client):
    event = _announcement(10, time.time() - 30)
    event["answers"][1]["ttl"] = 20
    _ingest(client, [event])

    service, = client.get("/api/services").json()["services"]
    assert not service["stale"]
    assert (service["host"], service["port"], service["addresses"]) == (None, None, [])
    row, = client.get("/api/map/matrix").json()["services"]
    assert row["cells"]["vlan:10"]["status"] == "active"
    assert (row["host"], row["primary_ip"], row["cells"]["vlan:10"]["addresses"]) == (None, None, [])

    _ingest(client, [_announcement(10, time.time())])
    service, = client.get("/api/services").json()["services"]
    assert (service["host"], service["port"], service["addresses"]) == (
        _HOST.rstrip("."), 1400, ["192.0.2.50", "2001:db8::50"],
    )


def test_primary_service_sighting_prefers_an_active_live_endpoint(client):
    now = time.time()
    expired_endpoint = _announcement(20, now - 30, "192.0.2.51")
    expired_endpoint["answers"][1]["ttl"] = 20
    stale_service = _announcement(30, now - 10, "192.0.2.52", ttl=5)
    _ingest(client, [_announcement(10, now - 60), expired_endpoint, stale_service])

    service, = client.get("/api/services").json()["services"]
    assert (service["vlan"], service["host"], service["addresses"]) == (
        10, _HOST.rstrip("."), ["192.0.2.50", "2001:db8::50"],
    )
    row, = client.get("/api/map/matrix").json()["services"]
    assert (row["host"], row["primary_ip"]) == (_HOST.rstrip("."), "192.0.2.50")
    assert row["cells"]["vlan:20"]["status"] == "active"
    assert row["cells"]["vlan:20"]["addresses"] == []
    assert row["cells"]["vlan:30"]["status"] == "stale"


def test_catalog_record_expiration_and_missing_ttl(client):
    now = time.time()
    _ingest(client, [_announcement(10, now - 130), _announcement(20, now - 130, ttl=None)])
    _ingest(client, [{"kind": "mdns", "src_ip": "192.0.2.50", "src_mac": "aa:bb:cc:dd:ee:ff",
                      "vlan": 10, "is_response": True, "ts": now,
                      "answers": [_rr(_INSTANCE, "TXT", "model=Updated")]}])
    service, = client.get("/api/services").json()["services"]
    sightings = {s["vlan"]: s for s in service["sightings"]}
    assert sightings[10]["ttl"] == 120 and sightings[10]["stale"]
    assert sightings[10]["expires_at"] == pytest.approx(now - 10)
    assert sightings[10]["addresses"] == []
    assert sightings[20]["ttl"] is None and not sightings[20]["stale"]
    assert sightings[20]["expires_at"] == pytest.approx(now + 4370)
    assert service["vlan"] == 20 and not service["stale"]


def test_catalog_goodbye_and_replays_are_scoped(client):
    now = time.time()
    initial = _announcement(10, now - 10)
    _ingest(client, [initial, _announcement(20, now - 10)])
    goodbye = {**initial, "ts": now - 5,
               "answers": [_rr("_sonos._tcp.local.", "PTR", _INSTANCE, 0)]}
    _ingest(client, [goodbye, initial, _announcement(10, now - 5)])
    service, = client.get("/api/services").json()["services"]
    assert service["vlan"] == 20 and service["gone"] == 0
    assert {s["vlan"]: s["gone"] for s in service["sightings"]} == {10: 1, 20: 0}
    assert len(client.get("/api/goodbyes").json()["goodbyes"]) == 1

    _ingest(client, [_announcement(10, now), goodbye])
    service, = client.get("/api/services").json()["services"]
    assert service["vlan"] == 10 and service["gone"] == 0
    assert all(not s["gone"] for s in service["sightings"])


def test_catalog_migrates_legacy_service_with_record_ttl_fallback(client):
    app = sys.modules["app"]
    now = time.time()
    with app.db() as db:
        db.execute("""CREATE TABLE services (
            instance TEXT, type TEXT, host TEXT, port INTEGER, txt TEXT,
            first_seen REAL, last_seen REAL, sensor_id TEXT, vlan INTEGER, gone INTEGER
        )""")
        db.execute("INSERT INTO services VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (
            _INSTANCE.rstrip("."), "_sonos._tcp.local", _HOST.rstrip("."), 1400,
            "model=Demo", now - 100, now - 10, "legacy", 10, 1,
        ))
    app.init_db()
    app.init_db()

    service, = client.get("/api/services").json()["services"]
    assert service["gone"] == 1
    assert service["first_seen"] == now - 100
    assert service["host"] == _HOST.rstrip(".")
    assert service["expires_at"] == now - 10 + 4500
    sighting, = service["sightings"]
    assert (sighting["sensor_id"], sighting["vlan"]) == ("legacy", 10)


def test_memberships_ignore_queries_and_keep_vlan(client):
    group = "224.0.0.251"
    ip = "192.0.2.50"
    now = time.time()

    def event(vlan, action, offset=0):
        return {"kind": "igmp", "src_ip": ip, "src_mac": "aa:bb:cc:dd:ee:ff",
                "vlan": vlan, "ts": now + offset,
                "groups": [{"group": group, "action": action, "record": action}]}

    assert client.get("/api/memberships").json() == {"groups": []}
    _ingest(client, [event(10, "join"), event(10, "query", 1), event(20, "join")])
    assert client.get("/api/memberships").json()["groups"] == [
        {"group": group, "vlan": vlan, "members": 1, "member_ips": [ip], "members_named": [ip]}
        for vlan in (10, 20)
    ]
    _ingest(client, [event(10, "leave"), event(10, "query")])
    assert [g["vlan"] for g in client.get("/api/memberships").json()["groups"]] == [20]


def test_untagged_memberships_keep_sensors_separate(client):
    ip = "192.0.2.50"
    group = "224.0.0.251"
    now = time.time()

    def event(action, ts):
        return {"kind": "igmp", "src_ip": ip, "src_mac": "aa:bb:cc:dd:ee:ff",
                "vlan": 0, "ts": ts, "groups": [{"group": group, "action": action, "record": action}]}

    for sensor_id in ("east", "west"):
        _ingest(client, [event("join", now)], sensor_id=sensor_id)
    groups = client.get("/api/memberships").json()["groups"]
    assert [(g["vlan"], g["sensor_id"], g["member_ips"]) for g in groups] == [
        (0, "east", [ip]), (0, "west", [ip]),
    ]
    _ingest(client, [event("leave", now + 1)], sensor_id="east")
    assert client.get("/api/memberships").json()["groups"] == [groups[1]]


def test_map_matrix_distinguishes_observed_not_observed_and_no_coverage(client, monkeypatch):
    unifi = sys.modules["app"].unifi
    monkeypatch.setattr(unifi, "networks", lambda: [
        {"vlan": 10, "name": "Main"}, {"vlan": 20, "name": "IoT"}, {"vlan": 30, "name": "Guest"},
    ])
    monkeypatch.setattr(unifi, "lookup", lambda ip=None, mac=None: {"name": "Speaker"} if ip else None)
    now = time.time()
    _ingest(client, [_announcement(10, now)], sensor_id="east")
    _ingest(client, [_announcement(10, now, "192.0.2.51")], sensor_id="mirror")
    question = _mdns("192.0.2.3", "aa:bb:cc:dd:ee:01", vlan=20, is_response=0)
    _ingest(client, [question], sensor_id="west")
    client.post("/api/heartbeat", json={"sensor_id": "idle", "interface": "eth0"},
                headers={"X-Sensor-Token": "test-token"})

    result = client.get("/api/map/matrix").json()
    columns = {c["id"]: c for c in result["columns"]}
    assert columns["vlan:10"]["sensor_ids"] == ["east", "mirror"]
    assert columns["vlan:30"]["label"] == "Guest"
    assert columns["vlan:30"]["coverage"] == "no_sensor"
    assert columns["sensor:idle"]["vlan"] is None
    service, = result["services"]
    assert service["host"] == _HOST.rstrip(".")
    assert service["primary_ip"] == "192.0.2.50"
    assert service["client"] == {"name": "Speaker"}
    assert service["cells"]["vlan:10"] == {
        "state": "observed", "status": "active", "last_seen": now, "ttl": 120,
        "addresses": ["192.0.2.50", "192.0.2.51", "2001:db8::50"], "sensor_ids": ["east", "mirror"],
    }
    assert service["cells"]["vlan:20"] == {"state": "not_observed"}
    assert service["cells"]["vlan:30"] == {"state": "no_sensor_coverage"}
    assert result["summary"] == {
        "total_services": 1, "covered_vlans": 2, "uncovered_vlans": 1,
        "multi_vlan_services": 0, "single_vlan_services": 1,
    }

    _ingest(client, [_announcement(20, now)], sensor_id="west")
    result = client.get("/api/map/matrix?search=SPEAKER&service_type=_sonos._tcp.local.").json()
    assert result["summary"]["multi_vlan_services"] == 1
    assert result["services"][0]["cells"]["vlan:20"]["state"] == "observed"
    assert client.get("/api/map/matrix?search=missing").json()["services"] == []


def test_map_matrix_stale_departed_and_window(client):
    now = time.time()
    _ingest(client, [_announcement(10, now - 130), _announcement(20, now - 120)])
    goodbye = _announcement(20, now - 70)
    goodbye["answers"] = [_rr("_sonos._tcp.local.", "PTR", _INSTANCE, 0)]
    _ingest(client, [goodbye])
    service, = client.get("/api/map/matrix").json()["services"]
    assert service["cells"]["vlan:10"]["status"] == "stale"
    assert service["cells"]["vlan:20"]["status"] == "departed"
    assert client.get("/api/map/matrix?include_stale=false").json()["services"] == []
    assert client.get("/api/map/matrix?window=1").json()["services"] == []
    assert client.get("/api/map/matrix?window=0").status_code == 422


def test_map_matrix_keeps_untagged_sensors_separate(client, monkeypatch):
    monkeypatch.setattr(sys.modules["app"].unifi, "networks", lambda: [{"vlan": 1, "name": "Default"}])
    _ingest(client, [_announcement(0, time.time())], sensor_id="east")
    _ingest(client, [_mdns("192.0.2.3", "aa:bb:cc:dd:ee:01", vlan=0)], sensor_id="west")
    data = client.get("/api/map/matrix").json()
    service, = data["services"]
    assert service["cells"]["vlan:1"]["state"] == "no_sensor_coverage"
    assert service["cells"]["sensor:east"]["state"] == "observed"
    assert service["cells"]["sensor:west"]["state"] == "not_observed"
    assert data["summary"]["single_vlan_services"] == 0


def _sonos_ssdp(ip, mac, vlan, port, uuid=None, household=None, method="response"):
    return {
        "kind": "ssdp", "src_ip": ip, "src_mac": mac, "vlan": vlan,
        "sport": port if method == "response" else 50000,
        "dport": 50000 if method == "response" else port, "method": method,
        "st": "urn:schemas-upnp-org:device:ZonePlayer:1", "server": "Linux UPnP/1.0 Sonos",
        "usn": f"uuid:{uuid}::urn:schemas-upnp-org:device:ZonePlayer:1" if uuid else None,
        "rincon": household, "ts": time.time(),
    }


def test_sonos_household_and_ports_persist(client):
    event = _sonos_ssdp("192.0.2.50", "aa:bb:cc:dd:ee:ff", 10, 6969,
                        "RINCON_AABBCCDDEEFF01400", "Sonos_household")
    _ingest(client, [event, {**event, "sport": 1900, "rincon": None}])
    device, = client.get("/api/upnp").json()["devices"]
    assert device["household_id"] == "Sonos_household"
    assert device["discovery_ports"] == [1900, 6969]
    events = {e["discovery_port"]: e for e in client.get("/api/ssdp").json()["events"]}
    assert events[6969]["household_id"] == "Sonos_household"
    assert events[6969]["sport"] == 6969 and events[6969]["dport"] == 50000


def _sonos_mdns(ip, mac, vlan, instance, entries, structured=True):
    hostname = instance.split("@")[0] + ".local."
    txt = _rr(instance, "TXT", " ".join(entries) if structured else json.dumps(entries)[1:-1])
    if structured:
        txt["txt_entries"] = entries
    return _mdns(ip, mac, vlan=vlan, answers=[
        _rr("_sonos._tcp.local.", "PTR", instance),
        _rr(instance, "SRV", f"{hostname}:1443 (pri=0,w=0)"),
        txt,
        _rr(hostname, "A", ip),
    ])


def test_sonos_merges_uuid_and_fallback_aliases_and_reports_split(client, monkeypatch):
    uuid = "RINCON_AABBCCDDEEFF01400"
    mac = "aa:bb:cc:dd:ee:ff"
    ip = "192.0.2.50"
    entries = [
        f"UUID={uuid}", "hhid=Sonos_household", "protovers=1.47.1", "variant=2",
        "bootseq=3", "vers=5", f"location=http://{ip}:1400/xml/device_description.xml",
        "note=Living Room x=y",
    ]
    first = _sonos_mdns(ip, mac, 10, f"{uuid}@Living Room._sonos._tcp.local.", entries)
    reflected = {**first, "vlan": 20, "src_ip": "192.0.2.1", "src_mac": "00:11:22:33:44:55"}
    _ingest(client, [first, reflected])
    _ingest(client, [
        _sonos_ssdp(ip, mac, 10, 1900, uuid.lower(), "Sonos_household"),
        _sonos_ssdp(ip, mac, 10, 6969),
        _sonos_ssdp(ip, mac, 20, 6969, method="m_search"),
    ])
    monkeypatch.setattr(sys.modules["app"].unifi, "lookup",
                        lambda mac=None, ip=None: {"name": "Speaker", "ap": "Den AP"} if mac else None)

    household, = client.get("/api/sonos").json()["households"]
    speaker, = household["speakers"]
    assert household["household_id"] == "Sonos_household"
    assert (speaker["room"], speaker["uuid"], speaker["mac"], speaker["ips"]) == (
        "Living Room", uuid, mac, [ip],
    )
    assert speaker["client"] == {"name": "Speaker", "ap": "Den AP"}
    assert speaker["generation"] == "S2"
    assert speaker["txt"]["note"] == "Living Room x=y"
    assert speaker["txt"]["bootseq"] == "3"
    assert speaker["discovery"] == [
        {"vlan": 10, "channels": ["mdns", "sonos_6969", "ssdp_1900"]},
        {"vlan": 20, "channels": ["mdns"]},
    ]
    assert speaker["cross_vlan_discovery_split"]
    assert speaker["mdns_only_vlans"] == [20]


def test_sonos_does_not_count_untagged_traffic_as_a_cross_vlan_split(client):
    uuid = "RINCON_AABBCCDDEEFF01400"
    mac = "aa:bb:cc:dd:ee:ff"
    ip = "192.0.2.50"
    _ingest(client, [_sonos_mdns(ip, mac, 10, _INSTANCE, [f"uuid={uuid}"])], sensor_id="tagged")
    _ingest(client, [_sonos_ssdp(ip, mac, 0, 1900, uuid)], sensor_id="untagged")
    household, = client.get("/api/sonos").json()["households"]
    speaker, = household["speakers"]
    assert speaker["discovery"] == [
        {"vlan": 0, "channels": ["ssdp_1900"]}, {"vlan": 10, "channels": ["mdns"]},
    ]
    assert not speaker["cross_vlan_discovery_split"]
    assert speaker["mdns_only_vlans"] == speaker["ssdp_only_vlans"] == []


def test_sonos_groups_households_and_keeps_unknown_generation(client):
    assert client.get("/api/sonos").json() == {"window_minutes": 60, "households": []}
    assert client.get("/api/sonos?minutes=0").status_code == 422
    mac = "aa:bb:cc:dd:ee:ff"
    ip = "192.0.2.50"
    _ingest(client, [
        _sonos_mdns(ip, mac, 10, "Sonos-AABBCCDDEEFF._sonos._tcp.local.",
                    ["info=/api/v1/players/RINCON_AABBCCDDEEFF01400/info",
                     "protovers=1.18.9", "vers=1"], structured=False),
        _sonos_ssdp(ip, mac, 10, 1900, "RINCON_AABBCCDDEEFF01400", "Sonos_legacy"),
        _sonos_mdns("192.0.2.51", "aa:bb:cc:dd:ee:01", 10,
                    "Office._sonos._tcp.local.", ["hhid=Sonos_other", "variant=1"]),
        _sonos_mdns("192.0.2.52", "aa:bb:cc:dd:ee:02", 10, "Den._sonos._tcp.local.", []),
    ])
    households = client.get("/api/sonos").json()["households"]
    assert [h["household_id"] for h in households] == ["Sonos_legacy", "Sonos_other", None]
    legacy, = households[0]["speakers"]
    assert legacy["generation"] == "S1"
    assert not legacy["cross_vlan_discovery_split"]
    assert households[1]["speakers"][0]["generation"] is None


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
    client.post("/api/heartbeat", json={"sensor_id": "idle", "interface": "eth0"},
                headers={"X-Sensor-Token": "test-token"})
    st = client.get("/api/status").json()
    sensor = next(s for s in st["sensors"] if s["sensor_id"] == "idle")
    assert sensor["stats_ts"] is None  # liveness only, no stats yet

    client.post("/api/heartbeat", json={"sensor_id": "idle", "interface": "eth0",
                                        "stats": {"dropped": 0, "parse_errors": 2, "sent": 7}},
                headers={"X-Sensor-Token": "test-token"})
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


# --- bounded ingest bodies and event records -------------------------------

def _row_count(table):
    with sqlite3.connect(os.environ["DB_PATH"]) as conn:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def _oversized_body_chunks():
    body = b'{"sensor_id":"test","events":[]}' + b" " * 1100
    yield body[:700]
    yield body[700:]


def test_ingest_rejects_oversized_chunked_body(client, monkeypatch):
    app_mod = sys.modules["app"]
    monkeypatch.setattr(app_mod, "MAX_INGEST_BYTES", 1024)
    original_reader = app_mod._read_json_body
    content_lengths = []

    async def record_content_length(request):
        content_lengths.append(request.headers.get("content-length"))
        return await original_reader(request)

    monkeypatch.setattr(app_mod, "_read_json_body", record_content_length)
    response = client.post("/api/events", content=_oversized_body_chunks(), headers=_SENSOR_HEADERS)

    assert response.status_code == 413
    assert response.json()["error"] == "payload too large"
    assert content_lengths == [None]
    assert _row_count("packets") == 0
    assert _row_count("sensors") == 0


def test_heartbeat_rejects_oversized_chunked_body(client, monkeypatch):
    monkeypatch.setattr(sys.modules["app"], "MAX_INGEST_BYTES", 1024)

    response = client.post("/api/heartbeat", content=_oversized_body_chunks(), headers=_SENSOR_HEADERS)

    assert response.status_code == 413
    assert response.json()["error"] == "payload too large"
    assert _row_count("sensors") == 0


def test_ingest_rejects_invalid_content_length(client):
    response = client.post(
        "/api/events", content=b"{}",
        headers={**_SENSOR_HEADERS, "content-length": "not-a-number"},
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid content-length"
    assert _row_count("sensors") == 0


def test_ingest_rejects_deeply_nested_json(client):
    response = client.post("/api/events", content=b"[" * 100000, headers=_SENSOR_HEADERS)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid JSON body"


def test_event_record_count_is_capped_before_inserting_answers(client, monkeypatch):
    monkeypatch.setattr(sys.modules["app"], "MAX_EVENT_RECORDS", 5)
    answers = [
        {"name": f"record-{i}.local.", "rtype": "TXT", "rdata": "value",
         "section": "answer"}
        for i in range(5)
    ]

    accepted = client.post(
        "/api/events",
        json={"sensor_id": "test", "events": [
            _mdns("192.0.2.50", "aa:bb:cc:dd:ee:ff", is_response=0, answers=answers)
        ]},
        headers=_SENSOR_HEADERS,
    )
    assert accepted.json()["accepted"] == 1
    assert _row_count("answers") == 5

    rejected = client.post(
        "/api/events",
        json={"sensor_id": "test", "events": [
            _mdns("192.0.2.50", "aa:bb:cc:dd:ee:ff", is_response=0,
                  answers=answers + [answers[0]])
        ]},
        headers=_SENSOR_HEADERS,
    )
    assert rejected.json()["accepted"] == 0
    assert rejected.json()["rejected"] == 1
    assert _row_count("answers") == 5


@pytest.mark.parametrize(
    "event",
    [
        _mdns("192.0.2.50", "aa:bb:cc:dd:ee:ff", answers="not a list"),
        _mdns("192.0.2.50", "aa:bb:cc:dd:ee:ff", questions="not a list"),
        {"kind": "igmp", "src_ip": "192.0.2.50",
         "src_mac": "aa:bb:cc:dd:ee:ff", "groups": "not a list"},
    ],
)
def test_event_record_fields_must_be_lists(client, event):
    response = client.post(
        "/api/events", json={"sensor_id": "test", "events": [event]},
        headers=_SENSOR_HEADERS,
    )

    assert response.json()["accepted"] == 0
    assert response.json()["rejected"] == 1
    assert _row_count("packets") == 0
    assert _row_count("answers") == 0


def test_heartbeat_rejects_non_object_json(client):
    response = client.post("/api/heartbeat", json=[], headers=_SENSOR_HEADERS)

    assert response.status_code == 400
    assert response.json()["error"] == "expected a JSON object"
    assert _row_count("sensors") == 0


def test_ingest_clamps_future_event_timestamp(client):
    app_mod = sys.modules["app"]
    event = _mdns("192.0.2.50", "aa:bb:cc:dd:ee:ff")
    event["ts"] = 9999999999
    response = client.post(
        "/api/events", json={"sensor_id": "test", "events": [event]},
        headers=_SENSOR_HEADERS,
    )

    assert response.json()["accepted"] == 1
    with sqlite3.connect(os.environ["DB_PATH"]) as conn:
        stored_ts = conn.execute("SELECT ts FROM packets").fetchone()[0]
    assert stored_ts <= time.time() + app_mod.TS_MAX_SKEW_SECONDS