import importlib
import json
import os
import sys
import time
from contextlib import contextmanager

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "collector"))

_ENV_KEYS = (
    "DB_PATH", "SENSOR_TOKEN", "DASHBOARD_TOKEN", "DASHBOARD_AUTH",
    "ALLOWED_HOSTS", "UNIFI_HOST",
)


@contextmanager
def _client_context(tmp_path, token):
    saved = {key: os.environ.get(key) for key in _ENV_KEYS}
    os.environ["DB_PATH"] = str(tmp_path / "test.db")
    if token is None:
        os.environ.pop("SENSOR_TOKEN", None)
    else:
        os.environ["SENSOR_TOKEN"] = token
    for key in ("DASHBOARD_TOKEN", "UNIFI_HOST"):
        os.environ.pop(key, None)
    os.environ["DASHBOARD_AUTH"] = "off"
    os.environ["ALLOWED_HOSTS"] = "testserver"
    sys.modules.pop("app", None)
    app_mod = importlib.import_module("app")
    from fastapi.testclient import TestClient

    try:
        with TestClient(app_mod.app) as client:
            yield client
    finally:
        for key in _ENV_KEYS:
            prior = saved[key]
            if prior is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prior
        sys.modules.pop("app", None)


@pytest.fixture()
def client(tmp_path):
    with _client_context(tmp_path, "test-token") as test_client:
        yield test_client


@pytest.fixture()
def client_without_token(tmp_path):
    with _client_context(tmp_path, None) as test_client:
        yield test_client


def _body():
    return {"sensor_id": "test-sensor", "interface": "eth0", "events": []}


def _mdns(**overrides):
    event = {
        "kind": "mdns",
        "vlan": 1,
        "src_ip": "192.0.2.5",
        "src_mac": "aa:bb:cc:dd:ee:ff",
        "ip_ttl": 255,
        "size": 100,
        "is_response": 1,
        "questions": [],
        "answers": [],
        "ts": time.time(),
    }
    event.update(overrides)
    return event


def _answer(name, rtype, rdata, ttl=120):
    return {"name": name, "rtype": rtype, "rdata": rdata, "ttl": ttl, "section": "answer"}


def _post_events(client, events, **kwargs):
    response = client.post(
        "/api/events",
        json={"sensor_id": "test-sensor", "interface": "eth0", "events": events},
        headers={"X-Sensor-Token": "test-token"},
        **kwargs,
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.parametrize("path", ["/api/events", "/api/heartbeat"])
def test_unconfigured_sensor_token_returns_503(client_without_token, path):
    response = client_without_token.post(path, json=_body())
    assert response.status_code == 503
    assert response.json() == {
        "ok": False,
        "error": "SENSOR_TOKEN not configured on collector",
    }


@pytest.mark.parametrize("path", ["/api/events", "/api/heartbeat"])
@pytest.mark.parametrize("headers", [{}, {"X-Sensor-Token": "wrong-token"}])
def test_missing_or_wrong_sensor_token_returns_401(client, path, headers):
    response = client.post(path, json=_body(), headers=headers)
    assert response.status_code == 401


@pytest.mark.parametrize("path", ["/api/events", "/api/heartbeat"])
@pytest.mark.parametrize("content_type", ["text/plain", None])
def test_ingest_rejects_non_json_content_type(client, path, content_type):
    headers = {"X-Sensor-Token": "test-token"}
    if content_type is not None:
        headers["Content-Type"] = content_type
    response = client.post(path, content=json.dumps(_body()), headers=headers)
    assert response.status_code == 415
    assert response.json()["error"] == "Content-Type must be application/json"


@pytest.mark.parametrize("path", ["/api/events", "/api/heartbeat"])
def test_ingest_accepts_json_content_type_with_charset(client, path):
    response = client.post(
        path,
        content=json.dumps(_body()),
        headers={
            "X-Sensor-Token": "test-token",
            "Content-Type": "application/json; charset=utf-8",
        },
    )
    assert response.status_code == 200


def test_heartbeat_requires_json_object(client):
    response = client.post(
        "/api/heartbeat",
        json=[],
        headers={"X-Sensor-Token": "test-token"},
    )
    assert response.status_code == 400


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("vlan", "<img src=x>"),
        ("vlan", True),
        ("ip_ttl", "x"),
        ("ip_ttl", 300),
        ("size", "1.0"),
        ("size", 1_000_001),
        ("dport", 65536),
    ],
)
def test_invalid_numeric_fields_reject_event_without_storing(client, field, value):
    result = _post_events(client, [_mdns(**{field: value})])
    assert result["accepted"] == 0
    assert result["rejected"] == 1
    assert client.get("/api/services").json()["services"] == []
    count = sys.modules["app"].db().execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    assert count == 0


def test_numeric_digit_strings_are_stored_as_integers(client):
    result = _post_events(client, [_mdns(vlan="7", size="1")])
    assert result["accepted"] == 1
    row = client.get("/api/host", params={"ip": "192.0.2.5"}).json()["recent"][0]
    assert row["vlan"] == 7
    stored_size = sys.modules["app"].db().execute(
        "SELECT size, typeof(size) FROM packets"
    ).fetchone()
    assert stored_size[0] == 1
    assert stored_size[1] == "integer"


def test_ssdp_numeric_fields_reject_attacker_strings(client):
    event = {
        "kind": "ssdp",
        "vlan": 1,
        "src_ip": "192.0.2.6",
        "src_mac": "aa:bb:cc:dd:ee:01",
        "sport": "<b>",
        "dport": 1900,
    }
    result = _post_events(client, [event])
    assert result["accepted"] == 0
    assert result["rejected"] == 1
    count = sys.modules["app"].db().execute(
        "SELECT COUNT(*) FROM ssdp_events"
    ).fetchone()[0]
    assert count == 0


def test_srv_port_is_parsed_from_rightmost_numeric_suffix(client):
    answers = [
        _answer("_http._tcp.local.", "PTR", "Markup._http._tcp.local."),
        _answer(
            "Markup._http._tcp.local.",
            "SRV",
            "x:<b>1</b>.local.:80 (pri=0,w=0)",
        ),
        _answer("_http._tcp.local.", "PTR", "Evil._http._tcp.local."),
        _answer(
            "Evil._http._tcp.local.",
            "SRV",
            "evil:<img src=x onerror=alert(1)> (pri=0,w=0)",
        ),
    ]
    result = _post_events(client, [_mdns(answers=answers)])
    assert result["accepted"] == 1

    services = {
        service["instance"]: service
        for service in client.get("/api/services").json()["services"]
    }
    srv_service = services["Markup._http._tcp.local"]
    assert srv_service["host"] == "x:<b>1</b>.local"
    assert srv_service["port"] == 80
    assert type(srv_service["port"]) is int
    malformed_service = services["Evil._http._tcp.local"]
    assert malformed_service["host"] == "evil:<img src=x onerror=alert(1)> (pri=0,w=0)"
    assert malformed_service["port"] is None


def test_non_finite_timestamp_is_replaced_with_current_time(client):
    event = _mdns(ts=float("nan"), is_response=0)
    raw_body = json.dumps(
        {"sensor_id": "test-sensor", "interface": "eth0", "events": [event]}
    )
    assert "NaN" in raw_body
    before = time.time()
    response = client.post(
        "/api/events",
        content=raw_body,
        headers={
            "X-Sensor-Token": "test-token",
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 200
    assert response.json()["accepted"] == 1
    stored_ts = client.get("/api/host", params={"ip": "192.0.2.5"}).json()["recent"][0]["ts"]
    assert before <= stored_ts <= time.time()
