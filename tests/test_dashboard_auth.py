"""Dashboard API authentication and Host-header guard contracts."""
import importlib
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "collector"))

_ENV_KEYS = (
    "DB_PATH", "SENSOR_TOKEN", "DASHBOARD_TOKEN", "DASHBOARD_AUTH",
    "ALLOWED_HOSTS", "UNIFI_HOST",
)


@pytest.fixture()
def client(request, tmp_path):
    saved = {key: os.environ.get(key) for key in _ENV_KEYS}
    for key in _ENV_KEYS:
        os.environ.pop(key, None)
    os.environ["DB_PATH"] = str(tmp_path / "test.db")
    for key, value in getattr(request, "param", {}).items():
        os.environ[key] = value
    sys.modules.pop("app", None)
    app_mod = importlib.import_module("app")
    from fastapi.testclient import TestClient

    try:
        with TestClient(app_mod.app) as test_client:
            yield test_client, app_mod
    finally:
        for key in _ENV_KEYS:
            prior = saved[key]
            if prior is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prior
        sys.modules.pop("app", None)


@pytest.mark.parametrize(
    "client",
    [{"ALLOWED_HOSTS": "testserver"}],
    indirect=True,
)
def test_unset_dashboard_token_fails_closed_but_open_paths_stay_open(client):
    test_client, _ = client

    response = test_client.get("/api/talkers")
    assert response.status_code == 401
    assert response.json()["error"] == "dashboard_token_unset"
    assert test_client.get("/healthz").status_code == 200
    assert test_client.get("/").status_code == 200
    heartbeat = test_client.post(
        "/api/heartbeat", json={"sensor_id": "test", "interface": "eth0"}
    )
    assert heartbeat.status_code != 401


@pytest.mark.parametrize(
    "client",
    [{"DASHBOARD_TOKEN": "s3cret", "ALLOWED_HOSTS": "testserver"}],
    indirect=True,
)
def test_dashboard_token_header_and_bearer_are_accepted(client):
    test_client, _ = client

    response = test_client.get("/api/talkers")
    assert response.status_code == 401
    assert response.json()["error"] == "unauthorized"
    assert test_client.get(
        "/api/talkers", headers={"X-Dashboard-Token": "s3cret"}
    ).status_code == 200
    assert test_client.get(
        "/api/talkers", headers={"Authorization": "Bearer s3cret"}
    ).status_code == 200
    response = test_client.get("/api/talkers?token=s3cret")
    assert response.status_code == 401
    assert response.json()["error"] == "unauthorized"


@pytest.mark.parametrize(
    "client",
    [{"DASHBOARD_AUTH": "off", "ALLOWED_HOSTS": "testserver"}],
    indirect=True,
)
def test_dashboard_auth_can_be_explicitly_disabled(client):
    test_client, _ = client
    assert test_client.get("/api/talkers").status_code == 200


@pytest.mark.parametrize(
    "client",
    [{
        "DASHBOARD_TOKEN": "s3cret",
        "DASHBOARD_AUTH": "off",
        "ALLOWED_HOSTS": "testserver",
    }],
    indirect=True,
)
def test_dashboard_token_takes_precedence_over_auth_opt_out(client):
    test_client, _ = client
    response = test_client.get("/api/talkers")
    assert response.status_code == 401
    assert response.json()["error"] == "unauthorized"


@pytest.mark.parametrize(
    "client",
    [{"DASHBOARD_TOKEN": "s3cret"}],
    indirect=True,
)
def test_host_guard_allows_localhost_and_ip_literals_but_rejects_unlisted_hosts(client):
    test_client, _ = client
    token = {"X-Dashboard-Token": "s3cret"}

    for host in ("evil.example", "testserver"):
        response = test_client.get("/api/talkers", headers={**token, "Host": host})
        assert response.status_code == 400
    for host in ("localhost:8053", "192.168.1.10:8053", "[::1]:8053"):
        response = test_client.get("/api/talkers", headers={**token, "Host": host})
        assert response.status_code == 200

    ingest = test_client.post(
        "/api/events",
        headers={"Host": "evil.example"},
        json={"sensor_id": "test", "interface": "eth0", "events": []},
    )
    assert ingest.status_code != 400


@pytest.mark.parametrize(
    "client",
    [{
        "DASHBOARD_TOKEN": "s3cret",
        "ALLOWED_HOSTS": "nas.lan,*.example.com",
    }],
    indirect=True,
)
def test_host_guard_accepts_configured_exact_and_wildcard_hosts(client):
    test_client, _ = client
    token = {"X-Dashboard-Token": "s3cret"}

    for host in ("nas.lan", "a.example.com"):
        response = test_client.get("/api/talkers", headers={**token, "Host": host})
        assert response.status_code == 200
    response = test_client.get(
        "/api/talkers", headers={**token, "Host": "rebind.attacker.net"}
    )
    assert response.status_code == 400


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("[::1]", True),
        ("[::1]:80", True),
        ("1.2.3.4:80", True),
        ("host:80", False),
        ("", False),
        ("::1", True),
    ],
)
def test_ip_literal_host_parser(host, expected):
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "collector"))
    app_mod = importlib.import_module("app")
    assert app_mod._is_ip_literal_host(host) is expected
