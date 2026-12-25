import os
import sys

import pytest
import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sensor"))
os.environ.setdefault("COLLECTOR_URL", "http://localhost:8053")
os.environ.setdefault("INTERFACE", "eth0")
import sensor  # noqa: E402


@pytest.fixture(autouse=True)
def clear_proxy_environment(monkeypatch):
    monkeypatch.setattr(sensor, "requests", requests)
    for name in (
        "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("url", [
    "http://192.168.1.10:8053",
    "http://localhost.evil.com",
    "http://127.0.0.1.nip.io",
])
def test_token_rejects_non_loopback_http(url):
    with pytest.raises(ValueError, match="SENSOR_TOKEN.*cleartext"):
        sensor.collector_tls_verify(url, "secret")


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8053",
    "http://127.5.5.5",
    "http://localhost:8053",
    "http://LOCALHOST",
    "http://[::1]:8053",
])
def test_token_allows_loopback_http(url):
    assert sensor.collector_tls_verify(url, "secret") is True


def test_token_rejects_loopback_http_with_environment_proxy(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.lan:3128")

    with pytest.raises(ValueError, match="HTTP proxy.*SENSOR_TOKEN.*cleartext"):
        sensor.collector_tls_verify("http://127.0.0.1:8053", "secret")


def test_no_proxy_allows_loopback_token_with_environment_proxy(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.lan:3128")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")

    assert sensor.collector_tls_verify("http://127.0.0.1:8053", "secret") is True


def test_https_proxy_is_allowed_with_token(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.lan:3128")

    assert sensor.collector_tls_verify("https://collector.lan", "secret") is True


def test_http_without_token_warns(caplog):
    assert sensor.collector_tls_verify("http://192.168.1.10", "") is True
    assert "unencrypted" in caplog.text
    assert "unauthenticated" in caplog.text


def test_https_tls_verify_and_ca_bundle(tmp_path):
    ca_bundle = tmp_path / "collector-ca.crt"
    ca_bundle.write_text("test CA")

    assert sensor.collector_tls_verify("https://collector.lan", "secret") is True
    assert sensor.collector_tls_verify("https://collector.lan", "secret", str(ca_bundle)) == str(ca_bundle)


def test_missing_ca_bundle_fails_loudly(tmp_path):
    with pytest.raises(ValueError, match="COLLECTOR_CA_BUNDLE is not a file"):
        sensor.collector_tls_verify(
            "https://collector.lan", "secret", str(tmp_path / "missing.crt")
        )


@pytest.mark.parametrize("url", [
    "ftp://x",
    "collector:8053",
    "http://",
])
def test_invalid_collector_url_rejected(url):
    with pytest.raises(ValueError, match="COLLECTOR_URL"):
        sensor.collector_tls_verify(url, "secret")


def test_send_and_heartbeat_disable_redirects_and_verify_tls(monkeypatch):
    calls = []

    class Response:
        status_code = 200
        text = ""

    def fake_post(*args, **kwargs):
        calls.append(kwargs)
        return Response()

    monkeypatch.setattr(sensor.requests, "post", fake_post)

    assert sensor._send([{"event": "test"}]) == "ok"
    sensor._send_heartbeat()

    assert len(calls) == 2
    assert all(call["verify"] is sensor._VERIFY for call in calls)
    assert all(call["allow_redirects"] is False for call in calls)


def test_send_drops_redirect(monkeypatch, caplog):
    class Response:
        status_code = 302
        text = ""
        headers = {"Location": "http://other.example"}

    monkeypatch.setattr(sensor.requests, "post", lambda *args, **kwargs: Response())

    assert sensor._send([{"event": "test"}]) == "drop"
    assert "http://other.example" in caplog.text


def test_main_refuses_http_token_before_opening_socket(monkeypatch):
    def fail_if_socket_opened(*args, **kwargs):
        raise AssertionError("socket opened before URL validation")

    monkeypatch.setattr(sensor, "COLLECTOR_URL", "http://192.168.1.10:8053")
    monkeypatch.setattr(sensor, "SENSOR_TOKEN", "t")
    monkeypatch.setattr(sensor.socket, "socket", fail_if_socket_opened)

    with pytest.raises(SystemExit, match="refusing to start"):
        sensor.main()
