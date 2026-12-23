"""TLS verification policy tests for the UniFi enrichment client (collector/unifi.py).

These pin the S4 security fix: controller TLS verification is ON by default and
can only be disabled explicitly (UNIFI_TLS_VERIFY=false). UNIFI_CA_BUNDLE is the
secure way to trust a self-signed controller. A misconfigured/missing bundle must
fail loudly rather than silently downgrading to no verification.
"""
import importlib
import os
import ssl
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "collector"))

_UNIFI_ENV_KEYS = (
    "UNIFI_HOST", "UNIFI_API_KEY", "UNIFI_USER", "UNIFI_PASS", "UNIFI_SITE",
    "UNIFI_POLL_SECONDS", "UNIFI_TLS_VERIFY", "UNIFI_CA_BUNDLE",
)


def _load_unifi(env=None):
    """Import a fresh copy of unifi with only the given UNIFI_* env set.

    The ambient UNIFI_* environment is restored afterwards so later tests are
    unaffected; the module is dropped from sys.modules so the new env is read.
    """
    saved = {k: os.environ.get(k) for k in _UNIFI_ENV_KEYS}
    for k in _UNIFI_ENV_KEYS:
        os.environ.pop(k, None)
    for k, v in (env or {}).items():
        os.environ[k] = v
    try:
        sys.modules.pop("unifi", None)
        return importlib.import_module("unifi")
    finally:
        for k in _UNIFI_ENV_KEYS:
            os.environ.pop(k, None)
            prior = saved[k]
            if prior is not None:
                os.environ[k] = prior
        sys.modules.pop("unifi", None)


def test_default_verifies_tls():
    u = _load_unifi()
    assert u.UNIFI_TLS_VERIFY is True
    ctx = u._ssl_ctx()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_integration_network_inventory_paginates_and_keeps_vlan_ids(monkeypatch):
    u = _load_unifi()
    urls = []

    def get(url, opener=None):
        urls.append(url)
        if "offset=0" in url:
            return {"data": [{"vlanId": 10, "name": "Main"}], "totalCount": 3}
        return {"data": [
            {"vlanId": 20, "name": "IoT"},
            {"vlanId": 30, "name": "Disabled", "enabled": False},
        ], "totalCount": 3}

    monkeypatch.setattr(u, "_get", get)
    assert u._fetch_networks("https://unifi.invalid/networks", "vlanId", paginated=True) == [
        {"vlan": 10, "name": "Main"}, {"vlan": 20, "name": "IoT"},
    ]
    assert urls == [
        "https://unifi.invalid/networks?offset=0&limit=100",
        "https://unifi.invalid/networks?offset=1&limit=100",
    ]


def test_explicit_false_disables_verification():
    u = _load_unifi({"UNIFI_TLS_VERIFY": "false"})
    assert u.UNIFI_TLS_VERIFY is False
    ctx = u._ssl_ctx()
    assert ctx.verify_mode == ssl.CERT_NONE
    assert ctx.check_hostname is False


def test_zero_disables_verification():
    u = _load_unifi({"UNIFI_TLS_VERIFY": "0"})
    assert u.UNIFI_TLS_VERIFY is False
    assert u._ssl_ctx().verify_mode == ssl.CERT_NONE


def test_truthy_values_keep_verification_on():
    for val in ("true", "yes", "1", "on", "TRUE", "anything-else"):
        u = _load_unifi({"UNIFI_TLS_VERIFY": val})
        assert u.UNIFI_TLS_VERIFY is True, val
        assert u._ssl_ctx().verify_mode == ssl.CERT_REQUIRED, val


def test_missing_ca_bundle_raises_not_silently_disabled():
    # A nonexistent CA bundle must raise, proving cafile= is wired into
    # create_default_context and a misconfiguration fails loudly instead of
    # silently downgrading to no verification.
    u = _load_unifi({"UNIFI_CA_BUNDLE": "/nonexistent/ca-bundle.pem"})
    assert u.UNIFI_TLS_VERIFY is True  # verification still intended...
    try:
        u._ssl_ctx()
    except OSError:  # FileNotFoundError and ssl.SSLError are OSError subclasses
        return  # ...and it fails loudly instead of returning a CERT_NONE context
    raise AssertionError(
        "nonexistent CA bundle did not raise — verification may be silently off"
    )


def test_disable_flag_needs_no_ca_bundle():
    # When verification is explicitly disabled, no CA bundle is required and no
    # error is raised even if one is unset.
    u = _load_unifi({"UNIFI_TLS_VERIFY": "false"})
    ctx = u._ssl_ctx()  # must not raise
    assert ctx.verify_mode == ssl.CERT_NONE


def test_valid_ca_bundle_keeps_verification_on(tmp_path):
    # A readable PEM bundle keeps verification ON (CERT_REQUIRED + hostname
    # checks). Use the system bundle when present; skip otherwise.
    system_ca = "/etc/ssl/certs/ca-certificates.crt"
    if not os.path.exists(system_ca):
        pytest.skip("no system CA bundle available")
    u = _load_unifi({"UNIFI_CA_BUNDLE": system_ca})
    ctx = u._ssl_ctx()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True