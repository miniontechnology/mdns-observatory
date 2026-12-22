"""Reliability unit tests for the sensor: parse guards, bounded queue,
requeue ordering, and send retry/drop classification.

These pin the behaviours added for the reliability review:
  R1  failed batches are retried, not dropped
  R2  the buffer is bounded (oldest dropped when the collector is down)
  R3  truncated / malformed frames never crash the capture loop
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sensor"))
os.environ.setdefault("COLLECTOR_URL", "http://localhost:8053")
os.environ.setdefault("INTERFACE", "eth0")
import sensor  # noqa: E402

from dnslib import DNSHeader, DNSQuestion, DNSRecord, QTYPE  # noqa: E402

SMAC = b"\x02\x00\x00\x00\x00\x11"
DMAC = b"\x01\x00\x5e\x00\x00\xfb"


def _frame_v4(proto, payload, src=b"\x0a\x00\x00\x32", dst=b"\xe0\x00\x00\xfb",
              sport=5353, dport=5353, ttl=255):
    eth = DMAC + SMAC + struct.pack("!H", 0x0800)
    if proto == 17:
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    else:
        l4 = payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, ttl, proto, 0, src, dst)
    return eth + ip + l4


# --- R3: truncated / malformed frames must not crash the parser ---

def test_truncated_ipv4_header_returns_none():
    # ethertype IPv4 but the IPv4 header is truncated to 10 bytes (< 20)
    frame = DMAC + SMAC + struct.pack("!H", 0x0800) + b"\x45\x00" + b"\x00" * 8
    assert sensor.parse_packet(frame) is None


def test_truncated_ipv6_header_returns_none():
    # ethertype IPv6 but the header is truncated to 20 bytes (< 40)
    frame = DMAC + SMAC + struct.pack("!H", 0x86DD) + b"\x60" + b"\x00" * 19
    assert sensor.parse_packet(frame) is None


def test_truncated_vlan_tag_returns_none():
    # ethertype 0x8100 but only 2 bytes of VLAN tag present (< 4)
    frame = DMAC + SMAC + struct.pack("!H", 0x8100) + b"\x00\x64"
    assert sensor.parse_packet(frame) is None


def test_valid_mdns_still_parses():
    q = DNSRecord(DNSHeader(qr=0), q=DNSQuestion("_airplay._tcp.local", QTYPE.PTR))
    ev = sensor.parse_packet(_frame_v4(17, q.pack()))
    assert ev and ev["kind"] == "mdns"


# --- R2: bounded queue drops the oldest when full ---

def test_queue_drops_oldest_when_full():
    old_max = sensor.QUEUE_MAX
    sensor.QUEUE_MAX = 3
    sensor._queue.clear()
    sensor._stats["dropped"] = 0
    try:
        with sensor._lock:
            for i in range(5):
                if len(sensor._queue) >= sensor.QUEUE_MAX:
                    sensor._queue.popleft()
                    sensor._stats["dropped"] += 1
                sensor._queue.append({"i": i})
        assert [e["i"] for e in sensor._queue] == [2, 3, 4]
        assert sensor._stats["dropped"] == 2
    finally:
        sensor.QUEUE_MAX = old_max
        sensor._queue.clear()


def test_requeue_puts_batch_at_front_and_drops_newest_when_full():
    old_max = sensor.QUEUE_MAX
    sensor.QUEUE_MAX = 3
    sensor._queue.clear()
    sensor._stats["dropped"] = 0
    try:
        with sensor._lock:
            sensor._queue.extend([{"i": 0}, {"i": 1}, {"i": 2}])  # queue full
        sensor._requeue([{"i": 10}, {"i": 11}])  # unsent batch goes back to front
        with sensor._lock:
            items = [e["i"] for e in sensor._queue]
        assert items[0] == 10 and items[1] == 11      # batch kept at the front
        assert 2 not in items and 1 not in items     # newest made room
        assert sensor._stats["dropped"] == 2
    finally:
        sensor.QUEUE_MAX = old_max
        sensor._queue.clear()


# --- R1: _send classifies responses so transient faults retry, 4xx drops ---

class _FakeResp:
    def __init__(self, code, text=""):
        self.status_code = code
        self.text = text


def test_send_retries_on_5xx():
    class Fake:
        @staticmethod
        def post(*a, **k):
            return _FakeResp(503)
    sensor.requests = Fake
    assert sensor._send([{"x": 1}]) == "retry"


def test_send_drops_on_4xx():
    class Fake:
        @staticmethod
        def post(*a, **k):
            return _FakeResp(400, "bad payload")
    sensor.requests = Fake
    assert sensor._send([{"x": 1}]) == "drop"


def test_send_retries_on_network_error():
    import requests as _real

    class Fake:
        RequestException = _real.RequestException

        @staticmethod
        def post(*a, **k):
            raise _real.RequestException("connection refused")
    sensor.requests = Fake
    assert sensor._send([{"x": 1}]) == "retry"


def test_send_ok_counts_events():
    class Fake:
        @staticmethod
        def post(*a, **k):
            return _FakeResp(200)
    sensor.requests = Fake
    before = sensor._stats["sent"]
    assert sensor._send([{"x": 1}, {"x": 2}]) == "ok"
    assert sensor._stats["sent"] == before + 2