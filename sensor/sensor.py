#!/usr/bin/env python3
"""mDNS Observatory sensor.

Captures UDP/5353 traffic off a raw AF_PACKET socket, parses it with dnslib,
and ships events in batches to the collector over HTTP(S).

Environment:
    COLLECTOR_URL   e.g. http://192.168.1.10:8053   (required)
    COLLECTOR_CA_BUNDLE  CA bundle path for collector TLS (optional)
    INTERFACE       interface to sniff, e.g. eth0    (required)
    SENSOR_ID       label for this sensor            (default: hostname)
    SENSOR_TOKEN    required shared secret; sent as X-Sensor-Token
    BATCH_SECONDS   flush interval                   (default: 2)
    BATCH_MAX       max events per flush             (default: 500)
    QUEUE_MAX       max events buffered; oldest dropped when the
                    collector is unreachable          (default: 10000)
    HEARTBEAT_SECONDS  idle liveness ping interval   (default: 30)
"""

import logging
import ipaddress
import os
import signal
import socket
import struct
import sys
import threading
import time
from collections import deque
from urllib.parse import urlsplit

import requests
from dnslib import DNSRecord, QTYPE, RCODE

log = logging.getLogger("mdns.sensor")

COLLECTOR_URL = os.environ["COLLECTOR_URL"].rstrip("/")
INTERFACE = os.environ["INTERFACE"]
SENSOR_ID = os.environ.get("SENSOR_ID") or socket.gethostname()
BATCH_SECONDS = float(os.environ.get("BATCH_SECONDS", "2"))
BATCH_MAX = int(os.environ.get("BATCH_MAX", "500"))
QUEUE_MAX = int(os.environ.get("QUEUE_MAX", "10000"))
HEARTBEAT_SECONDS = float(os.environ.get("HEARTBEAT_SECONDS", "30"))
MAX_BACKOFF_SECONDS = 60.0
SENSOR_TOKEN = os.environ.get("SENSOR_TOKEN", "")
_HEADERS = {"X-Sensor-Token": SENSOR_TOKEN} if SENSOR_TOKEN else {}
_VERIFY = True

ETH_P_ALL = 0x0003
ETH_P_8021Q = 0x8100
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
IPPROTO_UDP = 17
IPPROTO_IGMP = 2
IPPROTO_ICMPV6 = 58
MDNS_PORT = 5353
# SSDP runs on UDP 1900 (multicast + unicast responses); Sonos controllers
# additionally use broadcast UDP 6969 for discovery.
SSDP_PORTS = (1900, 6969)
SSDP_MCAST = ("239.255.255.250", "255.255.255.255")

IGMP_TYPES = {0x11: "query", 0x12: "v1_report", 0x16: "v2_report", 0x17: "v2_leave", 0x22: "v3_report"}
MLD_TYPES = {130: "query", 131: "v1_report", 132: "v1_done", 143: "v2_report"}
# group-record types inside v3/v2 reports
RECORD_ACTION = {
    1: ("MODE_IS_INCLUDE", "join"),
    2: ("MODE_IS_EXCLUDE", "join"),
    3: ("CHANGE_TO_INCLUDE_MODE", "join"),
    4: ("CHANGE_TO_EXCLUDE_MODE", "join"),
    5: ("ALLOW_NEW_SOURCES", "join"),
    6: ("BLOCK_OLD_SOURCES", "leave"),
}

_running = True
_queue = deque()  # bounded by QUEUE_MAX; oldest dropped when full
_lock = threading.Lock()
_stats = {"dropped": 0, "parse_errors": 0, "sent": 0}


def collector_tls_verify(url: str, token: str, ca_bundle: str = "") -> bool | str:
    """Validate collector transport settings and return requests' TLS verify value."""
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
    except ValueError as e:
        raise ValueError("COLLECTOR_URL must be an http:// or https:// URL with a hostname") from e
    if scheme not in ("http", "https") or not hostname:
        raise ValueError("COLLECTOR_URL must be an http:// or https:// URL with a hostname")

    hostname = hostname.lower()
    try:
        loopback = hostname == "localhost" or ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        loopback = hostname == "localhost"

    if token and scheme == "http" and not loopback:
        raise ValueError(
            "SENSOR_TOKEN would be sent in cleartext; use https:// (e.g. behind a TLS "
            "reverse proxy, see README) or a loopback URL"
        )
    if token and scheme == "http":
        proxies = requests.utils.get_environ_proxies(url)
        if proxies.get("http") or proxies.get("all"):
            raise ValueError(
                "an HTTP proxy from the environment would receive SENSOR_TOKEN in cleartext; "
                "add the collector host to NO_PROXY or use https://"
            )
    if not token and scheme == "http" and not loopback:
        log.warning("telemetry is sent unencrypted and collector ingest is unauthenticated")

    if ca_bundle:
        if not os.path.isfile(ca_bundle):
            raise ValueError(f"COLLECTOR_CA_BUNDLE is not a file: {ca_bundle}")
        if scheme == "http":
            log.warning("COLLECTOR_CA_BUNDLE is ignored for an http:// collector URL")
            return True
        return ca_bundle
    return True


def mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def qtype_name(t: int) -> str:
    try:
        return QTYPE[t]
    except KeyError:
        return str(t)


def label(s: str) -> str:
    """Undo dnslib's \\032 escaping so names display as real text."""
    return s.replace("\\032", " ")


def rdata_summary(rr) -> str:
    """Compact, display-friendly rendering of an RR's rdata."""
    rtype = rr.rtype
    rd = rr.rdata
    try:
        if rtype == 16:  # TXT
            return " ".join(s.decode("utf-8", "replace") for s in rd.data)
        if rtype == 33:  # SRV
            return f"{label(str(rd.target))}:{rd.port} (pri={rd.priority},w={rd.weight})"
        return label(str(rd))
    except Exception:
        return repr(rd)


def parse_igmp(data: bytes, l4: int, is_v6: bool):
    """Parse an IGMP (IPv4, proto 2) or MLD (ICMPv6) packet into an event."""
    if len(data) < l4 + 8:
        return None
    mtype = data[l4]
    table = MLD_TYPES if is_v6 else IGMP_TYPES
    if mtype not in table:
        return None
    name = table[mtype]
    addr_len = 16 if is_v6 else 4
    inet = socket.inet_ntop if is_v6 else socket.inet_ntoa
    inet_args = (socket.AF_INET6,) if is_v6 else ()

    groups = []
    if mtype in (0x22, 143):  # v3/v2 report: group records follow
        nrec = struct.unpack_from("!H", data, l4 + 6)[0]
        pos = l4 + 8
        for _ in range(min(nrec, 50)):
            if len(data) < pos + 4 + addr_len:
                break
            rtype, auxlen, nsrc = data[pos], data[pos + 1], struct.unpack("!H", data[pos + 2 : pos + 4])[0]
            end = pos + 4 + addr_len * (1 + nsrc) + 4 * auxlen
            if len(data) < end:
                break
            grp = inet(*inet_args, data[pos + 4 : pos + 4 + addr_len])
            rname, action = RECORD_ACTION.get(rtype, (f"type_{rtype}", "report"))
            if rtype in (1, 3) and nsrc == 0:
                action = "leave"
            groups.append({"group": grp, "action": action, "record": rname})
            pos = end
    else:
        # v1/v2 style: group address sits in the header
        addr_offset = l4 + (8 if is_v6 else 4)
        if len(data) < addr_offset + addr_len:
            return None
        grp = inet(*inet_args, data[addr_offset : addr_offset + addr_len])
        action = {"query": "query", "v1_done": "leave", "v2_leave": "leave"}.get(name, "join")
        groups.append({"group": grp, "action": action, "record": name})
    return groups


def parse_ssdp(payload: bytes):
    """Parse an SSDP/UPnP datagram (HTTP/1.1-style headers over UDP).

    Returns the interesting fields or None when it doesn't look like SSDP."""
    try:
        text = payload.decode("utf-8", "replace")
    except Exception:
        return None
    lines = text.split("\r\n")
    first = lines[0].strip() if lines else ""
    if first.startswith("HTTP/"):
        method = "response"
    else:
        m = first.split(" ", 1)[0].upper()
        if m not in ("M-SEARCH", "NOTIFY", "M-POST", "SUBSCRIBE", "UNSUBSCRIBE"):
            return None
        method = m.lower().replace("-", "_")
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return {
        "method": method,
        "st": headers.get("st") or headers.get("nt"),
        "nts": headers.get("nts"),
        "usn": headers.get("usn"),
        "location": headers.get("location"),
        "server": headers.get("server"),
        "man": headers.get("man"),
        "mx": headers.get("mx"),
        # Sonos household id — handy to tell multiple Sonos systems apart
        "rincon": headers.get("x-rincon-household"),
    }


def parse_packet(data: bytes):
    """Extract an mDNS event dict from a raw Ethernet frame, or None."""
    if len(data) < 14:
        return None
    ethertype = struct.unpack("!H", data[12:14])[0]
    offset = 14
    vlan = 0
    if ethertype == ETH_P_8021Q:
        if len(data) < offset + 4:  # truncated VLAN tag
            return None
        tci = struct.unpack("!H", data[offset : offset + 2])[0]
        vlan = tci & 0x0FFF
        ethertype = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
        offset += 4

    if ethertype == ETH_P_IP:
        if len(data) < offset + 20:  # truncated IPv4 header
            return None
        ihl = max((data[offset] & 0x0F) * 4, 20)
        proto = data[offset + 9]
        if proto not in (IPPROTO_UDP, IPPROTO_IGMP):
            return None
        ip_ttl = data[offset + 8]
        src_ip = socket.inet_ntoa(data[offset + 12 : offset + 16])
        dst_ip = socket.inet_ntoa(data[offset + 16 : offset + 20])
        udp = offset + ihl
    elif ethertype == ETH_P_IPV6:
        if len(data) < offset + 40:  # truncated IPv6 header
            return None
        proto = data[offset + 6]
        if proto not in (IPPROTO_UDP, IPPROTO_ICMPV6):
            return None
        ip_ttl = data[offset + 7]  # hop limit
        src_ip = socket.inet_ntop(socket.AF_INET6, data[offset + 8 : offset + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, data[offset + 24 : offset + 40])
        udp = offset + 40
    else:
        return None

    if proto in (IPPROTO_IGMP, IPPROTO_ICMPV6):
        groups = parse_igmp(data, udp, is_v6=(ethertype == ETH_P_IPV6))
        if not groups:
            return None
        return {
            "kind": "igmp",
            "src_mac": mac(data[6:12]),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "ip_ttl": ip_ttl,
            "vlan": vlan,
            "size": len(data),
            "groups": groups,
        }

    if len(data) < udp + 8:
        return None
    sport, dport, ulen = struct.unpack("!HHH", data[udp : udp + 6])
    payload = data[udp + 8 : udp + ulen]
    if sport != MDNS_PORT and dport != MDNS_PORT:
        if sport in SSDP_PORTS or dport in SSDP_PORTS:
            ev = parse_ssdp(payload)
            if ev is None:
                return None
            ev.update({
                "kind": "ssdp",
                "src_mac": mac(data[6:12]),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "sport": sport,
                "dport": dport,
                "vlan": vlan,
                "size": len(payload),
                "mcast": dst_ip in SSDP_MCAST or dst_ip.lower().startswith("ff0"),
            })
            return ev
        return None

    try:
        dns = DNSRecord.parse(payload)
    except Exception:
        return {
            "kind": "mdns",
            "parse_error": True,
            "src_mac": mac(data[6:12]),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "ip_ttl": ip_ttl,
            "vlan": vlan,
            "size": len(payload),
            "unicast": dport == MDNS_PORT and dst_ip not in ("224.0.0.251",) and not dst_ip.lower().startswith("ff02"),
            "questions": [],
            "answers": [],
        }

    is_response = bool(dns.header.qr)
    questions = [
        {"name": label(str(q.qname)), "qtype": qtype_name(q.qtype), "unicast_wanted": bool(q.qclass & 0x8000)}
        for q in dns.questions
    ]
    answers = [
        {
            "name": label(str(rr.rname)),
            "rtype": qtype_name(rr.rtype),
            "rclass": rr.rclass,
            "ttl": rr.ttl,
            "rdata": rdata_summary(rr),
            "section": sec,
            **({"txt_entries": [s.decode("utf-8", "replace") for s in rr.rdata.data]}
               if rr.rtype == QTYPE.TXT and str(rr.rname).lower().endswith("._sonos._tcp.local.")
               else {}),
        }
        for sec, rrs in (("answer", dns.rr), ("authority", dns.auth), ("additional", dns.ar))
        for rr in rrs
    ]

    return {
        "kind": "mdns",
        "parse_error": False,
        "src_mac": mac(data[6:12]),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "ip_ttl": ip_ttl,
        "vlan": vlan,
        "is_response": is_response,
        "size": len(payload),
        "unicast": not (
            dst_ip == "224.0.0.251"
            or dst_ip.lower().startswith("ff02")
            or (is_response and dport == MDNS_PORT)
        ),
        "questions": questions,
        "answers": answers,
    }


def _take_batch() -> list:
    with _lock:
        return [_queue.popleft() for _ in range(min(len(_queue), BATCH_MAX))]


def _requeue(batch: list):
    """Put an unsent batch back at the front. When the queue is full the
    newest events are dropped instead — when the collector is unreachable,
    stale data is more valuable than fresh."""
    with _lock:
        for ev in reversed(batch):
            if len(_queue) >= QUEUE_MAX:
                _queue.pop()
                _stats["dropped"] += 1
            _queue.appendleft(ev)


def _send(batch: list) -> str:
    """POST one batch. Returns 'ok', 'retry' (transient — requeue and back
    off) or 'drop' (the collector rejected the payload; retrying won't help).

    The batch carries the sensor's capture counters (``stats``) so the collector
    can tell "the device went quiet" from "this sensor is dropping frames".
    ``sent`` is incremented only after a successful POST, so the payload reports
    the count as of the previous batch; the next batch/heartbeat refreshes it.
    
    On 413 (payload too large), the batch is split in half and retried recursively
    to salvage events that would otherwise be dropped wholesale.
    """
    try:
        r = requests.post(
            f"{COLLECTOR_URL}/api/events",
            json={"sensor_id": SENSOR_ID, "interface": INTERFACE, "events": batch,
                  "stats": dict(_stats)},
            headers=_HEADERS,
            timeout=10,
            verify=_VERIFY,
            allow_redirects=False,
        )
    except requests.RequestException as e:
        log.warning("flush failed (%d events buffered for retry): %s", len(batch), e)
        return "retry"
    if r.status_code == 413 and len(batch) > 1:
        # Payload too large: split in half and retry each half.
        mid = len(batch) // 2
        log.warning("batch too large (%d events), splitting into %d + %d", len(batch), mid, len(batch) - mid)
        r1 = _send(batch[:mid])
        r2 = _send(batch[mid:])
        # If both halves succeeded, the whole batch succeeded.
        # If either failed, return the failure so the caller can requeue.
        if r1 == "ok" and r2 == "ok":
            _stats["sent"] += len(batch)
            return "ok"
        return r1 if r1 != "ok" else r2
    if 300 <= r.status_code < 400:
        log.warning("collector redirected batch to %s; dropping %d events",
                    r.headers.get("Location"), len(batch))
        return "drop"
    if 400 <= r.status_code < 500:
        log.warning("collector rejected batch (%d), dropping %d events: %s",
                    r.status_code, len(batch), r.text[:200])
        return "drop"
    if r.status_code >= 500:
        log.warning("collector 5xx (%d), buffering %d events for retry",
                    r.status_code, len(batch))
        return "retry"
    _stats["sent"] += len(batch)
    return "ok"


def _send_heartbeat():
    """Idle liveness ping so the collector can tell an idle sensor from a dead
    one. Carries the capture counters too — an idle sensor only reports via
    heartbeats, so without them its stats would go stale."""
    try:
        requests.post(
            f"{COLLECTOR_URL}/api/heartbeat",
            json={"sensor_id": SENSOR_ID, "interface": INTERFACE,
                  "stats": dict(_stats)},
            headers=_HEADERS,
            timeout=5,
            verify=_VERIFY,
            allow_redirects=False,
        )
    except requests.RequestException as e:
        log.debug("heartbeat failed: %s", e)


def flush_loop():
    """Ship queued batches until shutdown. Failed batches go back on the queue
    and retry with exponential backoff (capped). When idle, a heartbeat is
    sent every HEARTBEAT_SECONDS so the collector can see sensor liveness."""
    backoff = 0.0
    last_beat = time.time()
    while _running or _queue:
        if backoff > 0:
            time.sleep(backoff)
        batch = _take_batch() if _queue else []
        if batch:
            outcome = _send(batch)
            if outcome == "retry":
                _requeue(batch)
                backoff = min(backoff * 2 or BATCH_SECONDS, MAX_BACKOFF_SECONDS)
            else:
                backoff = 0.0
            continue
        # nothing to send: idle tick, heartbeat when due
        backoff = 0.0
        wait = min(BATCH_SECONDS, max(0.05, HEARTBEAT_SECONDS - (time.time() - last_beat)))
        time.sleep(wait)
        if time.time() - last_beat >= HEARTBEAT_SECONDS:
            last_beat = time.time()
            _send_heartbeat()


def drain_final(timeout_s: float = 15.0):
    """Synchronous shutdown flush: retry the remaining queue with a hard
    deadline so a clean stop doesn't lose the last batch."""
    deadline = time.time() + timeout_s
    backoff = 0.5
    while _queue and time.time() < deadline:
        batch = _take_batch()
        if not batch:
            break
        if _send(batch) == "retry":
            _requeue(batch)
            time.sleep(backoff)
            backoff = min(backoff * 2, 2.0)
    if _queue:
        log.warning("final flush gave up with %d events still queued", len(_queue))


def main():
    global _running
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if not SENSOR_TOKEN:
        log.error("SENSOR_TOKEN is not configured; the collector will reject batches")
    global _VERIFY
    try:
        _VERIFY = collector_tls_verify(
            COLLECTOR_URL, SENSOR_TOKEN, os.environ.get("COLLECTOR_CA_BUNDLE", "")
        )
    except ValueError as e:
        sys.exit(f"[sensor] refusing to start: {e}")
    log.info("sensor id=%s iface=%s collector=%s queue_max=%d heartbeat=%ss",
             SENSOR_ID, INTERFACE, COLLECTOR_URL, QUEUE_MAX, HEARTBEAT_SECONDS)
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        s.bind((INTERFACE, 0))
    except PermissionError:
        sys.exit("[sensor] permission denied opening AF_PACKET socket — need NET_RAW (docker default) or root")
    except OSError as e:
        sys.exit(f"[sensor] cannot open {INTERFACE}: {e}")

    flusher = threading.Thread(target=flush_loop, name="flush", daemon=True)
    flusher.start()

    def stop(*_):
        global _running
        _running = False
        try:
            s.close()  # unblock recvfrom so the capture loop exits promptly
        except OSError:
            pass

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    seen = 0
    while _running:
        try:
            data, _ = s.recvfrom(65535)
        except OSError:
            break
        try:
            ev = parse_packet(data)
        except Exception:
            # a malformed/truncated frame must never kill the capture loop
            _stats["parse_errors"] += 1
            if _stats["parse_errors"] <= 5 or _stats["parse_errors"] % 100 == 0:
                log.warning("unparseable frame (%d total so far)", _stats["parse_errors"])
            continue
        if ev is None:
            continue
        ev["ts"] = time.time()
        with _lock:
            if len(_queue) >= QUEUE_MAX:
                _queue.popleft()  # drop oldest when the buffer is full
                _stats["dropped"] += 1
            _queue.append(ev)
        seen += 1
        if seen % 500 == 0:
            log.info("captured %d mDNS packets (%d queued, %d dropped, %d parse errors)",
                     seen, len(_queue), _stats["dropped"], _stats["parse_errors"])

    # Shutdown: let the flush thread finish, then drain what's left.
    # The flush thread may be mid-POST when SIGTERM arrives; give it up to 5s
    # to finish the current batch, then drain the queue synchronously with a
    # hard deadline so a clean stop doesn't lose the last batch.
    _running = False
    flusher.join(timeout=5)
    drain_final(timeout_s=10)
    log.info("sensor stopped: %d packets captured, %d sent, %d dropped, %d parse errors",
             seen, _stats["sent"], _stats["dropped"], _stats["parse_errors"])


if __name__ == "__main__":
    main()
