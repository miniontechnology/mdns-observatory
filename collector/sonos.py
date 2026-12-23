"""Correlate passive Sonos discovery evidence without contacting devices."""

import ipaddress
import json
import re
from urllib.parse import urlsplit

INSTANCE_SUFFIX = "._sonos._tcp.local"
_LEGACY_TXT_KEY = re.compile(r"(?:^|\s)([a-zA-Z][\w-]*)=")
_UUID = re.compile(r"(?:^|[/:@])(?:uuid:)?(RINCON_[A-Z0-9]+)(?![A-Z0-9_-])", re.I)
_EMBEDDED_MAC = re.compile(r"RINCON_([0-9A-F]{12})01400")
_PORT_CHANNEL = {1900: "ssdp_1900", 6969: "sonos_6969"}


def parse_txt(entries, legacy):
    if entries is None:
        text = legacy or ""
        if text.startswith('"'):
            try:
                entries = json.loads(f"[{text}]")
            except json.JSONDecodeError:
                pass
        if entries is None:
            matches = list(_LEGACY_TXT_KEY.finditer(text))
            entries = [
                f"{m[1]}=" + text[m.end():matches[i + 1].start() if i + 1 < len(matches) else len(text)].strip()
                for i, m in enumerate(matches)
            ]
    fields = {}
    for entry in entries:
        if isinstance(entry, str):
            key, sep, value = entry.partition("=")
            if key and sep:
                fields.setdefault(key.lower(), value)
    return fields


def generation_hint(txt):
    explicit = {
        txt.get(key, "").upper()
        for key in ("protovers", "variant", "vers")
    } & {"S1", "S2"}
    if explicit:
        return next(iter(explicit)) if len(explicit) == 1 else None
    # Observed wire profiles, not a protocol guarantee. Numeric variant alone
    # is not a generation: both 1 and 2 have been seen on S2.
    protocol, version = txt.get("protovers", ""), txt.get("vers")
    if version == "1" and re.fullmatch(r"1\.18\.\d+", protocol):
        return "S1"
    if version == "5" and re.fullmatch(r"1\.(?:4[7-9]|[5-9]\d|\d{3,})\.\d+", protocol):
        return "S2"
    return None


def _uuid(*values):
    for value in values:
        match = _UUID.search(value or "")
        if match:
            return match[1].upper()
    return None


def _embedded_mac(uuid):
    match = _EMBEDDED_MAC.fullmatch(uuid or "")
    return ":".join(match[1][i:i + 2] for i in range(0, 12, 2)).lower() if match else None


def _ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _location_ip(location):
    try:
        return _ip(urlsplit(location or "").hostname)
    except ValueError:
        return None


def _mdns_observation(row):
    instance = row["instance"][:-len(INSTANCE_SUFFIX)]
    entries = json.loads(row["txt_entries"]) if row["txt_entries"] is not None else None
    txt = parse_txt(entries, row["txt"]) if row["txt_ttl"] != 0 else {}
    uuid = _uuid(txt.get("uuid"), instance, txt.get("info"))
    ips = {ip for value in json.loads(row["addresses"]) if (ip := _ip(value))}
    if ip := _location_ip(txt.get("location")):
        ips.add(ip)
    source_ip = _ip(row["src_ip"])
    mac = _embedded_mac(uuid)
    if not mac and source_ip in ips:
        mac = (row["src_mac"] or "").lower() or None
    if not ips and source_ip and row["src_mac"] and row["src_mac"].lower() == mac:
        ips.add(source_ip)
    return {
        "uuid": uuid, "ips": ips, "mac": mac, "household_id": txt.get("hhid") or None,
        "instance": instance, "room": txt.get("room") or instance.partition("@")[2] or instance,
        "txt": txt, "last_seen": row["last_seen"], "vlan": row["vlan"],
        "sensor_id": row["sensor_id"],
        "channel": "mdns",
    }


def _ssdp_observation(row):
    uuid = _uuid(row["usn"])
    if not (uuid or "zoneplayer" in (row["st"] or "").lower()
            or "sonos" in (row["server"] or "").lower()
            or (row["household_id"] and row["usn"])):
        return None
    ip = _location_ip(row["location"]) or _ip(row["src_ip"])
    mac = row["src_mac"] if ip == _ip(row["src_ip"]) else _embedded_mac(uuid)
    return {
        "uuid": uuid, "ips": {ip} if ip else set(), "mac": mac or _embedded_mac(uuid),
        "household_id": row["household_id"], "instance": None, "room": None,
        "txt": {}, "last_seen": row["last_seen"], "vlan": row["vlan"], "sensor_id": row["sensor_id"],
        "channel": _PORT_CHANNEL.get(row["discovery_port"]),
    }


def _aliases(item):
    keys = {("ip", item["vlan"], ip) for ip in item["ips"]}
    if item["mac"]:
        keys.add(("mac", item["mac"].lower()))
    return keys


def households(mdns_rows, ssdp_rows, lookup):
    observations = [_mdns_observation(row) for row in mdns_rows]
    observations += [item for row in ssdp_rows if (item := _ssdp_observation(row))]
    players, by_alias = {}, {}

    def add(key, item):
        players.setdefault(key, []).append(item)
        for alias in _aliases(item):
            by_alias.setdefault(alias, set()).add(key)

    for item in observations:
        if item["uuid"]:
            add(item["uuid"], item)
    for index, item in enumerate(observations):
        if item["uuid"]:
            continue
        candidates = set().union(*(by_alias.get(alias, set()) for alias in _aliases(item)))
        candidates = {key for key in candidates if not item["household_id"] or not any(
            existing["household_id"] and existing["household_id"] != item["household_id"]
            for existing in players[key]
        )}
        add(next(iter(candidates)) if len(candidates) == 1 else index, item)

    grouped = {}
    for items in players.values():
        items.sort(key=lambda item: item["last_seen"], reverse=True)
        latest = lambda key: next((item[key] for item in items if item[key]), None)
        household_id = latest("household_id")
        uuid, mac = latest("uuid"), latest("mac")
        ips = sorted(set().union(*(item["ips"] for item in items)))
        client = lookup(mac=mac, ip=None) if mac else None
        if client is None:
            client = next((record for ip in ips if (record := lookup(ip=ip))), None)
        txt = latest("txt") or {}
        vlans = {}
        for item in items:
            if item["channel"]:
                vlans.setdefault(item["vlan"], set()).add(item["channel"])
        mdns = {vlan for vlan, channels in vlans.items() if vlan > 0 and "mdns" in channels}
        ssdp = {vlan for vlan, channels in vlans.items()
                if vlan > 0 and channels.intersection(_PORT_CHANNEL.values())}
        split = bool(mdns and ssdp and mdns != ssdp)
        grouped.setdefault(household_id, []).append({
            "uuid": uuid, "room": latest("room"), "instance": latest("instance"),
            "ips": ips, "mac": mac, "client": client,
            "generation": generation_hint(txt), "txt": txt,
            "last_seen": items[0]["last_seen"],
            "discovery": [{"vlan": vlan, "channels": sorted(channels)}
                          for vlan, channels in sorted(vlans.items())],
            "cross_vlan_discovery_split": split,
            "mdns_only_vlans": sorted(mdns - ssdp) if split else [],
            "ssdp_only_vlans": sorted(ssdp - mdns) if split else [],
        })
    return [
        {"household_id": household_id, "speakers": sorted(speakers, key=lambda speaker:
         (speaker["room"] or "", speaker["uuid"] or "", speaker["ips"]))}
        for household_id, speakers in sorted(grouped.items(), key=lambda pair: (pair[0] is None, pair[0] or ""))
    ]
