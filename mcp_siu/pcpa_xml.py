"""Read-only Windows Event XML normalization."""

import hashlib
import xml.etree.ElementTree as ET

from mcp_siu.pcpa_windows import SCHEMA, analyze

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

MAX_BYTES = 32 * 1024 * 1024

PROVIDERS = {
    "Microsoft-Windows-Sysmon/Operational": {
        "Microsoft-Windows-Sysmon",
    },
    "Security": {
        "Microsoft-Windows-Security-Auditing",
    },
    "System": {
        "Service Control Manager",
    },
    "Microsoft-Windows-Windows Defender/Operational": {
        "Microsoft-Windows-Windows Defender",
    },
    "Microsoft-Windows-TaskScheduler/Operational": {
        "Microsoft-Windows-TaskScheduler",
    },
}


def normalize(raw, asset, window_start, window_end):
    if not isinstance(raw, bytes):
        raise ValueError("Expected XML bytes")

    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("Invalid XML size")

    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError as exc:
        raise ValueError("UTF-8 XML required") from exc

    if "\x00" in text:
        raise ValueError("Unexpected null byte")

    upper = text.upper()

    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValueError("XML declarations forbidden")

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError("Invalid XML") from exc

    event_tag = "{" + NS["e"] + "}Event"

    if root.tag == event_tag:
        nodes = [root]
    elif root.tag in {"Events", "{" + NS["e"] + "}Events"}:
        nodes = list(root)
    else:
        raise ValueError("Unexpected XML root")

    if len(nodes) > 100000:
        raise ValueError("Too many events")

    events = []

    for node in nodes:
        if node.tag != event_tag:
            raise ValueError("Unexpected event element")

        systems = node.findall("e:System", NS)

        if len(systems) != 1:
            raise ValueError("Invalid System element")

        system = systems[0]

        def required(name):
            matches = system.findall("e:" + name, NS)

            if len(matches) != 1:
                raise ValueError("Missing or duplicate " + name)

            return matches[0]

        def field(name):
            value = required(name).text

            if not value or not value.strip():
                raise ValueError("Empty " + name)

            return value.strip()

        channel = field("Channel")
        provider = required("Provider").get("Name")

        if provider not in PROVIDERS.get(channel, set()):
            raise ValueError("Unexpected channel/provider pair")

        data = {}

        for entry in node.findall("e:EventData/e:Data", NS):
            name = entry.get("Name")

            if not name:
                continue

            if name in data:
                raise ValueError("Duplicate event data field")

            data[name] = entry.text or ""

        data["_provider"] = provider

        events.append({
            "channel": channel,
            "event_id": int(field("EventID")),
            "record_id": int(field("EventRecordID")),
            "computer": field("Computer"),
            "timestamp": required("TimeCreated").get("SystemTime"),
            "data": data,
        })

    return {
        "schema": SCHEMA,
        "asset": asset,
        "window_start": window_start,
        "window_end": window_end,
        "events": events,
    }


def analyze_xml(raw, asset, window_start, window_end):
    record = normalize(
        raw, asset, window_start, window_end
    )

    result = analyze(record)

    result["source_sha256"] = hashlib.sha256(raw).hexdigest()
    result["source_format"] = "WINDOWS_EVENT_XML_UTF8"
    result["provider_validation"] = "DECLARED_NAME_MATCH"
    result["evidence_authenticity"] = "NOT_VERIFIED"

    return result
