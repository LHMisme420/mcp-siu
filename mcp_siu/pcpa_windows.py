"""Read-only interpretation of normalized Windows events."""

from datetime import datetime, timezone
import hashlib
import json

from mcp_siu.pcpa_iis import indicator as iis_indicator

SCHEMA = "vata-pcpa-windows-events-v1"

RULES = {
    ("Microsoft-Windows-TaskScheduler/Operational", 106): (
        "scheduled_tasks", "TASK_REGISTERED"
    ),
    ("Security", 4698): (
        "scheduled_tasks", "TASK_CREATED"
    ),
    ("Security", 4720): (
        "unauthorized_accounts", "ACCOUNT_CREATED"
    ),
    ("Security", 4728): (
        "privilege_changes", "GROUP_MEMBER_ADDED"
    ),
    ("Security", 4732): (
        "privilege_changes", "GROUP_MEMBER_ADDED"
    ),
    ("Security", 4756): (
        "privilege_changes", "GROUP_MEMBER_ADDED"
    ),
    ("System", 7045): (
        "services", "SERVICE_INSTALLED"
    ),
    ("Microsoft-Windows-Windows Defender/Operational", 5007): (
        "defender_configuration", "CONFIGURATION_CHANGED"
    ),
}

FIELDS = {
    "channel", "event_id", "record_id",
    "computer", "timestamp", "data",
}


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("utf-8")


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Invalid timestamp")

    parsed = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if parsed.tzinfo is None:
        raise ValueError("Timezone required")

    return parsed.astimezone(timezone.utc)


def analyze(record):
    if not isinstance(record, dict) or set(record) != {
        "schema", "asset", "window_start",
        "window_end", "events",
    }:
        raise ValueError("Invalid event bundle")

    if record["schema"] != SCHEMA:
        raise ValueError("Invalid schema")

    asset = record["asset"]

    if not isinstance(asset, str) or not asset.strip():
        raise ValueError("Invalid asset")

    start = timestamp(record["window_start"])
    end = timestamp(record["window_end"])

    if start >= end:
        raise ValueError("Invalid observation window")

    events = record["events"]

    if not isinstance(events, list):
        raise ValueError("Invalid events")

    if len(events) > 100000:
        raise ValueError("Too many events")

    seen = {}
    indicators = []
    duplicates = 0
    unmatched = 0

    for event in events:
        if not isinstance(event, dict) or set(event) != FIELDS:
            raise ValueError("Invalid event fields")

        for field in ("channel", "computer"):
            if (
                not isinstance(event[field], str)
                or not event[field].strip()
            ):
                raise ValueError("Invalid event identity")

        if event["computer"].casefold() != asset.casefold():
            raise ValueError("Asset mismatch")

        for field in ("event_id", "record_id"):
            if type(event[field]) is not int or event[field] <= 0:
                raise ValueError("Invalid numeric event field")

        if not isinstance(event["data"], dict):
            raise ValueError("Invalid event data")

        when = timestamp(event["timestamp"])

        if not start <= when < end:
            raise ValueError("Event outside observation window")

        digest = hashlib.sha256(canonical(event)).hexdigest()

        key = (
            event["computer"].casefold(),
            event["channel"],
            event["record_id"],
        )

        if key in seen:
            if seen[key] != digest:
                raise ValueError("Conflicting event identity")
            duplicates += 1
            continue

        seen[key] = digest

        rule = iis_indicator(event) or RULES.get((
            event["channel"], event["event_id"]
        ))

        if rule is None:
            unmatched += 1
            continue

        domain, indicator = rule

        indicators.append({
            "domain": domain,
            "indicator": indicator,
            "event_id": event["event_id"],
            "record_id": event["record_id"],
            "channel": event["channel"],
            "timestamp": when.isoformat(),
            "event_sha256": digest,
            "disposition": "REQUIRES_INVESTIGATION",
        })

    indicators.sort(key=lambda row: (
        row["timestamp"],
        row["channel"],
        row["record_id"],
    ))

    return {
        "schema": "vata-pcpa-windows-analysis-v1",
        "asset": asset,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "input_sha256": hashlib.sha256(
            canonical({
                **record,
                "window_start": start.isoformat(),
                "window_end": end.isoformat(),
            })
        ).hexdigest(),
        "events_received": len(events),
        "unique_events": len(seen),
        "duplicate_events": duplicates,
        "unmatched_events": unmatched,
        "indicator_count": len(indicators),
        "indicators": indicators,
        "investigation_status": (
            "REVIEW_REQUIRED"
            if indicators else
            "NO_MATCHING_INDICATORS"
        ),
        "persistence_verdict": "INDETERMINATE",
        "coverage": "NOT_ESTABLISHED",
        "evidence_authenticity": "NOT_VERIFIED",
        "intent": "UNDETERMINED",
    }
