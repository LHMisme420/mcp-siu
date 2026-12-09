"""Passive, deterministic daily telemetry summaries."""
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone

VERSION = "behavior-v0.2"


def seal(report):
    payload = {k: v for k, v in report.items()
               if k != "report_sha256"}
    report["report_sha256"] = hashlib.sha256(
        json.dumps(payload, sort_keys=True,
                   separators=(",", ":"),
                   allow_nan=False).encode()
    ).hexdigest()
    return report


def summarize(raw: bytes):
    report = {
        "schema": VERSION,
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "status": "INDETERMINATE",
        "days": [],
        "limitations": [
            "Client identifiers do not establish identity.",
            "Untagged traffic is not necessarily external.",
            "Observed timestamps do not establish collection uptime.",
            "Request volume does not establish compromise.",
        ],
    }

    records = []
    lab_clients = set()

    for n, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            r = json.loads(line)
            if not isinstance(r, dict):
                raise ValueError()
            ts = datetime.fromisoformat(r["ts"].replace("Z", "+00:00"))
            if ts.tzinfo is None:
                raise ValueError()
            ts = ts.astimezone(timezone.utc)
            h = r.get("headers", {})
            if isinstance(h, str):
                h = json.loads(h)
            if not isinstance(h, dict):
                raise ValueError()
            client = r.get("client")
            if not isinstance(client, str) or not client.strip():
                raise ValueError()
            normalized = {k.lower(): v for k, v in h.items()}
            tagged = "x-lab-run" in normalized
            healthcheck = normalized.get("x-lab-run") == "telemetry-healthcheck"
            records.append((ts, client, tagged, healthcheck))
            if tagged:
                lab_clients.add(client)
        except (ValueError, TypeError, KeyError, AttributeError,
                UnicodeError, RecursionError):
            report["reason"] = f"Invalid record at line {n}"
            return seal(report)

    days = defaultdict(list)
    for ts, client, tagged, healthcheck in records:
        days[ts.date().isoformat()].append((ts, client, tagged, healthcheck))

    for day, rows in sorted(days.items()):
        counts = {
            "lab_tagged": 0,
            "lab_associated_untagged": 0,
            "unclassified_untagged": 0,
        }
        for ts, client, tagged, healthcheck in rows:
            category = (
                "lab_tagged" if tagged else
                "lab_associated_untagged" if client in lab_clients else
                "unclassified_untagged"
            )
            counts[category] += 1

        report["days"].append({
            "date_utc": day,
            "requests": len(rows),
            "healthcheck_requests": sum(r[3] for r in rows),
            "non_healthcheck_requests": sum(not r[3] for r in rows),
            "distinct_client_ids": len({r[1] for r in rows}),
            "first_observed": min(r[0] for r in rows).isoformat(),
            "last_observed": max(r[0] for r in rows).isoformat(),
            "classification": counts,
            "collection_coverage": "NOT_ESTABLISHED",
        })

    report["comparisons"] = []
    for previous, current in zip(report["days"], report["days"][1:]):
        before = previous["non_healthcheck_requests"]
        after = current["non_healthcheck_requests"]
        report["comparisons"].append({
            "from_date": previous["date_utc"],
            "to_date": current["date_utc"],
            "observed_request_delta": after - before,
            "observed_request_change_pct": round(
                100 * (after - before) / before, 2
            ) if before else None,
            "comparison_basis": "exported non-healthcheck record counts",
            "coverage_comparability": "NOT_ESTABLISHED",
            "threat_escalation": "NOT_ESTABLISHED",
        })

    if records:
        report["status"] = "SUMMARIZED"
    else:
        report["reason"] = "No request records"

    return seal(report)
