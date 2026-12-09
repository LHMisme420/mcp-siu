"""Passive behavioral composition comparisons."""
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone

from mcp_siu.behavior import seal

VERSION = "drift-v1"
METHODS = {
    "GET", "POST", "HEAD", "OPTIONS",
    "PUT", "PATCH", "DELETE", "CONNECT", "TRACE",
}


def summarize_drift(raw: bytes):
    report = {
        "schema": VERSION,
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "status": "INDETERMINATE",
        "days": [],
        "comparisons": [],
        "limitations": [
            "Observed composition is not threat attribution.",
            "Collection comparability is not established.",
            "Laboratory labels are self-reported.",
            "Unknown categories do not establish malicious intent.",
        ],
    }

    days = defaultdict(Counter)
    excluded = 0

    for n, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            r = json.loads(line)
            ts = datetime.fromisoformat(
                r["ts"].replace("Z", "+00:00")
            )
            if ts.tzinfo is None:
                raise ValueError()
            h = r.get("headers", {})
            if isinstance(h, str):
                h = json.loads(h)
            if not isinstance(h, dict):
                raise ValueError()
            method = r.get("method", "")
            if not isinstance(method, str):
                raise ValueError()

            if any(k.lower() == "x-lab-run" for k in h):
                excluded += 1
                continue

            day = ts.astimezone(timezone.utc).date().isoformat()
            method = method.upper()
            category = method if method in METHODS else (
                "MISSING" if not method else "OTHER"
            )
            days[day][category] += 1

        except (ValueError, TypeError, KeyError, AttributeError,
                UnicodeError, RecursionError):
            report["reason"] = f"Invalid record at line {n}"
            return seal(report)

    report["excluded_tagged_records"] = excluded

    for day, counts in sorted(days.items()):
        report["days"].append({
            "date_utc": day,
            "records": sum(counts.values()),
            "method_counts": dict(sorted(counts.items())),
            "collection_coverage": "NOT_ESTABLISHED",
        })

    for before, after in zip(report["days"], report["days"][1:]):
        a = before["method_counts"]
        b = after["method_counts"]
        categories = sorted(set(a) | set(b))

        distance = 0.5 * sum(
            abs(a.get(k, 0) / before["records"]
                - b.get(k, 0) / after["records"])
            for k in categories
        )

        elapsed_days = (
            datetime.fromisoformat(after["date_utc"])
            - datetime.fromisoformat(before["date_utc"])
        ).days

        report["comparisons"].append({
            "elapsed_days": elapsed_days,
            "intervening_unobserved_days": elapsed_days - 1,
            "consecutive_calendar_days": elapsed_days == 1,
            "from_date": before["date_utc"],
            "to_date": after["date_utc"],
            "composition_distance": round(distance, 6),
            "newly_observed_categories": sorted(set(b) - set(a)),
            "no_longer_observed_categories": sorted(set(a) - set(b)),
            "coverage_comparability": "NOT_ESTABLISHED",
            "threat_escalation": "NOT_ESTABLISHED",
        })

    if report["days"]:
        report["status"] = "SUMMARIZED"
    else:
        report["reason"] = "No eligible records"

    return seal(report)
