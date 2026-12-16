"""Read-only persistence evidence qualification."""

import argparse
import json
from pathlib import Path

SCHEMA = "vata-pcpa-evidence-v1"

DOMAINS = (
    "web_shells",
    "unauthorized_accounts",
    "privilege_changes",
    "scheduled_tasks",
    "services",
    "alternative_credentials",
    "outbound_activity",
)

STATUSES = {
    "OBSERVED",
    "NOT_OBSERVED",
    "NOT_ASSESSED",
    "INCONCLUSIVE",
}

EXIT_CODES = {
    "NO_PERSISTENCE_OBSERVED": 0,
    "PERSISTENCE_OBSERVED": 10,
    "INDETERMINATE": 20,
    "INVALID_EVIDENCE": 30,
}


def assess(record):
    if not isinstance(record, dict):
        raise ValueError("Expected evidence object")

    if set(record) != {"schema", "asset", "observations"}:
        raise ValueError("Invalid evidence fields")

    if record["schema"] != SCHEMA:
        raise ValueError("Invalid schema")

    asset = record["asset"]
    if not isinstance(asset, str) or not asset.strip():
        raise ValueError("Asset identifier required")

    rows = record["observations"]
    if not isinstance(rows, list):
        raise ValueError("Observations must be a list")

    observed = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
            "domain", "status", "evidence_refs"
        }:
            raise ValueError("Invalid observation")

        domain = row["domain"]
        status = row["status"]
        refs = row["evidence_refs"]

        if not isinstance(domain, str):
            raise ValueError("Invalid domain type")

        if domain not in DOMAINS or domain in observed:
            raise ValueError("Unknown or duplicate domain")

        if not isinstance(status, str):
            raise ValueError("Invalid status type")

        if status not in STATUSES:
            raise ValueError("Invalid observation status")

        if not isinstance(refs, list) or any(
            not isinstance(ref, str) or not ref.strip()
            for ref in refs
        ):
            raise ValueError("Invalid evidence references")

        if status in {"OBSERVED", "NOT_OBSERVED"} and not refs:
            raise ValueError("Evidence references required")

        observed[domain] = {
            "status": status,
            "evidence_refs": refs,
        }

    missing = [d for d in DOMAINS if d not in observed]

    findings = [
        d for d in DOMAINS
        if observed.get(d, {}).get("status") == "OBSERVED"
    ]

    incomplete = [
        d for d in DOMAINS
        if observed.get(d, {}).get("status")
        not in {"OBSERVED", "NOT_OBSERVED"}
    ]

    if findings:
        verdict = "PERSISTENCE_OBSERVED"
    elif incomplete:
        verdict = "INDETERMINATE"
    else:
        verdict = "NO_PERSISTENCE_OBSERVED"

    return {
        "schema": "vata-pcpa-assessment-v1",
        "asset": asset,
        "verdict": verdict,
        "findings": findings,
        "missing_domains": missing,
        "incomplete_domains": incomplete,
        "domains_required": len(DOMAINS),
        "domains_qualified": len(DOMAINS) - len(incomplete),
        "scope": "DECLARED_DOMAINS_ONLY",
        "evidence_source": "CALLER_SUPPLIED",
        "evidence_authenticity": "NOT_VERIFIED",
        "observations": observed,
    }


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("Invalid JSON constant")


def main():
    parser = argparse.ArgumentParser(
        description="VATA persistence evidence assessment"
    )
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()

    try:
        with args.evidence.open("rb") as stream:
            raw = stream.read(8 * 1024 * 1024 + 1)

        if len(raw) > 8 * 1024 * 1024:
            raise ValueError("Evidence exceeds size limit")

        record = json.loads(
            raw,
            object_pairs_hook=unique_keys,
            parse_constant=reject_constant,
        )
        result = assess(record)

    except (OSError, ValueError, TypeError, UnicodeError):
        result = {
            "verdict": "INVALID_EVIDENCE",
            "evidence_authenticity": "NOT_VERIFIED",
        }

    if result["verdict"] in {
        "NO_PERSISTENCE_OBSERVED",
        "PERSISTENCE_OBSERVED",
    }:
        result["submitted_verdict"] = result["verdict"]
        result["verdict"] = "INDETERMINATE"
        result["observation_validity"] = "CALLER_ASSERTED"
        result["containment"] = "NOT_ESTABLISHED"

    print(json.dumps(result, indent=2, sort_keys=True))
    return EXIT_CODES[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
