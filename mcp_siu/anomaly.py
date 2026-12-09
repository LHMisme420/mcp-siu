"""Defensive qualification of existing traffic assessments."""

import hashlib
import json

from mcp_siu.behavior import seal

VERSION = "anomaly-v1"


def qualify_assessment(assessment):
    report = {
        "schema": VERSION,
        "status": "INDETERMINATE",
        "classification": "INSUFFICIENT_EVIDENCE",
        "compromise": "NOT_ESTABLISHED",
        "limitations": [
            "Unmatched indicators do not establish safety.",
            "Matched indicators do not establish compromise.",
            "Source assessment authenticity is not established.",
        ],
    }

    if not isinstance(assessment, dict):
        return seal(report)

    verdict = assessment.get("verdict")
    coverage = assessment.get("coverage", {})
    sessions = assessment.get("sessions", {})

    if verdict not in (
        "CLEAN", "PROBED", "ATTACK_PATTERN_OBSERVED"
    ):
        return seal(report)

    if not isinstance(coverage, dict):
        return seal(report)

    if not isinstance(sessions, dict) or not sessions:
        return seal(report)

    try:
        source = json.dumps(
            assessment, sort_keys=True,
            separators=(",", ":"), allow_nan=False
        ).encode()
    except (ValueError, TypeError, RecursionError):
        return seal(report)

    report["source_assessment_sha256"] = hashlib.sha256(source).hexdigest()
    for session in sessions.values():
        if not isinstance(session, dict):
            return seal(report)
        count = session.get("requests")
        if type(count) is not int or count <= 0:
            return seal(report)

    report["source_verdict"] = verdict
    report["source_coverage_complete"] = (
        coverage.get("complete") is True
    )

    report["classification"] = (
        "RECOGNIZED_INDICATORS"
        if verdict != "CLEAN" else
        "INSUFFICIENT_EVIDENCE"
        if not report["source_coverage_complete"] else
        "NO_QUALIFYING_INDICATORS_OBSERVED"
    )

    report["status"] = "QUALIFIED"
    return seal(report)
