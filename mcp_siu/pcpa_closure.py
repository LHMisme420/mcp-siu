"""Experimental incident closure decision policy.

This evaluates supplied classifications, not raw evidence.
It cannot independently authorize incident closure.
"""

AUTHORITY = frozenset({
    "ALL_TESTED_BOUNDARIES_REFUSED",
    "RESIDUAL_AUTHORITY_OBSERVED",
    "NOT_OBSERVED",
    "INVALID_CONTROLS",
})

PERSISTENCE = frozenset({
    "PERSISTENCE_OBSERVED",
    "NO_PERSISTENCE_OBSERVED",
    "INDETERMINATE",
    "INVALID_EVIDENCE",
})


def evaluate(authority, persistence):
    if not isinstance(authority, str) or authority not in AUTHORITY:
        raise ValueError("Invalid authority classification")

    if not isinstance(persistence, str) or persistence not in PERSISTENCE:
        raise ValueError("Invalid persistence classification")

    blockers = []

    if authority != "ALL_TESTED_BOUNDARIES_REFUSED":
        blockers.append("AUTHORITY_ASSURANCE_UNSATISFIED")

    if persistence != "NO_PERSISTENCE_OBSERVED":
        blockers.append("PERSISTENCE_ASSURANCE_UNSATISFIED")

    if (
        authority == "RESIDUAL_AUTHORITY_OBSERVED"
        or persistence == "PERSISTENCE_OBSERVED"
    ):
        decision = "REPORTED_RESIDUAL_RISK"

    elif (
        authority == "INVALID_CONTROLS"
        or persistence == "INVALID_EVIDENCE"
    ):
        decision = "INVALID_ASSURANCE_INPUT"

    else:
        decision = "INSUFFICIENT_EVIDENCE"

    blockers.append("SOURCE_AUTHENTICITY_NOT_ESTABLISHED")
    blockers.append("INVESTIGATION_COVERAGE_NOT_ESTABLISHED")
    blockers.append("INDEPENDENT_QUALIFICATION_REQUIRED")

    return {
        "schema": "vata-incident-closure-policy-v1",
        "authority_classification": authority,
        "persistence_classification": persistence,
        "decision": decision,
        "closure_authorized": False,
        "blockers": blockers,
        "input_source": "CALLER_SUPPLIED",
        "containment": "NOT_ESTABLISHED",
    }
