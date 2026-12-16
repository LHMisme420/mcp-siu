"""Combined PCAA and PCPA artifact verification."""

import hashlib

from mcp_authscan.pcaa_lifecycle_signing import (
    verify as verify_authority,
)
from mcp_siu.pcpa_receipt import (
    verify as verify_persistence,
)
from mcp_siu.pcpa_closure import evaluate


def assess_artifacts(
    authority_receipt,
    authority_key,
    persistence_receipt,
    persistence_xml,
    persistence_key,
):
    authority_status = verify_authority(
        authority_receipt, authority_key
    )

    persistence_status = verify_persistence(
        persistence_receipt,
        persistence_xml,
        persistence_key,
    )

    authority_verified = authority_status == "VERIFIED"
    persistence_verified = persistence_status == "VERIFIED"

    authority = (
        authority_receipt["record"]["assessment"]["verdict"]
        if authority_verified else "INVALID_CONTROLS"
    )

    persistence = (
        persistence_receipt["analysis"]["persistence_verdict"]
        if persistence_verified else "INVALID_EVIDENCE"
    )

    result = evaluate(authority, persistence)

    result["schema"] = "vata-combined-assurance-v1"
    result["input_source"] = "ARTIFACT_VERIFICATION"
    result["authority_verification"] = authority_status
    result["persistence_verification"] = persistence_status
    result["artifact_binding"] = "NOT_ESTABLISHED"

    result["blockers"].append(
        "COMMON_ASSET_AND_INCIDENT_BINDING_NOT_ESTABLISHED"
    )

    result["blockers"].append(
        "COMMON_OBSERVATION_WINDOW_NOT_ESTABLISHED"
    )

    result["authority_environment"] = (
        authority_receipt["record"]["environment"]
        if authority_verified else None
    )

    result["persistence_asset"] = (
        persistence_receipt["analysis"]["asset"]
        if persistence_verified else None
    )

    result["persistence_source_sha256"] = (
        hashlib.sha256(persistence_xml).hexdigest()
        if persistence_verified else None
    )

    if not authority_verified or not persistence_verified:
        result["decision"] = "INVALID_ASSURANCE_ARTIFACT"

    return result
