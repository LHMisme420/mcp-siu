"""Signed operator-declared incident linkage."""

import base64
import hashlib
import json
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from mcp_siu.pcpa_receipt import key_id
from mcp_siu.pcpa_windows import timestamp
from mcp_siu.pcpa_integration import assess_artifacts

SCHEMA = "vata-incident-binding-v1"
DOMAIN = b"VATA-INCIDENT-BINDING-V1\x00"


def canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def statement(incident_id, asset, start, end,
              authority, persistence):
    if not isinstance(incident_id, str):
        raise ValueError("Invalid incident identifier")

    identifier = uuid.UUID(incident_id)

    if identifier.version != 4 or str(identifier) != incident_id:
        raise ValueError("Canonical UUID4 required")

    if not isinstance(asset, str) or not asset.strip():
        raise ValueError("Invalid asset")

    if len(asset) > 255:
        raise ValueError("Asset too long")

    start, end = timestamp(start), timestamp(end)

    if start >= end:
        raise ValueError("Invalid observation window")

    analysis = persistence["analysis"]

    if analysis["asset"].casefold() != asset.casefold():
        raise ValueError("Persistence asset mismatch")

    if (
        timestamp(analysis["window_start"]) != start
        or timestamp(analysis["window_end"]) != end
    ):
        raise ValueError("Persistence window mismatch")

    receipts = authority["record"]["receipts"]

    if not isinstance(receipts, list) or not receipts:
        raise ValueError("Missing authority observations")

    for receipt in receipts:
        observed = timestamp(receipt["observed_at"])
        if not start <= observed < end:
            raise ValueError("Authority observation outside window")

    return {
        "schema": SCHEMA,
        "incident_id": incident_id,
        "asset": asset,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "authority_sha256": digest(authority),
        "persistence_sha256": digest(persistence),
        "binding_basis": "OPERATOR_DECLARATION",
        "authority_asset_verified": False,
        "incident_identity_verified": False,
    }


def seal(incident_id, asset, start, end,
         authority, persistence, key):
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ed25519 signing key required")

    body = statement(
        incident_id, asset, start, end,
        authority, persistence,
    )

    return {
        "statement": body,
        "signature": {
            "alg": "ed25519",
            "key_id": key_id(key.public_key()),
            "value": base64.b64encode(
                key.sign(DOMAIN + canonical(body))
            ).decode("ascii"),
        },
    }


def verify(binding, authority, persistence, key):
    try:
        if not isinstance(key, Ed25519PublicKey):
            return "INVALID_KEY"

        if not isinstance(binding, dict) or set(binding) != {
            "statement", "signature"
        }:
            return "INVALID_BINDING"

        body = binding["statement"]
        sig = binding["signature"]

        if not isinstance(sig, dict) or set(sig) != {
            "alg", "key_id", "value"
        }:
            return "INVALID_BINDING"

        if sig["alg"] != "ed25519":
            return "INVALID_BINDING"

        if sig["key_id"] != key_id(key):
            return "UNKNOWN_KEY"

        encoded = sig["value"]

        if not isinstance(encoded, str):
            return "INVALID_BINDING"

        raw = base64.b64decode(encoded, validate=True)

        if len(raw) != 64 or (
            base64.b64encode(raw).decode("ascii") != encoded
        ):
            return "INVALID_BINDING"

        key.verify(raw, DOMAIN + canonical(body))

        if (
            body["authority_sha256"] != digest(authority)
            or body["persistence_sha256"] != digest(persistence)
        ):
            return "ARTIFACT_MISMATCH"

        expected = statement(
            body["incident_id"],
            body["asset"],
            body["window_start"],
            body["window_end"],
            authority,
            persistence,
        )

        if canonical(body) != canonical(expected):
            return "INVALID_BINDING"

        return "VERIFIED_DECLARATION"

    except InvalidSignature:
        return "SIGNATURE_INVALID"

    except (
        ValueError, TypeError, KeyError, AttributeError,
        UnicodeError, OverflowError, RecursionError
    ):
        return "INVALID_BINDING"


def assess_bound_artifacts(
    authority, authority_key,
    persistence, persistence_xml, persistence_key,
    binding, operator_key,
):
    result = assess_artifacts(
        authority, authority_key,
        persistence, persistence_xml, persistence_key,
    )

    status = verify(
        binding, authority, persistence, operator_key
    )

    result["binding_verification"] = status
    result["operator_declared_incident"] = None
    result["closure_authorized"] = False

    if (
        status == "VERIFIED_DECLARATION"
        and result["authority_verification"] == "VERIFIED"
        and result["persistence_verification"] == "VERIFIED"
    ):
        result["artifact_binding"] = (
            "SIGNED_OPERATOR_DECLARATION"
        )
        result["operator_declared_incident"] = (
            binding["statement"]["incident_id"]
        )
    else:
        result["blockers"].append(
            "VERIFIED_INCIDENT_DECLARATION_UNAVAILABLE"
        )

    # A signed declaration cannot prove that both
    # observations concern the same real-world incident.
    return result
