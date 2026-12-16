"""Cryptographically bound PCPA analysis receipts."""

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from mcp_siu.pcpa_xml import analyze_xml

SCHEMA = "vata-pcpa-signed-analysis-v1"
DOMAIN = b"VATA-PCPA-ANALYSIS-V1\x00"


def canonical(value):
    return DOMAIN + json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def key_id(key):
    raw = key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()


def seal(raw, asset, start, end, key):
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ed25519 signing key required")

    body = {
        "schema": SCHEMA,
        "analysis": analyze_xml(raw, asset, start, end),
    }

    signature = key.sign(canonical(body))

    return {
        **body,
        "signature": {
            "alg": "ed25519",
            "key_id": key_id(key.public_key()),
            "value": base64.b64encode(signature).decode("ascii"),
        },
    }


def verify(envelope, raw, key):
    try:
        if not isinstance(key, Ed25519PublicKey):
            return "INVALID_KEY"

        if not isinstance(envelope, dict) or set(envelope) != {
            "schema", "analysis", "signature"
        }:
            return "INVALID_EVIDENCE"

        if envelope["schema"] != SCHEMA:
            return "INVALID_EVIDENCE"

        signature = envelope["signature"]

        if not isinstance(signature, dict) or set(signature) != {
            "alg", "key_id", "value"
        }:
            return "INVALID_EVIDENCE"

        if signature["alg"] != "ed25519":
            return "INVALID_EVIDENCE"

        if signature["key_id"] != key_id(key):
            return "UNKNOWN_KEY"

        encoded = signature["value"]

        if not isinstance(encoded, str):
            return "INVALID_EVIDENCE"

        decoded = base64.b64decode(encoded, validate=True)

        if (
            len(decoded) != 64
            or base64.b64encode(decoded).decode("ascii") != encoded
        ):
            return "INVALID_EVIDENCE"

        body = {
            "schema": envelope["schema"],
            "analysis": envelope["analysis"],
        }

        key.verify(decoded, canonical(body))

        analysis = body["analysis"]

        if not isinstance(analysis, dict):
            return "INVALID_EVIDENCE"

        if hashlib.sha256(raw).hexdigest() != analysis.get(
            "source_sha256"
        ):
            return "SOURCE_MISMATCH"

        expected = analyze_xml(
            raw,
            analysis["asset"],
            analysis["window_start"],
            analysis["window_end"],
        )

        if canonical(expected) != canonical(analysis):
            return "ANALYSIS_MISMATCH"

        return "VERIFIED"

    except InvalidSignature:
        return "SIGNATURE_INVALID"

    except (
        ValueError, TypeError, KeyError,
        UnicodeError, OverflowError, RecursionError
    ):
        return "INVALID_EVIDENCE"
