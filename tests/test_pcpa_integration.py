import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_siu.pcpa_receipt import seal
from mcp_siu.pcpa_integration import assess_artifacts
from mcp_siu import pcpa_integration as integration

from test_pcpa_receipt import RAW, ASSET, START, END


def fixture():
    key = Ed25519PrivateKey.generate()
    receipt = seal(RAW, ASSET, START, END, key)
    return key, receipt


def test_invalid_authority_with_real_signed_persistence():
    key, receipt = fixture()

    result = assess_artifacts(
        {}, key.public_key(),
        receipt, RAW, key.public_key(),
    )

    assert result["authority_verification"] == "UNREADABLE"
    assert result["persistence_verification"] == "VERIFIED"
    assert result["decision"] == "INVALID_ASSURANCE_ARTIFACT"
    assert result["closure_authorized"] is False


@pytest.mark.parametrize("verdict", [
    "ALL_TESTED_BOUNDARIES_REFUSED",
    "RESIDUAL_AUTHORITY_OBSERVED",
    "NOT_OBSERVED",
    "INVALID_CONTROLS",
])
def test_verified_authority_policy(monkeypatch, verdict):
    key, receipt = fixture()

    # Isolate integration policy from the upstream collector.
    monkeypatch.setattr(
        integration,
        "verify_authority",
        lambda envelope, public: "VERIFIED",
    )

    authority = {
        "record": {
            "environment": "CONTROLLED_LOOPBACK",
            "assessment": {"verdict": verdict},
        }
    }

    result = assess_artifacts(
        authority, key.public_key(),
        receipt, RAW, key.public_key(),
    )

    assert result["authority_classification"] == verdict
    assert result["persistence_verification"] == "VERIFIED"
    assert result["closure_authorized"] is False
    assert result["artifact_binding"] == "NOT_ESTABLISHED"

    assert (
        "COMMON_ASSET_AND_INCIDENT_BINDING_NOT_ESTABLISHED"
        in result["blockers"]
    )

    if verdict == "RESIDUAL_AUTHORITY_OBSERVED":
        assert result["decision"] == "REPORTED_RESIDUAL_RISK"


def test_modified_xml():
    key, receipt = fixture()

    result = assess_artifacts(
        {}, key.public_key(),
        receipt, RAW + b"\n", key.public_key(),
    )

    assert result["persistence_verification"] == "SOURCE_MISMATCH"
    assert result["closure_authorized"] is False


def test_wrong_persistence_key():
    key, receipt = fixture()
    other = Ed25519PrivateKey.generate()

    result = assess_artifacts(
        {}, key.public_key(),
        receipt, RAW, other.public_key(),
    )

    assert result["persistence_verification"] == "UNKNOWN_KEY"
    assert result["closure_authorized"] is False


def test_tampered_persistence_receipt():
    key, receipt = fixture()
    receipt["analysis"]["indicator_count"] = 0

    result = assess_artifacts(
        {}, key.public_key(),
        receipt, RAW, key.public_key(),
    )

    assert result["persistence_verification"] == "SIGNATURE_INVALID"
    assert result["closure_authorized"] is False
