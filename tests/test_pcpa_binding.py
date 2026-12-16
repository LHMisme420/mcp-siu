import uuid

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_siu.pcpa_binding import seal, verify


START = "2026-12-16T12:00:00Z"
END = "2026-12-16T13:00:00Z"
ASSET = "lab.example"


@pytest.fixture
def bundle():
    authority = {
        "record": {
            "receipts": [
                {"observed_at": "2026-12-16T12:30:00Z"}
            ]
        }
    }

    persistence = {
        "analysis": {
            "asset": ASSET,
            "window_start": START,
            "window_end": END,
        }
    }

    key = Ed25519PrivateKey.generate()
    incident = str(uuid.uuid4())

    binding = seal(
        incident, ASSET, START, END,
        authority, persistence, key,
    )

    return authority, persistence, key, binding


def test_valid_declaration(bundle):
    a, p, k, b = bundle
    assert verify(b, a, p, k.public_key()) == (
        "VERIFIED_DECLARATION"
    )
    assert b["statement"]["authority_asset_verified"] is False
    assert b["statement"]["incident_identity_verified"] is False


@pytest.mark.parametrize("target", ["authority", "persistence"])
def test_artifact_substitution(bundle, target):
    a, p, k, b = bundle
    (a if target == "authority" else p)["extra"] = True
    assert verify(b, a, p, k.public_key()) == "ARTIFACT_MISMATCH"


@pytest.mark.parametrize("field,value", [
    ("incident_id", str(uuid.uuid4())),
    ("asset", "other.example"),
    ("authority_asset_verified", True),
    ("incident_identity_verified", True),
    ("binding_basis", "INDEPENDENTLY_VERIFIED"),
])
def test_statement_tampering(bundle, field, value):
    a, p, k, b = bundle
    b["statement"][field] = value
    assert verify(b, a, p, k.public_key()) == "SIGNATURE_INVALID"


def test_wrong_key(bundle):
    a, p, k, b = bundle
    other = Ed25519PrivateKey.generate()
    assert verify(b, a, p, other.public_key()) == "UNKNOWN_KEY"


@pytest.mark.parametrize("bad", [None, [], {}, "invalid"])
def test_malformed_binding(bundle, bad):
    a, p, k, b = bundle
    assert verify(bad, a, p, k.public_key()) == "INVALID_BINDING"


@pytest.mark.parametrize("observed", [
    "2026-12-16T11:59:59Z",
    END,
])
def test_outside_window(bundle, observed):
    a, p, k, b = bundle
    a["record"]["receipts"][0]["observed_at"] = observed
    with pytest.raises(ValueError):
        seal(str(uuid.uuid4()), ASSET, START, END, a, p, k)


def test_asset_mismatch(bundle):
    a, p, k, b = bundle
    with pytest.raises(ValueError):
        seal(str(uuid.uuid4()), "wrong", START, END, a, p, k)


def test_window_mismatch(bundle):
    a, p, k, b = bundle
    p["analysis"]["window_end"] = "2026-12-16T14:00:00Z"
    with pytest.raises(ValueError):
        seal(str(uuid.uuid4()), ASSET, START, END, a, p, k)


def test_invalid_incident_id(bundle):
    a, p, k, b = bundle
    with pytest.raises(ValueError):
        seal("invalid", ASSET, START, END, a, p, k)


def test_binding_does_not_verify_underlying_receipts(bundle):
    from mcp_siu.pcpa_binding import assess_bound_artifacts

    a, p, k, b = bundle

    result = assess_bound_artifacts(
        a, k.public_key(),
        p, b"invalid XML", k.public_key(),
        b, k.public_key(),
    )

    assert result["binding_verification"] == "VERIFIED_DECLARATION"
    assert result["artifact_binding"] == "NOT_ESTABLISHED"
    assert result["closure_authorized"] is False
    assert result["operator_declared_incident"] is None


def test_binding_preserves_closure_blockers(bundle, monkeypatch):
    import mcp_siu.pcpa_binding as module

    a, p, k, b = bundle

    def qualified(*args):
        return {
            "authority_verification": "VERIFIED",
            "persistence_verification": "VERIFIED",
            "artifact_binding": "NOT_ESTABLISHED",
            "closure_authorized": False,
            "blockers": [
                "COMMON_ASSET_AND_INCIDENT_BINDING_NOT_ESTABLISHED",
                "SOURCE_AUTHENTICITY_NOT_ESTABLISHED",
            ],
        }

    monkeypatch.setattr(module, "assess_artifacts", qualified)

    result = module.assess_bound_artifacts(
        a, k.public_key(),
        p, b"", k.public_key(),
        b, k.public_key(),
    )

    assert result["artifact_binding"] == (
        "SIGNED_OPERATOR_DECLARATION"
    )
    assert result["closure_authorized"] is False
    assert "SOURCE_AUTHENTICITY_NOT_ESTABLISHED" in result["blockers"]
    assert (
        "COMMON_ASSET_AND_INCIDENT_BINDING_NOT_ESTABLISHED"
        in result["blockers"]
    )
