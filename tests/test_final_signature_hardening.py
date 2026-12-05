import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
from mcp_siu.reconcile import sign, _verify


def test_reconciliation_rejects_wrong_signature_algorithm():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    keys = {
        "approver": {
            "role": "approver",
            "public_key": base64.urlsafe_b64encode(public).decode(),
        }
    }

    record = sign({"mandate_id": "test"}, private, "approver")
    assert _verify(record, keys, "approver")[0]

    record["signature"]["alg"] = "unsupported"
    assert not _verify(record, keys, "approver")[0]

    del record["signature"]["alg"]
    assert not _verify(record, keys, "approver")[0]


def test_equivalent_public_key_encodings():
    from mcp_siu.reconcile import _same_public_key

    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    padded = base64.urlsafe_b64encode(public).decode()
    unpadded = padded.rstrip("=")

    assert padded != unpadded
    assert _same_public_key(padded, unpadded)

    other = Ed25519PrivateKey.generate().public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    assert not _same_public_key(
        padded, base64.urlsafe_b64encode(other).decode()
    )


def test_separation_of_duties_equivalent_key_encodings():
    import json
    from mcp_siu.reconcile import reconcile, mandate_sha256

    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    padded = base64.urlsafe_b64encode(public).decode()

    keys = {
        "approver": {
            "role": "approver",
            "public_key": padded,
        },
        "executor": {
            "role": "executor",
            "public_key": padded.rstrip("="),
        },
    }

    mandate = sign({
        "mandate_id": "m1",
        "principal": "organization",
        "agent": "agent1",
        "tool": "pay",
        "payee": "recipient",
        "currency": "USD",
        "max_amount": "500.00",
        "max_uses": 1,
        "not_before": "2026-12-04T00:00:00Z",
        "not_after": "2026-12-05T00:00:00Z",
    }, private, "approver")

    receipt = sign({
        "request_id": "r1",
        "ts": "2026-12-04T12:00:00Z",
        "agent": "agent1",
        "tool": "pay",
        "arguments": {
            "mandate_id": "m1",
            "payee": "recipient",
            "currency": "USD",
            "amount": "100.00",
        },
        "seq": 1,
        "prev": None,
        "mandate_sha256": mandate_sha256(mandate),
    }, private, "executor")

    result = reconcile(
        json.dumps(mandate).encode(),
        json.dumps(receipt).encode(),
        keys,
    )

    transaction = result["transactions"][0]
    findings = {f["id"] for f in transaction["findings"]}

    assert "R17_SAME_KEY_AUTHORIZED_AND_EXECUTED" in findings
    assert transaction["disposition"] == "REVIEW"
    assert result["authentication"]["chain"] == "INTACT"
    assert not any(
        f["kind"] == "HARD"
        for f in transaction["findings"]
    )
