"""A01: Explicit Bitcoin verification must not fail open."""

import pytest
from unittest.mock import patch
from mcp_siu.verify import verify


@pytest.mark.parametrize("status,ok,required,expected", [
    ("NOT_CHECKED", True, True, "INCOMPLETE"),
    ("PENDING_BITCOIN", True, True, "INCOMPLETE"),
    ("PENDING_ATTESTATION", True, True, "INCOMPLETE"),
    ("NO_PROOF", True, True, "INCOMPLETE"),
    ("COMMITS_OK", True, True, "INCOMPLETE"),
    ("ANCHORED:block_978653", True, True, "VERIFIED"),
    ("PROOF_MISMATCH", False, True, "FAILED"),
    ("MERKLE_MISMATCH", False, True, "FAILED"),
    ("PROOF_INVALID", False, True, "FAILED"),
    ("NO_PROOF", True, False, "VERIFIED"),
    ("COMMITS_OK", True, False, "VERIFIED"),
])
def test_bitcoin_verdict_contract(status, ok, required, expected):
    with patch("mcp_siu.verify.check_integrity",
               return_value=("INTACT", "", True)), \
         patch("mcp_siu.verify.check_signature",
               return_value=("SIGNED_BY:test", "", True)), \
         patch("mcp_siu.verify.check_timestamp",
               return_value=(status, "", ok)):
        result = verify(b"{}", do_bitcoin=required)

    assert result["verdict"] == expected
    assert result["verified"] == (expected == "VERIFIED")


def test_signed_record_without_required_bitcoin_proof():
    import json
    from mcp_siu.certify import canon, sha
    from mcp_siu.opsign import gen_keypair, sign_record

    private, public = gen_keypair()
    record = {"casefile": "mcp-siu-casefile-v2"}
    record["casefile_sha256"] = sha(canon(record))
    signed = sign_record(record, private, "test")
    raw = json.dumps(signed).encode()
    keys = {"test": public}

    required = verify(raw, pub=keys, do_bitcoin=True)
    optional = verify(raw, pub=keys, do_bitcoin=False)

    assert required["integrity"]["status"] == "INTACT"
    assert required["timestamp"]["status"] == "NO_PROOF"
    assert required["verdict"] == "INCOMPLETE"
    assert required["verified"] is False
    assert optional["verdict"] == "VERIFIED"


@pytest.mark.parametrize("mode,expected_status,expected_verdict", [
    ("pending", "PENDING_BITCOIN", "INCOMPLETE"),
    ("offline", "NOT_CHECKED", "INCOMPLETE"),
    ("confirmed", "ANCHORED:block_978653", "VERIFIED"),
])
def test_bitcoin_integration(mode, expected_status, expected_verdict):
    import io
    import json
    import hashlib
    from mcp_siu.certify import canon, sha
    from mcp_siu.opsign import gen_keypair, sign_record
    from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
    from opentimestamps.core.op import OpSHA256
    from opentimestamps.core.serialize import StreamSerializationContext
    from opentimestamps.core.notary import (
        PendingAttestation,
        BitcoinBlockHeaderAttestation,
    )

    private, public = gen_keypair()
    record = {"casefile": "mcp-siu-casefile-v2"}
    record["casefile_sha256"] = sha(canon(record))
    raw = canon(sign_record(record, private, "test"))
    digest = hashlib.sha256(raw).digest()
    stamp = Timestamp(digest)

    if mode == "pending":
        stamp.attestations.add(
            PendingAttestation("https://calendar.example")
        )
    else:
        stamp.attestations.add(
            BitcoinBlockHeaderAttestation(978653)
        )

    buf = io.BytesIO()
    DetachedTimestampFile(OpSHA256(), stamp).serialize(
        StreamSerializationContext(buf)
    )
    proof = buf.getvalue()

    def mock_response(url, timeout=20):
        if mode == "offline":
            raise OSError("Simulated network unavailable")
        if mode == "pending":
            pytest.fail("Unexpected network request")
        if "/block-height/" in url:
            return io.BytesIO(b"0" * 64)
        return io.BytesIO(json.dumps({
            "merkle_root": digest[::-1].hex(),
            "timestamp": 1796320476,
        }).encode())

    with patch("urllib.request.urlopen", side_effect=mock_response):
        result = verify(
            raw, pub={"test": public},
            ots_bytes=proof, do_bitcoin=True
        )

    assert result["timestamp"]["status"] == expected_status
    assert result["verdict"] == expected_verdict
    assert result["verified"] == (expected_verdict == "VERIFIED")
