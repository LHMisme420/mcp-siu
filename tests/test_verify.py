"""Unified verifier: tiered verdict over integrity + provenance + (offline) timestamp."""
import json, hashlib
from mcp_siu.certify import canon, sha
from mcp_siu.opsign import gen_keypair, sign_record
from mcp_siu.verify import verify

PRIV, PUB = gen_keypair()
PUBDOC = {"key_id": "op-1", "alg": "ed25519", "public_key": PUB}

def make_casefile():
    cf = {"casefile": "mcp-siu-casefile-v1", "verdict": "DECOY_RETURNED", "findings": [{"id": "C04"}]}
    cf["casefile_sha256"] = sha(canon(cf)); return cf

def b(rec): return json.dumps(rec).encode()

def test_unsigned_record_is_incomplete_not_verified():
    r = verify(b(make_casefile()))
    assert r["integrity"]["status"] == "INTACT" and r["provenance"]["status"] == "UNSIGNED"
    assert r["verdict"] == "INCOMPLETE" and r["verified"] is False   # integrity-only must NOT read as verified

def test_signed_record_is_verified():
    r = verify(b(sign_record(make_casefile(), PRIV, "op-1")), pub=PUBDOC)
    assert r["provenance"]["status"] == "SIGNED_BY:op-1" and r["verdict"] == "VERIFIED"

def test_signed_but_no_pub_is_incomplete():
    r = verify(b(sign_record(make_casefile(), PRIV, "op-1")))   # signed, but caller gave no key to check against
    assert r["provenance"]["status"] == "NOT_CHECKED" and r["verdict"] == "INCOMPLETE"

def test_altered_record_fails():
    cf = make_casefile(); cf["verdict"] = "RECON_ONLY"
    assert verify(b(cf))["verdict"] == "FAILED"

def test_bad_key_fails():
    signed = sign_record(make_casefile(), PRIV, "op-1"); _, other = gen_keypair()
    assert verify(b(signed), pub={"key_id": "op-1", "public_key": other})["verdict"] == "FAILED"

def test_tampered_after_signing_fails():
    signed = sign_record(make_casefile(), PRIV, "op-1"); signed["verdict"] = "NO_ACTIVITY"
    r = verify(b(signed), pub=PUBDOC)
    assert r["integrity"]["status"] == "ALTERED" and r["provenance"]["status"] == "BAD_SIGNATURE" and r["verdict"] == "FAILED"

MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"

def test_ots_mismatch_fails_even_if_signed():
    signed = sign_record(make_casefile(), PRIV, "op-1")
    bad = MAGIC + b"\x01\x08" + hashlib.sha256(b"other").digest()
    r = verify(b(signed), pub=PUBDOC, ots_bytes=bad)
    assert r["timestamp"]["status"] == "PROOF_MISMATCH" and r["verdict"] == "FAILED"

def test_signed_with_matching_ots_is_verified():
    signed = sign_record(make_casefile(), PRIV, "op-1"); rb = b(signed)
    from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
    from opentimestamps.core.op import OpSHA256
    from opentimestamps.core.notary import PendingAttestation
    from opentimestamps.core.serialize import BytesSerializationContext

    stamp = Timestamp(hashlib.sha256(rb).digest())
    stamp.attestations.add(
        PendingAttestation("https://calendar.example.invalid")
    )
    proof = DetachedTimestampFile(OpSHA256(), stamp)
    ctx = BytesSerializationContext()
    proof.serialize(ctx)
    good = ctx.getbytes()
    r = verify(rb, pub=PUBDOC, ots_bytes=good)
    assert r["timestamp"]["status"] == "COMMITS_OK" and r["verdict"] == "VERIFIED"


def test_timestamp_header_only_is_not_valid_proof():
    import hashlib
    from opentimestamps.core.timestamp import DetachedTimestampFile
    from mcp_siu.verify import check_timestamp

    record = b"synthetic record"
    proof = (
        DetachedTimestampFile.HEADER_MAGIC
        + bytes([DetachedTimestampFile.MAJOR_VERSION, 8])
        + hashlib.sha256(record).digest()
    )

    for bitcoin in (False, True):
        state, detail, ok = check_timestamp(record, proof, bitcoin)
        assert state == "PROOF_INVALID"
        assert ok is False
