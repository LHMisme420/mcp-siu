"""Unified verifier: integrity + provenance + (offline) timestamp layers."""
import json, hashlib
from mcp_siu.certify import canon, sha
from mcp_siu.opsign import gen_keypair, sign_record
from mcp_siu.verify import verify

PRIV, PUB = gen_keypair()
PUBDOC = {"key_id": "op-1", "alg": "ed25519", "public_key": PUB}

def make_casefile():
    cf = {"casefile": "mcp-siu-casefile-v1", "verdict": "DECOY_RETURNED", "findings": [{"id": "C04"}]}
    cf["casefile_sha256"] = sha(canon(cf))
    return cf

def b(rec): return json.dumps(rec).encode()

def test_unsigned_intact_record_verifies():
    r = verify(b(make_casefile()))
    assert r["integrity"]["status"] == "INTACT" and r["provenance"]["status"] == "UNSIGNED"
    assert r["timestamp"]["status"] == "NO_PROOF" and r["verified"] is True

def test_altered_record_fails_integrity():
    cf = make_casefile(); cf["verdict"] = "RECON_ONLY"  # changed after self-hash computed
    r = verify(b(cf))
    assert r["integrity"]["status"] == "ALTERED" and r["verified"] is False

def test_signed_record_verifies_with_pub():
    signed = sign_record(make_casefile(), PRIV, "op-1")
    r = verify(b(signed), pub=PUBDOC)
    assert r["integrity"]["status"] == "INTACT"
    assert r["provenance"]["status"] == "SIGNED_BY:op-1" and r["verified"] is True

def test_signed_record_bad_key_fails():
    signed = sign_record(make_casefile(), PRIV, "op-1")
    _, other = gen_keypair()
    r = verify(b(signed), pub={"key_id": "op-1", "public_key": other})
    assert r["provenance"]["status"] == "BAD_SIGNATURE" and r["verified"] is False

def test_signed_but_no_pub_is_not_checked_not_failed():
    signed = sign_record(make_casefile(), PRIV, "op-1")
    r = verify(b(signed))  # no pub supplied
    assert r["provenance"]["status"] == "NOT_CHECKED" and r["verified"] is True

def test_tampered_after_signing_fails():
    signed = sign_record(make_casefile(), PRIV, "op-1")
    signed["verdict"] = "NO_ACTIVITY"  # tamper the signed record
    r = verify(b(signed), pub=PUBDOC)
    # integrity self-hash no longer matches AND signature no longer verifies
    assert r["integrity"]["status"] == "ALTERED" and r["provenance"]["status"] == "BAD_SIGNATURE" and r["verified"] is False

MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"

def test_ots_proof_commit_check_offline():
    rec = b(make_casefile())
    good = MAGIC + b"\x01\x08" + hashlib.sha256(rec).digest() + b"\xf0\x10rest"
    bad = MAGIC + b"\x01\x08" + hashlib.sha256(b"other").digest()
    assert verify(rec, ots_bytes=good)["timestamp"]["status"] == "COMMITS_OK"
    r = verify(rec, ots_bytes=bad)
    assert r["timestamp"]["status"] == "PROOF_MISMATCH" and r["verified"] is False
