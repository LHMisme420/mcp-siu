"""Operator signatures over mcp-siu records."""
import json, copy
from mcp_siu.opsign import gen_keypair, sign_record, verify_record

PRIV, PUB = gen_keypair()
KEYS = {"vata-operator-1": PUB}
REC = {"casefile": "mcp-siu-casefile-v1", "verdict": "EXFIL_SUCCESSFUL",
       "casefile_sha256": "a" * 64, "findings": [{"id": "C04"}]}

def test_sign_then_verify_ok():
    signed = sign_record(REC, PRIV, "vata-operator-1")
    sg = signed["operator_signature"]
    assert sg["alg"] == "ed25519" and sg["key_id"] == "vata-operator-1" and sg["public_key"] == PUB
    ok, kid, why = verify_record(signed, KEYS)
    assert ok and kid == "vata-operator-1" and why == "ok"

def test_unsigned_record_fails():
    ok, kid, why = verify_record(REC, KEYS)
    assert not ok and "not signed" in why

def test_tampered_record_fails():
    signed = sign_record(REC, PRIV, "vata-operator-1")
    tampered = copy.deepcopy(signed); tampered["verdict"] = "RECON_ONLY"  # change content after signing
    ok, _, why = verify_record(tampered, KEYS)
    assert not ok and "does not verify" in why

def test_tampered_hash_fails():
    signed = sign_record(REC, PRIV, "vata-operator-1")
    signed["casefile_sha256"] = "b" * 64  # flip the self-hash: signature covers it, so verify must fail
    ok, _, why = verify_record(signed, KEYS)
    assert not ok

def test_wrong_key_fails():
    signed = sign_record(REC, PRIV, "vata-operator-1")
    _, OTHER = gen_keypair()
    ok, _, why = verify_record(signed, {"vata-operator-1": OTHER})
    assert not ok and "does not match" in why

def test_unknown_key_id_fails():
    signed = sign_record(REC, PRIV, "vata-operator-1")
    ok, kid, why = verify_record(signed, {"someone-else": PUB})
    assert not ok and "not in the trusted key set" in why

def test_signature_is_detached_no_private_leak():
    signed = sign_record(REC, PRIV, "vata-operator-1")
    assert PRIV not in json.dumps(signed)  # private key never appears in the record

def test_deterministic_signature_fields_order_independent():
    # signing is over canonical JSON, so key order in the input does not change verifiability
    shuffled = {k: REC[k] for k in reversed(list(REC))}
    signed = sign_record(shuffled, PRIV, "vata-operator-1")
    assert verify_record(signed, KEYS)[0]
