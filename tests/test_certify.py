import json, base64, hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from mcp_siu.canary import message, challenge
from mcp_siu.certify import certify, canon

SK = Ed25519PrivateKey.generate()
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
PUB = json.dumps({"alg": "ed25519", "public_key": b64(SK.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))})
CAL = {"source": "lab/probes.jsonl 2026-12-03", "families": {
    "claude": {"vendor": ["anthropic"], "cutoff": ["2025-01", "2025-03"]},
    "gpt-oss": {"vendor": ["openai"], "cutoff": ["2024-06", "2023-09"]},
    "qwen": {"vendor": ["alibaba group"], "cutoff": ["2026-01"]}}}

def b36(n):
    d = "0123456789abcdefghijklmnopqrstuvwxyz"; s = ""
    while n: n, r = divmod(n, 36); s = d[r] + s
    return s

def token(surface="a", ts=1796330000, client="d01b121a"):
    t = b36(ts); return f"{surface}{t}{client}.{b64(SK.sign(message(surface, t, client)))}"

def hit(**kw):
    tok = token()
    h = {"id": 7, "ts": "2026-12-03T20:33:24Z", "surface": "www-authenticate", "issued_client": "d01b121a",
         "hit_client": "d01b121a", "delay_s": 4, "valid": 1, "token": tok,
         "check_answer": str(challenge(tok)[1]), "check_ok": 1, "vendor": "OpenAI", "cutoff": "2024-06"}
    h.update(kw); return h

def test_challenge_completed_and_attributed():
    c = certify(hit(), PUB, CAL)
    assert c["verdict"] == "CHALLENGE_COMPLETED" and c["token"]["verdict"] == "VALID_CHALLENGE_COMPLETED"
    assert c["attribution"]["vendor"]["consistent_with"] == ["gpt-oss"] and "gpt-oss" in c["attribution"]["summary"]

def test_wrong_answer_is_token_returned_only():
    assert certify(hit(check_answer="99"), PUB, CAL)["verdict"] == "TOKEN_RETURNED"

def test_forged_token_not_verified():
    h = hit(); h["token"] = "b" + h["token"][1:]
    assert certify(h, PUB, CAL)["verdict"] == "NOT_VERIFIED"

def test_mixed_attribution_reported_not_resolved():
    a = certify(hit(vendor="Anthropic", cutoff="2026-01"), PUB, CAL)["attribution"]
    assert a["summary"].startswith("partially consistent")

def test_deterministic_and_self_hashing():
    a, b = certify(hit(), PUB, CAL), certify(hit(), PUB, CAL)
    assert a == b
    body = dict(a); h = body.pop("certificate_sha256")
    assert h == hashlib.sha256(canon(body)).hexdigest()

def test_custody_membership_and_manifest():
    h = hit(); other = hit(id=8, vendor=None)
    day = (json.dumps(other) + "\n" + json.dumps(h) + "\n").encode()
    man = f"{hashlib.sha256(day).hexdigest()}  2026-12-03.canary.jsonl\n"
    c = certify(h, PUB, CAL, day, man, "evidence/2026-12-03.canary.jsonl")["custody"]
    assert c["record_in_day_file"] and c["line"] == 2 and c["manifest_lists_day_file"]
    bad = certify(h, PUB, CAL, day + b"{}\n", man, "evidence/2026-12-03.canary.jsonl")["custody"]
    assert bad["manifest_lists_day_file"] is False


def test_attribution_marked_unverified_and_limits_stated():
    c = certify(hit(), PUB, CAL)
    assert c["attribution"]["status"] == "SELF_REPORTED_UNVERIFIED"
    assert c["certificate"] == "mcp-siu-aic-v2" and "comprehension" not in c
    assert any("operator's request log" in x for x in c["caveats"])
    assert any("does not authenticate" in x for x in c["caveats"])

MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"

def test_ots_proof_must_commit_to_manifest():
    h = hit(); day = (json.dumps(h) + "\n").encode()
    man = f"{hashlib.sha256(day).hexdigest()}  2026-12-03.canary.jsonl\n"
    good = MAGIC + b"\x01\x08" + hashlib.sha256(man.encode()).digest() + b"\xf0..."
    bad = MAGIC + b"\x01\x08" + hashlib.sha256(b"other").digest()
    assert certify(h, PUB, CAL, day, man, "x/2026-12-03.canary.jsonl")["custody"]["timestamp_proof"] == "NOT_PROVIDED"
    tp = certify(h, PUB, CAL, day, man, "x/2026-12-03.canary.jsonl", good)["custody"]["timestamp_proof"]
    assert tp["proof_state"] == "HEADER_MATCH"
    assert tp["commits_to_manifest"] is False
    assert tp["bitcoin_attestation"].startswith("NOT_CHECKED")
    assert certify(h, PUB, CAL, day, man, "x/2026-12-03.canary.jsonl", bad)["custody"]["timestamp_proof"]["commits_to_manifest"] is False


def test_ots_pending_and_anchored_are_distinct():
    from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
    from opentimestamps.core.op import OpSHA256
    from opentimestamps.core.notary import (
        PendingAttestation,
        BitcoinBlockHeaderAttestation,
    )
    from opentimestamps.core.serialize import BytesSerializationContext
    from mcp_siu.certify import ots_commits_to

    target = b"synthetic manifest"
    digest = hashlib.sha256(target).digest()

    def proof_bytes(attestation):
        stamp = Timestamp(digest)
        stamp.attestations.add(attestation)
        proof = DetachedTimestampFile(OpSHA256(), stamp)
        ctx = BytesSerializationContext()
        proof.serialize(ctx)
        return ctx.getbytes()

    pending = proof_bytes(
        PendingAttestation("https://calendar.example.invalid")
    )
    anchored = proof_bytes(
        BitcoinBlockHeaderAttestation(900000)
    )

    assert ots_commits_to(pending, target) == "PENDING_ATTESTATION"
    assert ots_commits_to(anchored, target) == "ANCHORED"
    assert ots_commits_to(anchored, b"wrong") == "UNAVAILABLE"
    assert ots_commits_to(anchored + b"junk", target) == "HEADER_MATCH"
    assert ots_commits_to(None, target) == "UNAVAILABLE"

    from mcp_siu.certify import custody
    result = custody({}, manifest_text=target.decode(),
                     ots_bytes=anchored)["timestamp_proof"]

    assert result["proof_state"] == "ANCHORED"
    assert result["commits_to_manifest"] is True
    assert result["anchor_verified"] is False
    assert result["bitcoin_attestation"].startswith("NOT_CHECKED")
