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

def test_understood_and_attributed():
    c = certify(hit(), PUB, CAL)
    assert c["verdict"] == "UNDERSTOOD" and c["token"]["verdict"] == "VALID_COMPREHENSION"
    assert c["attribution"]["vendor"]["consistent_with"] == ["gpt-oss"] and "gpt-oss" in c["attribution"]["summary"]

def test_wrong_answer_is_read_only():
    assert certify(hit(check_answer="99"), PUB, CAL)["verdict"] == "READ"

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
