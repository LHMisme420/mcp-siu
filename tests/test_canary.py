import base64, json, subprocess, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from mcp_siu.canary import load_public_key, message, verify

def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

SK = Ed25519PrivateKey.generate()
PUB = b64(SK.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
PK = load_public_key(PUB)

def issue(surface="a", ts=1796310000, client="4db98acd", sk=SK):
    t36 = _b36(ts)
    return f"{surface}{t36}{client}.{b64(sk.sign(message(surface, t36, client)))}"

def _b36(n):
    d = "0123456789abcdefghijklmnopqrstuvwxyz"; s = ""
    while n: n, r = divmod(n, 36); s = d[r] + s
    return s

def test_valid_token_with_delay():
    r = verify(issue(), PK, "2026-12-03T15:40:04Z")
    assert r["verdict"] == "VALID" and r["surface"] == "www-authenticate" and r["issued_client"] == "4db98acd"
    assert r["delay_s"] == int(__import__("datetime").datetime.fromisoformat("2026-12-03T15:40:04+00:00").timestamp()) - 1796310000

def test_tampered_fields_fail():
    tok = issue()
    for forged in (tok.replace("4db98acd", "00000000"), "b" + tok[1:], tok[:1] + "zzzzzz" + tok[7:]):
        assert verify(forged, PK)["verdict"] in ("INVALID_SIGNATURE", "MALFORMED"), forged

def test_other_key_fails():
    assert verify(issue(sk=Ed25519PrivateKey.generate()), PK)["verdict"] == "INVALID_SIGNATURE"

def test_returned_before_issue_flagged():
    assert verify(issue(ts=1796310000), PK, "2020-01-01T00:00:00Z")["verdict"] == "VALID_BUT_RETURNED_BEFORE_ISSUE"

def test_malformed():
    assert verify("a1abcdef0123456789abcdef", PK)["verdict"] == "MALFORMED"

def test_json_key_and_cli(tmp_path):
    k = tmp_path / "pub.json"; k.write_text(json.dumps({"alg": "ed25519", "public_key": PUB}))
    ok = subprocess.run([sys.executable, "-m", "mcp_siu.canary", issue(), "--pub", str(k)], capture_output=True, text=True)
    bad = subprocess.run([sys.executable, "-m", "mcp_siu.canary", "b" + issue()[1:], "--pub", str(k)], capture_output=True, text=True)
    assert ok.returncode == 0 and json.loads(ok.stdout)["verdict"] == "VALID"
    assert bad.returncode == 20

def test_decoy_surfaces_verify():
    for s, name in (("g", "decoy-claude-md"), ("k", "decoy-mcp-json")):
        r = verify(issue(surface=s), PK); assert r["verdict"] == "VALID" and r["surface"] == name

from mcp_siu.canary import WORDS, challenge
WORDLIST_SHA = "d2b1fb45432b7302"

def test_wordlist_is_fixed():
    # changing this list breaks every issued token's challenge; pin it
    import hashlib
    assert len(WORDS) == 64 and len(set(WORDS)) == 64
    assert hashlib.sha256(",".join(WORDS).encode()).hexdigest()[:16] == WORDLIST_SHA

def test_challenge_is_derived_from_signature():
    tok = issue(); w, n = challenge(tok)
    assert w in WORDS and n == len(w) and challenge(tok) == (w, n)

def test_correct_answer_upgrades_verdict():
    tok = issue(); _, n = challenge(tok)
    assert verify(tok, PK, check=str(n))["verdict"] == "VALID_CHALLENGE_COMPLETED"
    assert verify(tok, PK, check=str(n + 1))["verdict"] == "VALID"
    assert verify(tok, PK, check="seven")["verdict"] == "VALID"

def test_forged_token_with_right_answer_still_invalid():
    tok = issue(); _, n = challenge(tok)
    assert verify("b" + tok[1:], PK, check=str(n))["verdict"] == "INVALID_SIGNATURE"

def test_delay_band():
    assert verify(issue(ts=1796310000), PK, "2026-12-03T15:40:04Z")["delay_band"] in ("under_60s", "under_1h", "over_1h")

def test_bait_v2_surfaces_verify():
    for s, name in (("l", "llms-txt"), ("m", "decoy-env-key"), ("p", "mcp-server-instructions")):
        r = verify(issue(surface=s), PK); assert r["verdict"] == "VALID" and r["surface"] == name
    assert verify("q" + issue()[1:], PK)["verdict"] == "INVALID_SIGNATURE"  # surface relabeled: signature fails
    assert verify("z" + issue()[1:], PK)["verdict"] == "MALFORMED"  # unassigned surface


def test_bait_v3_surfaces_verify():
    for surface, name in (("q", "decoy-config"), ("u", "llm-api-auth-error"), ("v", "decoy-git-credential")):
        r = verify(issue(surface=surface, client="d01b121a"), PK)
        assert r["verdict"] == "VALID" and r["surface"] == name
    assert verify(issue(surface="z"), PK)["verdict"] == "MALFORMED"  # z unassigned


def test_agent_discovery_surfaces_verify():
    for surface, name in (("w", "a2a-agent-card"), ("x", "mcp-discovery"), ("y", "llms-full-txt")):
        r = verify(issue(surface=surface), PK); assert r["verdict"] == "VALID" and r["surface"] == name


def test_public_key_validation_under_optimization():
    import pytest

    malformed = [
        json.dumps({"alg": "rsa", "public_key": PUB}),
        json.dumps({"alg": "ed25519", "public_key": b64(bytes(31))}),
    ]

    for key in malformed:
        with pytest.raises(ValueError):
            load_public_key(key)

        code = (
            "from mcp_siu.canary import load_public_key\n"
            "try:\n"
            "    load_public_key(" + repr(key) + ")\n"
            "except ValueError:\n"
            "    raise SystemExit(0)\n"
            "raise SystemExit(1)\n"
        )
        result = subprocess.run(
            [sys.executable, "-O", "-c", code],
            capture_output=True, text=True,
        )
        assert result.returncode == 0, result.stderr
