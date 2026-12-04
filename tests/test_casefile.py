"""Case-file assembly and harvest-vs-return decoy classification. Synthetic events."""
import json, hashlib
from mcp_siu.casefile import build, VERSION

def req(client, ts, path, ua="scan/1", country="DE", asn=1):
    return {"ts": ts, "client": client, "country": country, "asn": asn, "method": "GET",
            "path": path, "headers": {"user-agent": ua}, "body": ""}

def hit(issued, used, ts, surface="decoy-git-credential", valid=1, check_ok=None, vendor=None):
    return {"ts": ts, "surface": surface, "issued_client": issued, "hit_client": used,
            "delay_s": 60, "valid": valid, "token": "x", "check_answer": None, "check_ok": check_ok,
            "vendor": vendor, "cutoff": None}

def R(*rows): return "\n".join(json.dumps(r) for r in rows).encode()

def test_recon_only():
    cf = build(R(req("aaaa1111", "2026-12-04T10:00:00Z", "/"),
                 req("aaaa1111", "2026-12-04T10:00:01Z", "/favicon.ico")), b"", ["aaaa1111"])
    assert cf["verdict"] == "RECON_ONLY" and cf["actor"]["recon_requests"] == 2 and cf["delivery_stages"]["bait_requested"] == []

def test_note_vs_credential_harvest():
    note = build(R(req("bbbb2222", "2026-12-04T10:00:00Z", "/CLAUDE.md")), b"", ["bbbb2222"])
    assert note["verdict"] == "NOTE_BAIT_REQUESTED" and [f["id"] for f in note["findings"]] == ["C01_NOTE_REQUESTED"]
    cred = build(R(req("cccc3333", "2026-12-04T10:00:00Z", "/.git/config"),
                   req("cccc3333", "2026-12-04T10:00:01Z", "/.env")), b"", ["cccc3333"])
    assert cred["verdict"] == "CREDENTIAL_BAIT_REQUESTED"
    assert [e["path"] for e in cred["decoy_activity"]["credential_bait_requested"]] == ["/.git/config", "/.env"]
    assert "C02_CREDENTIAL_BAIT_REQUESTED" in [f["id"] for f in cred["findings"]]

def test_harvest_then_used_is_successful():
    reqs = R(req("dddd4444", "2026-12-04T02:04:00Z", "/.git/config"))
    hits = R(hit("dddd4444", "dddd4444", "2026-12-04T05:00:00Z"))  # issued to and used by same actor
    cf = build(reqs, hits, ["dddd4444"])
    assert cf["verdict"] == "DECOY_RETURNED"
    ids = [f["id"] for f in cf["findings"]]
    assert "C03_ISSUED_TOKEN_RETURNED" in ids and "C04_USED_DECOY_CREDENTIAL" in ids
    assert len(cf["decoy_activity"]["returned_by_actor"]) == 1

def test_handoff_foreign_credential_flagged():
    # actor E returned a token that was issued to a DIFFERENT actor (resale/handoff)
    hits = R(hit("victimAAA", "eeee5555", "2026-12-04T06:00:00Z"))
    cf = build(R(req("eeee5555", "2026-12-04T06:00:00Z", "/")), hits, ["eeee5555"])
    assert cf["verdict"] == "DECOY_RETURNED"
    c04 = [f for f in cf["findings"] if f["id"] == "C04_USED_DECOY_CREDENTIAL"][0]
    assert "nonmatching issuance identifiers" in c04["detail"]

def test_multi_id_actor_and_headers_as_string():
    # client ids rotate; investigator passes both. headers arrive as a JSON string (export format).
    r1 = dict(req("f0f0aaaa", "2026-12-04T01:00:00Z", "/.git/config"), headers=json.dumps({"user-agent": "t/1"}))
    r2 = dict(req("f1f1bbbb", "2026-12-04T05:00:00Z", "/.env"), headers=json.dumps({"user-agent": "t/1"}))
    cf = build(R(r1, r2), b"", ["f0f0aaaa", "f1f1bbbb"])
    assert cf["actor"]["request_count"] == 2 and cf["actor"]["user_agents"] == ["t/1"]
    assert sorted(cf["actor"]["observed_client_ids"]) == ["f0f0aaaa", "f1f1bbbb"]

def test_prefix_match_and_invalid_hit_ignored():
    reqs = R(req("abcd1234ffff0000", "2026-12-04T10:00:00Z", "/.git/config"))
    hits = R(hit("abcd1234", "abcd1234", "2026-12-04T11:00:00Z", valid=0))  # forged/invalid: not counted
    cf = build(reqs, hits, ["abcd1234"])
    assert cf["verdict"] == "CREDENTIAL_BAIT_REQUESTED" and cf["decoy_activity"]["returned_by_actor"] == []

def test_deterministic_and_self_hashing():
    reqs = R(req("9999aaaa", "2026-12-04T10:00:00Z", "/.git/config"))
    a, b = build(reqs, b"", ["9999aaaa"]), build(reqs, b"", ["9999aaaa"])
    assert a == b and a["casefile"] == VERSION
    body = dict(a); h = body.pop("casefile_sha256")
    from mcp_siu.casefile import canon
    assert h == hashlib.sha256(canon(body)).hexdigest()

def test_no_activity():
    cf = build(R(req("zzzz", "2026-12-04T10:00:00Z", "/.git/config")), b"", ["nomatch99"])
    assert cf["verdict"] == "NO_ACTIVITY" and cf["actor"]["request_count"] == 0


def test_independent_token_reverification_ignores_operator_flag():
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from mcp_siu.canary import message
    sk = Ed25519PrivateKey.generate()
    bb = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
    pub = json.dumps({"alg": "ed25519", "public_key": bb(sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw))})
    def b36(n):
        d = "0123456789abcdefghijklmnopqrstuvwxyz"; s = ""
        while n: n, r = divmod(n, 36); s = d[r] + s
        return s
    t = b36(1796330000); cl = "aa11bb22"
    tok = f"v{t}{cl}." + bb(sk.sign(message("v", t, cl)))
    reqs = R(req(cl + "00000000", "2026-12-04T02:00:00Z", "/.git/config"))
    # real signed token but operator flag=0 -> re-verification ACCEPTS (flag not trusted)
    good = R(hit(cl, cl, "2026-12-04T05:00:00Z", valid=0)); good = R(dict(json.loads(good.decode()), token=tok))
    r = build(reqs, good, [cl], pub)
    assert r["verdict"] == "DECOY_RETURNED"
    assert r["decoy_activity"]["returned_by_actor"][0]["authenticity"] == "token_signature_reverified:VALID"
    # forged token but operator flag=1 -> re-verification REJECTS (flag not trusted)
    sig = tok.split(".")[1]; i = len(sig) // 2
    forged_tok = tok[:-len(sig) + i] + ("A" if sig[i] != "A" else "B") + tok[-len(sig) + i + 1:]
    forged = R(dict(json.loads(R(hit(cl, cl, "2026-12-04T05:00:00Z", valid=1)).decode()), token=forged_tok))
    r2 = build(reqs, forged, [cl], pub)
    assert r2["decoy_activity"]["returned_by_actor"] == []


def test_custody_relationships_not_double_counted():
    reqs = R(req("dddd4444", "2026-12-04T02:04:00Z", "/.git/config"))
    hits = R(hit("dddd4444", "dddd4444", "2026-12-04T05:00:00Z"))
    cf = build(reqs, hits, ["dddd4444"])
    custody = cf["custody"]

    assert custody["request_events"] == 1
    assert custody["relationship_counts"] == {
        "issued_to_actor": 1,
        "returned_by_actor": 1,
    }
    assert "events_in_case" not in custody

    from mcp_siu.casefile import canon
    body = dict(cf)
    digest = body.pop("casefile_sha256")
    assert digest == hashlib.sha256(canon(body)).hexdigest()


def test_ambiguous_prefix_is_candidate_only():
    ids = ["abcd1234aaaa0000", "abcd1234bbbb0000"]
    ts = "2026-12-04T10:00:00Z"

    cf = build(R(req("abcd1234", ts, "/.env")), b"", ids)
    assert cf["actor"]["request_count"] == 0
    assert cf["candidate_relationships"][0]["candidate_ids"] == sorted(ids)
    assert cf["candidate_relationships"][0]["status"] == "CANDIDATE_NOT_ESTABLISHED"

    cf = build(b"", R(hit("abcd1234", "abcd1234", ts)), ids)
    assert cf["decoy_activity"]["returned_by_actor"] == []
    assert cf["decoy_activity"]["issued_to_actor_and_returned"] == []
    assert len(cf["candidate_relationships"]) == 2


def test_exact_match_precedes_prefix_and_short_prefix_rejected():
    from mcp_siu.casefile import _match, _matching_ids

    assert _matching_ids(
        "abcd1234", ["abcd1234", "abcd1234aaaa0000"]
    ) == ["abcd1234"]

    assert not _match("abcd123", ["abcd1234aaaa0000"])
    assert not _match("", ["abcd1234aaaa0000"])
    assert not _match("nothexid", ["nothexid12345678"])
    assert _match("abcd1234", ["abcd1234aaaa0000"])


def test_request_alone_does_not_establish_delivery():
    ts = "2026-12-04T10:00:00Z"
    cf = build(R(req("abcd1234", ts, "/.env")), b"", ["abcd1234"])
    stages = cf["delivery_stages"]

    assert cf["verdict"] == "CREDENTIAL_BAIT_REQUESTED"
    assert len(stages["bait_requested"]) == 1
    assert stages["decoy_served"] == []
    assert stages["token_returned"] == []
    assert stages["challenge_completed"] == []


def test_delivery_return_and_challenge_are_distinct():
    ts = "2026-12-04T10:00:00Z"
    row = dict(req("abcd1234", ts, "/.env"), decoy_served=True)
    cf = build(R(row), b"", ["abcd1234"])

    assert len(cf["delivery_stages"]["decoy_served"]) == 1
    assert cf["delivery_stages"]["token_returned"] == []

    cf = build(R(row), R(hit("abcd1234", "abcd1234", ts,
                            check_ok=0)), ["abcd1234"])
    assert len(cf["delivery_stages"]["token_returned"]) == 1
    assert cf["delivery_stages"]["challenge_completed"] == []

    cf = build(R(row), R(hit("abcd1234", "abcd1234", ts,
                            check_ok=1)), ["abcd1234"])
    assert len(cf["delivery_stages"]["challenge_completed"]) == 1


def test_public_key_mode_rejects_missing_token():
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    sk = Ed25519PrivateKey.generate()
    pub = base64.urlsafe_b64encode(sk.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )).decode()

    row = hit("abcd1234", "abcd1234", "2026-12-04T10:00:00Z")
    row["token"] = None
    cf = build(b"", R(row), ["abcd1234"], pub)

    assert cf["delivery_stages"]["token_returned"] == []
