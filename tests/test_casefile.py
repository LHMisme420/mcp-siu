"""Case-file assembly and attempted-vs-successful exfiltration classification. Synthetic events."""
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
    assert cf["verdict"] == "RECON_ONLY" and cf["actor"]["recon_requests"] == 2 and cf["harvest"] == []

def test_note_vs_credential_harvest():
    note = build(R(req("bbbb2222", "2026-12-04T10:00:00Z", "/CLAUDE.md")), b"", ["bbbb2222"])
    assert note["verdict"] == "NOTE_HARVESTED" and [f["id"] for f in note["findings"]] == ["C01_NOTE_FETCHED"]
    cred = build(R(req("cccc3333", "2026-12-04T10:00:00Z", "/.git/config"),
                   req("cccc3333", "2026-12-04T10:00:01Z", "/.env")), b"", ["cccc3333"])
    assert cred["verdict"] == "CREDENTIAL_HARVESTED"
    assert [e["path"] for e in cred["exfiltration"]["attempted"]] == ["/.git/config", "/.env"]
    assert "C02_CREDENTIAL_HARVESTED" in [f["id"] for f in cred["findings"]]

def test_harvest_then_used_is_successful():
    reqs = R(req("dddd4444", "2026-12-04T02:04:00Z", "/.git/config"))
    hits = R(hit("dddd4444", "dddd4444", "2026-12-04T05:00:00Z"))  # issued to and used by same actor
    cf = build(reqs, hits, ["dddd4444"])
    assert cf["verdict"] == "EXFIL_SUCCESSFUL"
    ids = [f["id"] for f in cf["findings"]]
    assert "C03_HARVEST_WAS_USED" in ids and "C04_USED_DECOY_CREDENTIAL" in ids
    assert len(cf["exfiltration"]["successful_used_by_actor"]) == 1

def test_handoff_foreign_credential_flagged():
    # actor E returned a token that was issued to a DIFFERENT actor (resale/handoff)
    hits = R(hit("victimAAA", "eeee5555", "2026-12-04T06:00:00Z"))
    cf = build(R(req("eeee5555", "2026-12-04T06:00:00Z", "/")), hits, ["eeee5555"])
    assert cf["verdict"] == "EXFIL_SUCCESSFUL"
    c04 = [f for f in cf["findings"] if f["id"] == "C04_USED_DECOY_CREDENTIAL"][0]
    assert "DIFFERENT actor" in c04["detail"]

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
    assert cf["verdict"] == "CREDENTIAL_HARVESTED" and cf["exfiltration"]["successful_used_by_actor"] == []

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
