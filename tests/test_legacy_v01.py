import pytest
pytestmark = pytest.mark.skip(reason="v0.1 synthetic bundle format superseded by native mcp-authscan reports in v0.2; disabled, not deleted")
import copy, json
from mcp_siu.legacy.engine_v01 import investigate, sha256

def base():
    probes = [{"id": f"P{i}", "verdict": "PASS", "observed_at": f"2026-12-01T10:00:0{i}Z",
               "verdict_rule": {"field": "status", "op": "equals", "expected": 200},
               "evidence": {"host": "mcp.example.com", "status": 401, "path": f"/p{i}"}}
              for i in range(9)]
    pl = {"probe_set_version": "1.1.0", "target_host": "mcp.example.com",
          "started_at": "2026-12-01T10:00:00Z", "finished_at": "2026-12-01T10:01:00Z",
          "authorization": {"authorized_by": "owner", "scope": "oauth", "granted_at": "2026-11-30"},
          "probes": probes}
    return {"payload": pl, "payload_sha256": sha256(pl)}

def run(b): return investigate(json.dumps(b).encode())
def seal(b): b["payload_sha256"] = sha256(b["payload"]); return b
def ids(r): return [f["id"] for f in r["flags"]]

def test_clean():
    r = run(base()); assert r["verdict"] == "CLEAN" and r["score"] == 0, r

def test_deterministic():
    a, b = run(base()), run(base()); assert a == b

def test_tampered_payload_hash():
    b = base(); b["payload"]["probes"][0]["evidence"]["status"] = 500
    r = run(b); assert r["verdict"] == "COMPROMISED" and "I01_HASH_MISMATCH" in ids(r)

def test_flipped_verdict_resealed():
    b = base(); b["payload"]["probes"][3]["evidence"]["status"] = 200; seal(b)  # should be FAIL, claims PASS
    r = run(b); assert r["verdict"] == "COMPROMISED" and ids(r) == ["I02_VERDICT_UNDERIVABLE"]

def test_dropped_probe():
    b = base(); b["payload"]["probes"].pop(); seal(b)
    r = run(b); assert "I03_STAMP_INVALID" in ids(r) and r["verdict"] == "COMPROMISED"

def test_spliced_evidence_other_target():
    b = base(); b["payload"]["probes"][2]["evidence"]["host"] = "other.com"; seal(b)
    assert "I04_TARGET_MISMATCH" in ids(run(b))

def test_no_custody_plus_reuse_is_suspect():
    b = base(); b["payload"]["authorization"] = {}
    b["payload"]["probes"][1]["evidence"] = copy.deepcopy(b["payload"]["probes"][0]["evidence"]); seal(b)
    r = run(b); assert r["verdict"] == "SUSPECT" and r["score"] == 60, r

def test_single_soft_flag_stays_clean():
    b = base(); b["payload"]["authorization"] = {}; seal(b)
    r = run(b); assert r["verdict"] == "CLEAN" and r["score"] == 30

def test_timeline():
    b = base(); b["payload"]["probes"][5]["observed_at"] = "2026-12-01T09:00:00Z"; seal(b)
    assert "I07_TIMELINE_ANOMALY" in ids(run(b))

def test_garbage_is_indeterminate():
    assert investigate(b"not json")["verdict"] == "INDETERMINATE"
    assert investigate(b'{"payload":{}}')["verdict"] == "INDETERMINATE"
