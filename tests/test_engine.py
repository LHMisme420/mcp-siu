"""Every mutation starts from a real mcp-authscan 2026.11.30.2 report (fixtures/)."""
import copy, json, os, subprocess, sys
import pytest
from mcp_authscan.report_verify import compute
from mcp_siu.engine import investigate

FIX = os.path.join(os.path.dirname(__file__), "..", "fixtures", "authscan_2026.11.30.2_loopback.json")
REAL = json.load(open(FIX))


def run(d, tmp_path):
    p = tmp_path / "r.json"; p.write_text(json.dumps(d)); return investigate(str(p))

def reseal(d):  # forger recomputes report_hash so authscan integrity passes
    d["report_hash"] = compute(d, d["findings"])[0]; return d

def ids(r): return [f["id"] for f in r["flags"]]
def probe(d, pid): return next(p for p in d["probes"] if p["probe_id"] == pid)


def test_real_report_clean(tmp_path):
    r = run(REAL, tmp_path)
    assert r["verdict"] == "CLEAN" and ids(r) == ["S05_UNSIGNED"], r
    assert r["authscan_verify"]["integrity"] == "INTACT"

def test_deterministic(tmp_path):
    assert run(REAL, tmp_path) == run(REAL, tmp_path)

def test_status_edit_breaks_hash(tmp_path):
    d = copy.deepcopy(REAL); probe(d, 6)["status"] = "PASS"
    r = run(d, tmp_path); assert r["verdict"] == "COMPROMISED" and "H01_AUTHSCAN_VERIFY_FAILED" in ids(r)

def test_forged_stamp(tmp_path):
    d = reseal(dict(copy.deepcopy(REAL), probe_set_version="2099.01.01.1"))
    r = run(d, tmp_path); assert r["verdict"] == "COMPROMISED" and "H01_AUTHSCAN_VERIFY_FAILED" in ids(r)

def test_counts_forged_passes_authscan_but_siu_catches(tmp_path):
    d = copy.deepcopy(REAL); d["counts"]["PASS"] = 6; d["counts"]["NOT_OBSERVED"] = 0
    r = run(d, tmp_path)
    assert r["authscan_verify"]["integrity"] == "INTACT"   # counts are outside report_hash
    assert r["verdict"] == "COMPROMISED" and "H03_COUNTS_FORGED" in ids(r)

def test_target_splice_resealed(tmp_path):
    d = copy.deepcopy(REAL); probe(d, 1)["endpoint"] = "https://other.example/.well-known/oauth-authorization-server"
    r = run(reseal(d), tmp_path)
    assert r["authscan_verify"]["integrity"] == "INTACT" and "H02_TARGET_SPLICE" in ids(r) and r["verdict"] == "COMPROMISED"

def test_body_excerpt_doctored_resealed(tmp_path):
    d = copy.deepcopy(REAL); probe(d, 1)["body_excerpt"] = '{"issuer": "http://evil.example"}'
    r = run(reseal(d), tmp_path)
    assert "S01_BODY_DIGEST_MISMATCH" in ids(r) and r["verdict"] == "SUSPECT" and r["score"] == 50

def test_custody_stripped_outside_hash(tmp_path):
    d = copy.deepcopy(REAL); d["authorization"] = {}
    r = run(d, tmp_path)
    assert r["authscan_verify"]["integrity"] == "INTACT" and r["score"] == 40 and r["verdict"] == "SUSPECT"

def test_backdated_authorization(tmp_path):
    d = copy.deepcopy(REAL); d["authorization"]["date"] = "2027-01-01"
    r = run(d, tmp_path); assert "S03_TIMELINE_ANOMALY" in ids(r) and r["verdict"] == "CLEAN" and r["score"] == 35

def test_not_a_report(tmp_path):
    p = tmp_path / "x.json"; p.write_text("not json")
    assert investigate(str(p))["verdict"] == "INDETERMINATE"

def test_cli_exit_codes(tmp_path):
    p = tmp_path / "r.json"; p.write_text(json.dumps(REAL))
    assert subprocess.run([sys.executable, "-m", "mcp_siu", str(p)], capture_output=True).returncode == 0
    d = copy.deepcopy(REAL); d["counts"]["FAIL"] = 3; p.write_text(json.dumps(d))
    assert subprocess.run([sys.executable, "-m", "mcp_siu", str(p)], capture_output=True).returncode == 20
