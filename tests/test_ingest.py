"""Adapter tests use the two real wild sessions from 2026-12-03, rendered as nginx and Cloudflare logs
(documentation IP ranges, RFC 5737)."""
import json, os, subprocess, sys
from mcp_siu.ingest import convert
from mcp_siu.traffic import analyze

D = os.path.join(os.path.dirname(__file__), "..", "fixtures", "traffic")
NGINX = open(os.path.join(D, "wild_combined.nginx.log")).read().splitlines(True)
CF = open(os.path.join(D, "wild_cloudflare.jsonl")).read().splitlines(True)

def score(recs):
    return analyze("\n".join(json.dumps(r) for r in recs).encode())

def test_nginx_end_to_end_detects_both_wild_sessions():
    recs, skipped = convert(NGINX, "nginx", salt="s")
    assert len(recs) == 36 and skipped == [37]
    flags = {sid: [f["id"] for f in s["flags"]] for sid, s in score(recs)["sessions"].items()}
    # T13 (credential-file access) also fires on both attacker sessions; benign session stays empty (no FP)
    assert sorted(map(sorted, flags.values())) == [
        [], ["T10_SENSITIVE_FILE_SWEEP", "T13_CREDENTIAL_FILE_ACCESS"],
        ["T11_AI_CONFIG_RECON", "T13_CREDENTIAL_FILE_ACCESS"]], flags

def test_no_raw_ip_in_output():
    out = json.dumps(convert(NGINX, "nginx", salt="s")[0] + convert(CF, "cloudflare", salt="s")[0])
    for ip in ("192.0.2.10", "198.51.100.7", "203.0.113.5", "203.0.113.9"):
        assert ip not in out

def test_salt_changes_ids_and_is_deterministic():
    a = convert(NGINX, "nginx", salt="one")[0]; b = convert(NGINX, "nginx", salt="one")[0]; c = convert(NGINX, "nginx", salt="two")[0]
    assert a == b and a[0]["client"] != c[0]["client"]

def test_per_day_rotates_ids():
    line = ['192.0.2.1 - - [03/Dec/2026:23:59:59 +0000] "GET / HTTP/1.1" 200 1 "-" "x"\n',
            '192.0.2.1 - - [04/Dec/2026:00:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "x"\n']
    r = convert(line, "nginx", salt="s", per_day=True)[0]
    assert r[0]["client"] != r[1]["client"] and r[0]["ts"] == "2026-12-03T23:59:59Z"

def test_cloudflare_end_to_end_with_origin_and_ns_timestamp():
    recs, skipped = convert(CF, "cloudflare", salt="s")
    assert len(recs) == 11 and not skipped and recs[0]["country"] == "DE"
    assert recs[-1]["ts"].startswith("2026-12-03T") and recs[-1]["headers"]["origin"] == "https://evil.example"
    ids = {f["id"] for s in score(recs)["sessions"].values() for f in s["flags"]}
    assert {"T11_AI_CONFIG_RECON", "T05_FOREIGN_ORIGIN"} <= ids

def test_cli_requires_salt():
    p = subprocess.run([sys.executable, "-m", "mcp_siu.ingest", os.path.join(D, "wild_combined.nginx.log"), "--format", "nginx"],
                       capture_output=True, text=True)
    assert p.returncode == 2 and "--salt is required" in p.stderr

def test_cli_pipeline_and_unsalted_warning(tmp_path):
    p = subprocess.run([sys.executable, "-m", "mcp_siu.ingest", os.path.join(D, "wild_combined.nginx.log"), "--format", "nginx", "--unsalted"],
                       capture_output=True, text=True)
    assert p.returncode == 0 and "unsalted" in p.stderr and "36 records, 1 lines skipped" in p.stderr
    out = tmp_path / "r.jsonl"; out.write_text(p.stdout)
    t = subprocess.run([sys.executable, "-m", "mcp_siu.traffic", str(out)], capture_output=True, text=True)
    assert t.returncode == 10 and json.loads(t.stdout)["verdict"] == "PROBED"
    cov = json.loads(t.stdout)["coverage"]
    assert cov["complete"] is False and "T01_PASSWORD_GRANT" in cov["absent"]["request_bodies"]["indicators_not_evaluable"]
