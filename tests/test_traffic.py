"""Fixtures are real captures: mcp-authscan 1.1.56 scanning a logging loopback server
(--register-client), and a normal client session (discovery, PKCE token exchange,
authenticated initialize/tools/list/tools/call)."""
import json, os
from mcp_siu.traffic import analyze

D = os.path.join(os.path.dirname(__file__), "..", "fixtures", "traffic")
PROBE = open(os.path.join(D, "authscan_1.1.56_probe.jsonl"), "rb").read()
BENIGN = open(os.path.join(D, "benign_client.jsonl"), "rb").read()

def ids(r, s="session"): return [f["id"] for f in r["sessions"][s]["flags"]]
def rec(**k): return json.dumps({"headers": {}, "body": "", **k})

def test_benign_client_is_clean():
    r = analyze(BENIGN); assert r["verdict"] == "CLEAN" and ids(r) == [], r

def test_authscan_scan_shows_attack_pattern():
    r = analyze(PROBE)
    assert r["verdict"] == "ATTACK_PATTERN_OBSERVED"
    assert {"T01_PASSWORD_GRANT", "T04_MGMT_ROUTE_SWEEP", "T05_FOREIGN_ORIGIN",
            "T07_UNAUTH_ENUMERATION", "T08_OPTIONS_SWEEP"} <= set(ids(r)), ids(r)

def test_deterministic():
    assert analyze(PROBE) == analyze(PROBE)

def test_scan_without_password_grant_still_probed():
    lines = [l for l in PROBE.decode().splitlines() if "grant_type=password" not in l]
    r = analyze("\n".join(lines).encode()); assert r["verdict"] == "PROBED", r

def test_ua_spoof_does_not_evade():
    lines = []
    for l in PROBE.decode().splitlines():
        d = json.loads(l); d["headers"]["user-agent"] = "Claude-Desktop/1.0"; lines.append(json.dumps(d))
    assert analyze("\n".join(lines).encode())["verdict"] == "ATTACK_PATTERN_OBSERVED"

def test_single_health_check_is_clean():
    r = analyze((BENIGN.decode() + rec(method="GET", path="/health") + "\n").encode())
    assert r["verdict"] == "CLEAN"

def test_allowed_origin_not_flagged():
    log = rec(method="POST", path="/mcp", headers={"origin": "https://app.example"}).encode()
    assert "T05_FOREIGN_ORIGIN" not in ids(analyze(log, allowed_origins=["https://app.example"]))

def test_sessions_scored_independently():
    benign = "\n".join(json.dumps(dict(json.loads(l), client="good")) for l in BENIGN.decode().splitlines())
    probe = "\n".join(json.dumps(dict(json.loads(l), client="scanner")) for l in PROBE.decode().splitlines())
    r = analyze((benign + "\n" + probe).encode())
    assert r["sessions"]["good"]["verdict"] == "CLEAN" and r["sessions"]["scanner"]["verdict"] == "ATTACK_PATTERN_OBSERVED"

def test_garbage_is_indeterminate():
    assert analyze(b"not json\n")["verdict"] == "INDETERMINATE"


# ---- real wild traffic, 2026-12-03, minutes after the honeypot domain went live (client ids are keyed hashes)
WILD_SECRETS = open(os.path.join(D, "wild_secrets_sweep.jsonl"), "rb").read()
WILD_AI = open(os.path.join(D, "wild_ai_config_recon.jsonl"), "rb").read()

def test_wild_secrets_sweep_is_probed():
    r = analyze(WILD_SECRETS); s = r["sessions"]["707bcc0b"]
    assert s["verdict"] == "PROBED" and "T10_SENSITIVE_FILE_SWEEP" in [f["id"] for f in s["flags"]], s

def test_wild_ai_config_recon_is_probed():
    r = analyze(WILD_AI); s = r["sessions"]["d01b121a"]
    assert s["verdict"] == "PROBED" and "T11_AI_CONFIG_RECON" in [f["id"] for f in s["flags"]], s

def test_readme_alone_is_not_ai_recon():
    assert analyze(rec(method="GET", path="/README.md").encode())["verdict"] == "CLEAN"

def test_benign_still_clean_with_new_checks():
    assert analyze(BENIGN)["verdict"] == "CLEAN"


# ---- real wild traffic 2026-12-03 21:10 UTC: AI-service fingerprinting, one aiohttp tool across 3 client ids
WILD_INFER = open(os.path.join(D, "wild_ai_inference_probe.jsonl"), "rb").read()

def test_wild_ai_inference_probe_sessions():
    s = analyze(WILD_INFER)["sessions"]
    for cid in ("c26b7fb8", "4186069d"):
        assert s[cid]["verdict"] == "PROBED" and "T12_AI_INFERENCE_PROBE" in [f["id"] for f in s[cid]["flags"]], s[cid]
    assert "completion attempt" in [f for f in s["4186069d"]["flags"] if f["id"] == "T12_AI_INFERENCE_PROBE"][0]["reason"]
    # deabc142 touched one AI path only: per-client scoring does not flag it (see README: cross-client correlation is planned)
    assert s["deabc142"]["verdict"] == "CLEAN"

def test_single_models_request_alone_is_clean():
    assert analyze(rec(method="GET", path="/v1/models").encode())["verdict"] == "CLEAN"
