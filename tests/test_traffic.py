"""Fixtures are real captures: mcp-authscan 1.1.56 scanning a logging loopback server
(--register-client), and a normal client session (discovery, PKCE token exchange,
authenticated initialize/tools/list/tools/call)."""
import json, os
import pytest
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
    # deabc142 touched one AI path only: per-client scoring does not flag it; correlation links it
    assert s["deabc142"]["verdict"] == "CLEAN"

def test_single_models_request_alone_is_clean():
    assert analyze(rec(method="GET", path="/v1/models").encode())["verdict"] == "CLEAN"


# ---- cross-client correlation (traffic-0.6.0)
def test_correlation_links_kz_cluster_into_one_actor():
    r = analyze(WILD_INFER)
    assert len(r["actors"]) == 1
    a = r["actors"][0]
    assert a["members"] == ["4186069d", "c26b7fb8", "deabc142"] and a["verdict"] == "PROBED"
    assert "T12_AI_INFERENCE_PROBE" in [f["id"] for f in a["flags"]]
    assert r["sessions"]["deabc142"]["actor"] == a["actor"]  # the client per-client scoring missed
    assert r["sessions"]["deabc142"]["verdict"] == "CLEAN"   # its own verdict is not rewritten
    assert analyze(WILD_INFER) == r                          # deterministic

def _req(client, ts, path, ua="Mozilla/5.0 Chrome/154"):
    return json.dumps({"ts": ts, "client": client, "method": "GET", "path": path, "headers": {"user-agent": ua}})

def test_correlation_split_scan_across_clients():
    # each client alone touches one AI path (CLEAN); together they are an AI inference probe
    log = "\n".join([_req("aa", "2026-12-03T10:00:00Z", "/api/tags", "scan/1"),
                     _req("bb", "2026-12-03T10:00:02Z", "/v1/models", "scan/1")]).encode()
    r = analyze(log)
    assert r["sessions"]["aa"]["verdict"] == r["sessions"]["bb"]["verdict"] == "CLEAN"
    assert r["actors"][0]["members"] == ["aa", "bb"] and r["verdict"] == "PROBED"

def test_no_correlation_outside_window_or_different_ua():
    far = "\n".join([_req("aa", "2026-12-03T10:00:00Z", "/api/tags", "scan/1"),
                     _req("bb", "2026-12-03T10:01:00Z", "/v1/models", "scan/1")]).encode()
    diff = "\n".join([_req("aa", "2026-12-03T10:00:00Z", "/api/tags", "scan/1"),
                      _req("bb", "2026-12-03T10:00:01Z", "/v1/models", "scan/2")]).encode()
    for log in (far, diff):
        r = analyze(log)
        assert r["actors"] == [] and r["verdict"] == "CLEAN"

def test_two_benign_browsers_same_ua_not_reported():
    log = "\n".join([_req("aa", "2026-12-03T10:00:00Z", "/"), _req("bb", "2026-12-03T10:00:01Z", "/"),
                     _req("bb", "2026-12-03T10:00:01Z", "/favicon.ico")]).encode()
    assert analyze(log)["actors"] == []

# ---- same scanner, earlier wave (16:52:58 UTC, 4h17m before WILD_INFER), same egress network
WILD_INFER_W1 = open(os.path.join(D, "wild_ai_inference_probe_wave1.jsonl"), "rb").read()

def test_ai_inference_scanner_recurs_with_identical_path_set():
    paths = lambda raw: sorted(json.loads(l)["path"] for l in raw.decode().splitlines() if l.strip())
    assert paths(WILD_INFER_W1) == paths(WILD_INFER)  # same 10 paths, reshuffled across client ids
    both = analyze(WILD_INFER_W1 + WILD_INFER)
    assert len(both["actors"]) == 2  # 4h apart: two waves, not one actor
    for a in both["actors"]:
        assert len(a["members"]) == 3 and a["verdict"] == "PROBED"
        assert "completion attempt" in [f for f in a["flags"] if f["id"] == "T12_AI_INFERENCE_PROBE"][0]["reason"]

# ---- campaigns (traffic-0.7.0): the same request set returning later
HARVEST2 = open(os.path.join(D, "wild_ai_config_harvest_2visits.jsonl"), "rb").read()

def test_campaign_same_client_returns():
    c = analyze(HARVEST2)["campaigns"]
    assert len(c) == 1 and len(c[0]["waves"]) == 2 and c[0]["distinct_requests"] == 10
    assert c[0]["client_ids_rotate"] is False and c[0]["intervals_s"] == [14286.0]  # 3h58m06s
    assert "next_wave_estimate" not in c[0]  # 2 waves: no prediction

def test_campaign_rotating_client_ids():
    c = analyze(WILD_INFER_W1 + WILD_INFER)["campaigns"]
    assert len(c) == 1 and c[0]["client_ids_rotate"] is True and c[0]["distinct_requests"] == 10
    assert [w["unit"].startswith("A-") for w in c[0]["waves"]] == [True, True]
    assert c[0]["intervals_s"][0] == pytest.approx(15442.228, abs=0.01)  # 4h17m22s (wave-2 fixture has 1 s timestamps)

def test_campaign_prediction_needs_three_consistent_waves():
    rs = [json.loads(l) for l in HARVEST2.decode().splitlines()]
    third = [dict(r, ts=r["ts"].replace("T15:23", "T23:20").replace("T15:", "T23:")) for r in rs[:10]]
    log = "\n".join(json.dumps(r) for r in rs + third).encode()
    c = analyze(log)["campaigns"][0]
    assert len(c["waves"]) == 3 and "next_wave_estimate" in c

def test_one_off_and_clean_traffic_make_no_campaign():
    assert analyze(WILD_INFER)["campaigns"] == [] and analyze(BENIGN)["campaigns"] == []


# ---- T13 credential-file access (traffic-0.8.0): a single fetch of a never-legitimate secret path
def test_t13_single_git_config_fetch_is_probed():
    r = analyze(rec(method="GET", path="/.git/config").encode())
    assert r["verdict"] == "PROBED" and "T13_CREDENTIAL_FILE_ACCESS" in [f["id"] for f in r["sessions"]["session"]["flags"]]

def test_t13_env_in_subdir_and_variants():
    for p in ("/.env", "/deploy/.env", "/var/www/.env", "/.env.production", "/.git/HEAD"):
        assert analyze(rec(path=p).encode())["verdict"] == "PROBED", p

def test_t13_does_not_fire_on_benign_paths():
    for p in ("/", "/favicon.ico", "/llms.txt", "/environment", "/.well-known/mcp.json", "/api/config"):
        r = analyze(rec(path=p).encode())
        assert "T13_CREDENTIAL_FILE_ACCESS" not in [f["id"] for f in r["sessions"]["session"]["flags"]], p

def test_headers_as_string_are_parsed():
    # evidence-export format stores headers as a JSON string; analyze must tolerate it
    line = json.dumps({"ts": "2026-12-04T10:00:00Z", "client": "x", "method": "GET", "path": "/",
                       "headers": json.dumps({"user-agent": "Mozilla/5.0", "origin": "https://evil.test"})})
    r = analyze(line.encode(), allowed_origins=["https://ok.test"])
    assert r["verdict"] in ("CLEAN", "PROBED")  # parsed without crashing; origin now visible to T05
    assert "T05_FOREIGN_ORIGIN" in [f["id"] for f in r["sessions"]["x"]["flags"]]
