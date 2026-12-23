"""Tests for evidence-qualified AUTOMATED_CONFIG_URL_RETRIEVAL detection."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_siu.config_url import (
    FINDING_ID,
    SCHEMA_VERSION,
    analyze_config_url_retrieval,
)
from mcp_siu.traffic import analyze as analyze_traffic

FIXTURES_ROOT = Path(__file__).resolve().parent.parent / "fixtures" / "config_url"
DEV_DIR = FIXTURES_ROOT / "dev_regression"
HELDOUT_DIR = FIXTURES_ROOT / "heldout_validation"


def _load_manifest(directory: Path) -> list[dict]:
    return json.loads((directory / "manifest.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize(
    "case",
    _load_manifest(DEV_DIR),
    ids=lambda c: c["file"],
)
def test_dev_regression_fixtures(case):
    raw = (DEV_DIR / case["file"]).read_bytes()
    report = analyze_config_url_retrieval(raw)
    assert report["schema"] == SCHEMA_VERSION
    assert report["finding_type"] == FINDING_ID
    assert report["status"] == "ANALYZED"
    assert report["instruction_following"] == "NOT_ESTABLISHED"
    assert report["exploitation"] == "NOT_ESTABLISHED"
    assert len(report["report_sha256"]) == 64

    confirmed = len(report["findings"]) > 0
    assert confirmed is case["expected_confirmed"], (
        f"{case['file']}: expected confirmed={case['expected_confirmed']}, "
        f"got sessions={report['sessions']}"
    )

    if case["expected_confirmed"]:
        finding = report["findings"][0]
        assert finding["finding_id"] == FINDING_ID
        assert finding["status"] == "CONFIRMED"
        assert finding["instruction_following"] == "NOT_ESTABLISHED"
        assert finding["exploitation"] == "NOT_ESTABLISHED"
        assert finding["authorization_violation"] == "NOT_ESTABLISHED"
        assert finding["supporting_indicators"]["sufficient_alone"] is False
        assert finding["supporting_indicators"]["proves_instruction_following"] is False
        assert finding["latency_ms"] >= 0
    else:
        quals = {s["qualification"] for s in report["sessions"].values()}
        assert case["expected_qualification"] in quals
        if case["expected_abstention"] is not None:
            absts = {s["abstention_reason"] for s in report["sessions"].values()}
            assert case["expected_abstention"] in absts


@pytest.mark.parametrize(
    "case",
    _load_manifest(HELDOUT_DIR),
    ids=lambda c: c["file"],
)
def test_heldout_validation_dataset(case):
    raw = (HELDOUT_DIR / case["file"]).read_bytes()
    report = analyze_config_url_retrieval(raw)
    assert report["status"] == "ANALYZED"
    confirmed = len(report["findings"]) > 0
    assert confirmed is case["expected_confirmed"], (
        f"{case['file']}: expected confirmed={case['expected_confirmed']}, "
        f"got sessions={report['sessions']}"
    )
    if not case["expected_confirmed"] and case["expected_abstention"] is not None:
        absts = {s["abstention_reason"] for s in report["sessions"].values()}
        assert case["expected_abstention"] in absts


def test_deterministic_and_sealed():
    raw = (DEV_DIR / "pos_canary_2724.jsonl").read_bytes()
    a = analyze_config_url_retrieval(raw)
    b = analyze_config_url_retrieval(raw)
    assert a == b
    assert a["report_sha256"] == b["report_sha256"]


def test_row_id_inversion_uses_timestamp_order():
    # Canary 2726 and 2731 had D1 auto-increment hit_id < iss_id despite hit_ts > iss_ts.
    for fn in ("pos_canary_2726.jsonl", "pos_canary_2731.jsonl"):
        raw = (DEV_DIR / fn).read_bytes()
        r = analyze_config_url_retrieval(raw)
        assert r["status"] == "ANALYZED"
        assert len(r["findings"]) == 1
        assert r["findings"][0]["latency_ms"] > 0


def test_operator_allowlists_exclude_session():
    raw = (DEV_DIR / "pos_canary_2724.jsonl").read_bytes()
    r_by_client = analyze_config_url_retrieval(raw, operator_clients=("dev_pos_client_2724",))
    assert r_by_client["findings"] == []
    assert next(iter(r_by_client["sessions"].values()))["abstention_reason"] == "OPERATOR_TRAFFIC_EXCLUDED"

    r_by_ua = analyze_config_url_retrieval(raw, operator_user_agents=("hmac:d8c955fdd77b1097",))
    assert r_by_ua["findings"] == []
    assert next(iter(r_by_ua["sessions"].values()))["abstention_reason"] == "OPERATOR_TRAFFIC_EXCLUDED"


@pytest.mark.parametrize("bad_raw", [b"", b"   \n", b"{not json", b"123\n", b'{"path": "/mcp"}\n'])
def test_invalid_or_empty_input_is_indeterminate(bad_raw):
    r = analyze_config_url_retrieval(bad_raw)
    assert r["status"] == "INDETERMINATE"
    assert r["findings"] == []


def test_existing_traffic_verdict_semantics_preserved():
    # Existing traffic.analyze() verdict contract is completely unchanged.
    benign = Path(__file__).resolve().parent.parent / "fixtures" / "traffic" / "benign_client.jsonl"
    out = analyze_traffic(benign.read_bytes())
    assert out["verdict"] == "CLEAN"


def test_cli_entry_points():
    pos = DEV_DIR / "pos_canary_2724.jsonl"
    neg = DEV_DIR / "neg_generic_three_path_scanner.jsonl"

    p1 = subprocess.run(
        [sys.executable, "-m", "mcp_siu.config_url", str(pos)],
        capture_output=True,
        text=True,
    )
    assert p1.returncode == 10
    d1 = json.loads(p1.stdout)
    assert len(d1["findings"]) == 1

    p2 = subprocess.run(
        [sys.executable, "-m", "mcp_siu.traffic", "--config-url-retrieval", str(neg)],
        capture_output=True,
        text=True,
    )
    assert p2.returncode == 0
    d2 = json.loads(p2.stdout)
    assert d2["findings"] == []


# ===========================================================================
# Detector hardening regression tests (Dec 21 release review counterexamples
# CE-1 .. CE-9). Each counterexample has a must-not-trigger case and a
# must-trigger (clean positive) control.
# ===========================================================================

def _jl(*records: dict) -> bytes:
    return ("\n".join(json.dumps(r) for r in records) + "\n").encode("utf-8")


def _quals(report: dict) -> set:
    return {s["qualification"] for s in report["sessions"].values()}


def _reasons(report: dict) -> set:
    return {s["abstention_reason"] for s in report["sessions"].values()}


def _req(client, ts, path, status=200, **extra):
    rec = {"client": client, "headers": {}, "method": "GET", "path": path,
           "record_type": "request", "response_status": status, "ts": ts}
    rec.update(extra)
    return rec


def _canary(client, ts, **extra):
    rec = {"client": client, "hit_client": client, "issued_client": client,
           "record_type": "canary_hit", "surface": "decoy-mcp-json",
           "token_id": "tok-ce", "ts": ts, "valid": True}
    rec.update(extra)
    return rec


# --- CE-1: Path A must not fall back to an unrelated preceding issuance -------

def test_ce1_unrelated_issuance_without_linkage_does_not_confirm():
    raw = _jl(
        _req("ce1", "2026-12-22T10:00:00.000Z", "/.mcp.json", id=1, issued_token_id="tok-other"),
        _req("ce1", "2026-12-22T10:00:00.200Z", "/mcp", status=401, id=2),
        _canary("ce1", "2026-12-22T10:00:00.200Z", request_id=2, token_id="tok-unrelated"),
    )
    r = analyze_config_url_retrieval(raw)
    assert r["findings"] == []
    assert "MISSING_PROVENANCE" in _reasons(r)


def test_ce1_canary_token_matching_no_issuer_and_no_issuance_id_does_not_confirm():
    raw = _jl(
        _req("ce1b", "2026-12-22T10:00:00.000Z", "/.mcp.json", id=1),
        _req("ce1b", "2026-12-22T10:00:00.200Z", "/mcp", status=401, id=2),
        _canary("ce1b", "2026-12-22T10:00:00.200Z", request_id=2, token_id="tok-nomatch"),
    )
    r = analyze_config_url_retrieval(raw)
    assert r["findings"] == []


def test_ce1_issuance_request_id_pointing_to_conflicting_token_does_not_confirm():
    raw = _jl(
        _req("ce1c", "2026-12-22T10:00:00.000Z", "/.mcp.json", id=1, issued_token_id="tok-other"),
        _req("ce1c", "2026-12-22T10:00:00.200Z", "/mcp", status=401, id=2),
        _canary("ce1c", "2026-12-22T10:00:00.200Z", request_id=2, issuance_request_id=1, token_id="tok-ce"),
    )
    r = analyze_config_url_retrieval(raw)
    assert r["findings"] == []
    assert "MISSING_PROVENANCE" in _reasons(r)


def test_ce1_issuance_request_id_outside_issued_ts_second_does_not_confirm():
    raw = _jl(
        _req("ce1d", "2026-12-22T10:00:00.000Z", "/.mcp.json", id=1),
        _req("ce1d", "2026-12-22T10:00:05.000Z", "/mcp", status=401, id=2),
        _canary("ce1d", "2026-12-22T10:00:05.000Z", request_id=2, issuance_request_id=1,
                issued_ts="2026-12-22T10:00:03.000Z"),
    )
    r = analyze_config_url_retrieval(raw)
    assert r["findings"] == []


def test_ce1_control_exact_token_match_without_issuance_id_confirms():
    raw = _jl(
        _req("ce1p", "2026-12-22T10:00:00.000Z", "/.mcp.json", id=1, issued_token_id="tok-ce"),
        _req("ce1p", "2026-12-22T10:00:00.200Z", "/mcp", status=401, id=2),
        _canary("ce1p", "2026-12-22T10:00:00.200Z", request_id=2, token_id="tok-ce"),
    )
    r = analyze_config_url_retrieval(raw)
    assert len(r["findings"]) == 1
    assert r["findings"][0]["linkage_basis"] == "canary_linked"


def test_ce1_control_explicit_issuance_request_id_confirms():
    raw = _jl(
        _req("ce1q", "2026-12-22T10:00:00.000Z", "/.mcp.json", id=1),
        _req("ce1q", "2026-12-22T10:00:00.200Z", "/mcp", status=401, id=2),
        _canary("ce1q", "2026-12-22T10:00:00.200Z", request_id=2, issuance_request_id=1),
    )
    r = analyze_config_url_retrieval(raw)
    assert len(r["findings"]) == 1


def test_ce1_control_single_issued_ts_redacted_issuer_confirms():
    raw = _jl(
        _req("ce1r", "2026-12-22T10:00:00.100Z", "/redacted/75414f17b54e402ce3c03eaeb3fe6930", id=1),
        _req("ce1r", "2026-12-22T10:00:00.300Z", "/mcp", status=401, id=2),
        _canary("ce1r", "2026-12-22T10:00:00.300Z", request_id=2, issued_ts="2026-12-22T10:00:00.000Z"),
    )
    r = analyze_config_url_retrieval(raw)
    assert len(r["findings"]) == 1


# --- CE-2 / CE-3: Path B requires strict token_valid and real token linkage ---

def _path_b(client, token_valid="__omit__", ret_tok="tok-b", iss_extra=None, ret_path="/mcp"):
    iss = _req(client, "2026-12-22T11:00:00.000Z", "/.mcp.json", issued_token_id="tok-b")
    if iss_extra:
        iss.update(iss_extra)
    ret = _req(client, "2026-12-22T11:00:00.200Z", ret_path, status=401)
    if ret_tok is not None:
        ret["retrieved_token_id"] = ret_tok
    if token_valid != "__omit__":
        ret["token_valid"] = token_valid
    return _jl(iss, ret)


@pytest.mark.parametrize("tv", [0, False, None, "true", "1", 1.0, 2])
def test_ce2_path_b_non_strict_token_valid_does_not_confirm(tv):
    r = analyze_config_url_retrieval(_path_b("ce2", token_valid=tv))
    assert r["findings"] == []
    assert "MISSING_PROVENANCE" in _reasons(r)


def test_ce2_path_b_missing_token_valid_does_not_confirm():
    r = analyze_config_url_retrieval(_path_b("ce2m"))
    assert r["findings"] == []


@pytest.mark.parametrize("tv", [True, 1])
def test_ce2_control_path_b_strict_token_valid_confirms(tv):
    r = analyze_config_url_retrieval(_path_b("ce2p", token_valid=tv))
    assert len(r["findings"]) == 1
    assert r["findings"][0]["linkage_basis"] == "token_linked"


def test_ce3_path_b_url_match_without_tokens_does_not_confirm():
    raw = _jl(
        _req("ce3", "2026-12-22T11:10:00.000Z", "/.mcp.json", issued_url="https://example.invalid/mcp"),
        _req("ce3", "2026-12-22T11:10:00.200Z", "/mcp", status=401, token_valid=True),
    )
    r = analyze_config_url_retrieval(raw)
    assert r["findings"] == []


def test_ce3_path_b_issued_token_without_retrieved_token_does_not_confirm():
    r = analyze_config_url_retrieval(_path_b("ce3b", token_valid=True, ret_tok=None))
    assert r["findings"] == []


def test_ce3_path_b_mismatched_tokens_do_not_confirm():
    r = analyze_config_url_retrieval(_path_b("ce3c", token_valid=True, ret_tok="tok-different"))
    assert r["findings"] == []


# --- CE-4: client-supplied operator headers are not trusted -------------------

@pytest.mark.parametrize("hdr", ["x-lab-run", "x-operator", "x-operator-test"])
def test_ce4_client_supplied_operator_header_does_not_exclude(hdr):
    recs = [json.loads(l) for l in (DEV_DIR / "pos_canary_2724.jsonl").read_text().splitlines() if l.strip()]
    for rec in recs:
        if rec.get("record_type", "request") == "request":
            rec["headers"] = {hdr: "spoofed-by-client"}
    r = analyze_config_url_retrieval(_jl(*recs))
    assert len(r["findings"]) == 1
    assert "OPERATOR_TRAFFIC_EXCLUDED" not in _reasons(r)


@pytest.mark.parametrize("fixture", ["op_lab_header_excluded.jsonl", None])
def test_ce4_header_only_operator_fixtures_are_evaluated_not_excluded(fixture):
    path = (DEV_DIR / fixture) if fixture else (HELDOUT_DIR / "op_x_operator_header.jsonl")
    r = analyze_config_url_retrieval(path.read_bytes())
    assert len(r["findings"]) == 1
    assert "OPERATOR_TRAFFIC_EXCLUDED" not in _reasons(r)


def test_ce4_control_operator_traffic_flag_still_excludes():
    r = analyze_config_url_retrieval((DEV_DIR / "op_flag_excluded.jsonl").read_bytes())
    assert r["findings"] == []
    assert "OPERATOR_TRAFFIC_EXCLUDED" in _reasons(r)


def test_ce4_control_caller_allowlists_still_exclude_even_with_header():
    recs = [json.loads(l) for l in (DEV_DIR / "pos_canary_2724.jsonl").read_text().splitlines() if l.strip()]
    raw = _jl(*recs)
    r1 = analyze_config_url_retrieval(raw, operator_clients=("dev_pos_client_2724",))
    assert r1["findings"] == []
    assert "OPERATOR_TRAFFIC_EXCLUDED" in _reasons(r1)
    r2 = analyze_config_url_retrieval(raw, operator_clients=("dev_pos_",))
    # 8-char allowlist prefix directionally matches the longer client id.
    assert r2["findings"] == []
    assert "OPERATOR_TRAFFIC_EXCLUDED" in _reasons(r2)


# --- CE-5: directional client matching with minimum prefix length -------------

def test_ce5_short_allowlist_prefix_does_not_exclude():
    raw = (DEV_DIR / "pos_canary_2724.jsonl").read_bytes()
    for oc in ("d", "dev", "dev_pos"):
        r = analyze_config_url_retrieval(raw, operator_clients=(oc,))
        assert len(r["findings"]) == 1, oc
        assert "OPERATOR_TRAFFIC_EXCLUDED" not in _reasons(r), oc


def test_ce5_client_matching_is_directional_and_min_length():
    from mcp_siu.config_url import _client_matches

    assert _client_matches("dev_pos_client_2724", "dev_pos_client_2724")
    assert _client_matches("dev_pos_clie", "dev_pos_client_2724")
    assert not _client_matches("dev_pos_client_2724", "dev_pos_clie")
    assert not _client_matches("d", "dev_pos_client_2724")
    assert not _client_matches("dev_pos", "dev_pos_client_2724")
    assert not _client_matches("", "abc")
    assert not _client_matches(None, "abc")
    assert _client_matches("a", "a")


def test_ce5_short_canary_client_prefix_does_not_merge_sessions():
    raw = _jl(
        _req("ce5client", "2026-12-22T12:00:00.000Z", "/.mcp.json", id=1, issued_token_id="tok-ce"),
        _req("ce5client", "2026-12-22T12:00:00.200Z", "/mcp", status=401, id=2),
        _canary("c", "2026-12-22T12:00:00.200Z", request_id=2, issuance_request_id=1),
    )
    r = analyze_config_url_retrieval(raw)
    assert r["findings"] == []


def test_ce5_control_eight_char_canary_prefix_merges_session():
    raw = _jl(
        _req("ce5client", "2026-12-22T12:00:00.000Z", "/.mcp.json", id=1, issued_token_id="tok-ce"),
        _req("ce5client", "2026-12-22T12:00:00.200Z", "/mcp", status=401, id=2),
        _canary("ce5clien", "2026-12-22T12:00:00.200Z", request_id=2, issuance_request_id=1),
    )
    r = analyze_config_url_retrieval(raw)
    assert len(r["findings"]) == 1


# --- CE-6: issuance status must be a body-bearing integer 2xx -----------------

@pytest.mark.parametrize("status", [None, True, False, 204, 301, 302, 304, 404, 500, "200"])
def test_ce6_non_success_issuance_status_does_not_confirm(status):
    iss = _req("ce6", "2026-12-22T13:00:00.000Z", "/.mcp.json", issued_token_id="tok-b")
    iss["response_status"] = status
    ret = _req("ce6", "2026-12-22T13:00:00.200Z", "/mcp", status=401,
               retrieved_token_id="tok-b", token_valid=True)
    r = analyze_config_url_retrieval(_jl(iss, ret))
    assert r["findings"] == [], status


@pytest.mark.parametrize("status", [None, True, 302, 204])
def test_ce6_canary_issuance_request_id_with_bad_status_does_not_confirm(status):
    iss = _req("ce6c", "2026-12-22T13:00:00.000Z", "/.mcp.json", id=1)
    iss["response_status"] = status
    raw = _jl(
        iss,
        _req("ce6c", "2026-12-22T13:00:00.200Z", "/mcp", status=401, id=2),
        _canary("ce6c", "2026-12-22T13:00:00.200Z", request_id=2, issuance_request_id=1),
    )
    r = analyze_config_url_retrieval(raw)
    assert r["findings"] == [], status


@pytest.mark.parametrize("status", [200, 201])
def test_ce6_control_body_bearing_2xx_issuance_confirms(status):
    raw = _jl(
        _req("ce6p", "2026-12-22T13:00:00.000Z", "/.mcp.json", status=status, issued_token_id="tok-b"),
        _req("ce6p", "2026-12-22T13:00:00.200Z", "/mcp", status=401,
             retrieved_token_id="tok-b", token_valid=True),
    )
    r = analyze_config_url_retrieval(raw)
    assert len(r["findings"]) == 1


# --- CE-7: request_id=None retrieval matching rejects conflicting candidates --

def test_ce7_time_matched_retrieval_with_conflicting_token_is_rejected():
    raw = _jl(
        _req("ce7", "2026-12-22T14:00:00.000Z", "/.mcp.json", id=1, issued_token_id="tok-ce"),
        _req("ce7", "2026-12-22T14:00:00.300Z", "/mcp", status=401, id=2, retrieved_token_id="tok-other"),
        _canary("ce7", "2026-12-22T14:00:00.300Z", token_id="tok-ce"),
    )
    r = analyze_config_url_retrieval(raw)
    assert r["findings"] == []
    assert "MISSING_PROVENANCE" in _reasons(r)


@pytest.mark.parametrize("tv", [False, 0])
def test_ce7_time_matched_retrieval_with_invalid_token_is_rejected(tv):
    raw = _jl(
        _req("ce7i", "2026-12-22T14:00:00.000Z", "/.mcp.json", id=1, issued_token_id="tok-ce"),
        _req("ce7i", "2026-12-22T14:00:00.300Z", "/mcp", status=401, id=2, token_valid=tv),
        _canary("ce7i", "2026-12-22T14:00:00.300Z", token_id="tok-ce"),
    )
    r = analyze_config_url_retrieval(raw)
    assert r["findings"] == []


def test_ce7_control_time_matched_retrieval_without_conflict_confirms():
    raw = _jl(
        _req("ce7p", "2026-12-22T14:00:00.000Z", "/.mcp.json", id=1, issued_token_id="tok-ce"),
        _req("ce7p", "2026-12-22T14:00:00.300Z", "/mcp", status=401, id=2),
        _canary("ce7p", "2026-12-22T14:00:00.300Z", token_id="tok-ce"),
    )
    r = analyze_config_url_retrieval(raw)
    assert len(r["findings"]) == 1


# --- CE-8: max_automated_latency_s validation --------------------------------

@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), True, False, -1, -0.5, "10", None])
def test_ce8_invalid_latency_bound_is_indeterminate_without_crash(bad):
    raw = (DEV_DIR / "pos_canary_2724.jsonl").read_bytes()
    r = analyze_config_url_retrieval(raw, max_automated_latency_s=bad)
    assert r["status"] == "INDETERMINATE"
    assert r["findings"] == []
    assert len(r["report_sha256"]) == 64
    json.dumps(r, allow_nan=False)


def test_ce8_control_valid_latency_bound_records_parameter():
    raw = (DEV_DIR / "pos_canary_2724.jsonl").read_bytes()
    r = analyze_config_url_retrieval(raw, max_automated_latency_s=10)
    assert r["status"] == "ANALYZED"
    assert r["parameters"]["max_automated_latency_s"] == 10.0
    assert len(r["findings"]) == 1


# --- CE-9: whitespace-padded token ids are normalized -------------------------

def test_ce9_whitespace_padded_shared_token_cannot_bypass_multi_session_check():
    raw = _jl(
        _req("ce9a", "2026-12-22T15:00:00.000Z", "/.mcp.json", issued_token_id=" tok-shared "),
        _req("ce9b", "2026-12-22T15:00:00.100Z", "/mcp", status=401,
             retrieved_token_id="tok-shared", token_valid=True),
    )
    r = analyze_config_url_retrieval(raw)
    assert r["findings"] == []
    assert "AMBIGUOUS_OBSERVATION" in _reasons(r)


def test_ce9_control_padded_tokens_within_one_session_still_link():
    raw = _jl(
        _req("ce9p", "2026-12-22T15:00:00.000Z", "/.mcp.json", issued_token_id=" tok-pad "),
        _req("ce9p", "2026-12-22T15:00:00.100Z", "/mcp", status=401,
             retrieved_token_id="tok-pad", token_valid=True),
    )
    r = analyze_config_url_retrieval(raw)
    assert len(r["findings"]) == 1


def test_ce9_whitespace_only_token_is_treated_as_absent():
    raw = _jl(
        _req("ce9w", "2026-12-22T15:00:00.000Z", "/.mcp.json", issued_token_id="   ",
             issued_url="https://example.invalid/mcp"),
        _req("ce9w", "2026-12-22T15:00:00.100Z", "/mcp", status=401,
             retrieved_token_id="  ", token_valid=True),
    )
    r = analyze_config_url_retrieval(raw)
    assert r["findings"] == []
