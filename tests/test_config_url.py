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
