import pytest
from mcp_siu.anomaly import qualify_assessment


def assessment(verdict="CLEAN", complete=True):
    return {
        "verdict": verdict,
        "coverage": {"complete": complete},
        "sessions": {"fixture": {"requests": 1}},
    }


def test_complete_clean():
    r = qualify_assessment(assessment())
    assert r["classification"] == "NO_QUALIFYING_INDICATORS_OBSERVED"


def test_incomplete_clean():
    r = qualify_assessment(assessment(complete=False))
    assert r["classification"] == "INSUFFICIENT_EVIDENCE"


@pytest.mark.parametrize("verdict", [
    "PROBED", "ATTACK_PATTERN_OBSERVED"
])
def test_recognized_indicators(verdict):
    r = qualify_assessment(assessment(verdict))
    assert r["classification"] == "RECOGNIZED_INDICATORS"
    assert r["compromise"] == "NOT_ESTABLISHED"


@pytest.mark.parametrize("value", [
    None, [], {}, {"verdict": "UNKNOWN"}
])
def test_invalid_assessment(value):
    assert qualify_assessment(value)["status"] == "INDETERMINATE"


def test_empty_sessions():
    a = assessment()
    a["sessions"] = {}
    assert qualify_assessment(a)["status"] == "INDETERMINATE"


def test_deterministic():
    assert qualify_assessment(assessment()) == qualify_assessment(assessment())


def test_source_binding():
    a = assessment()
    before = qualify_assessment(a)
    a["sessions"]["fixture"]["requests"] = 2
    after = qualify_assessment(a)
    assert before["source_assessment_sha256"] != after["source_assessment_sha256"]


def test_cli_qualification(tmp_path):
    import json
    import subprocess
    import sys

    p = tmp_path / "traffic.jsonl"
    p.write_text(json.dumps({
        "ts": "2026-12-09T12:00:00Z",
        "client": "synthetic",
        "method": "GET",
        "path": "/",
        "headers": {}
    }))
    cmd = [sys.executable, "-m", "mcp_siu.traffic", str(p)]
    a = subprocess.run(cmd, capture_output=True, text=True)
    b = subprocess.run(cmd + ["--qualify"], capture_output=True, text=True)
    assert a.returncode == b.returncode == 0
    original = json.loads(a.stdout)
    qualified = json.loads(b.stdout)
    q = qualified.pop("qualification")
    assert original == qualified
    assert q["classification"] == "INSUFFICIENT_EVIDENCE"
    assert q == qualify_assessment(original)


@pytest.mark.parametrize("session", [
    None, [], {}, {"requests": 0},
    {"requests": -1}, {"requests": True},
    {"requests": "1"}
])
def test_invalid_session(session):
    a = assessment()
    a["sessions"]["fixture"] = session
    assert qualify_assessment(a)["status"] == "INDETERMINATE"
