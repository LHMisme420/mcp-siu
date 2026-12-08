import json
from mcp_siu.behavior import summarize


def record(client="a", headers=None):
    return {
        "ts": "2026-12-08T12:00:00Z",
        "client": client,
        "headers": headers or {},
    }


def encode(*rows):
    return "\n".join(json.dumps(r) for r in rows).encode()


def test_lab_reconciliation():
    result = summarize(encode(
        record("a", {"X-Lab-Run": "test"}),
        record("a"),
        record("b"),
    ))
    assert result["days"][0]["classification"] == {
        "lab_tagged": 1,
        "lab_associated_untagged": 1,
        "unclassified_untagged": 1,
    }


def test_deterministic():
    raw = encode(record())
    assert summarize(raw) == summarize(raw)


def test_empty():
    assert summarize(b"")["status"] == "INDETERMINATE"


def test_invalid():
    assert summarize(b"{bad")["status"] == "INDETERMINATE"


def test_missing_client():
    assert summarize(encode({"ts": "2026-12-08T12:00:00Z"}))[
        "status"] == "INDETERMINATE"


def test_coverage_not_assumed():
    result = summarize(encode(record()))
    assert result["days"][0]["collection_coverage"] == "NOT_ESTABLISHED"


def test_serialized_headers():
    result = summarize(encode(record("a", '{"x-lab-run":"test"}')))
    assert result["days"][0]["classification"]["lab_tagged"] == 1


def test_report_digest():
    import hashlib
    result = summarize(encode(record()))
    digest = result.pop("report_sha256")
    assert digest == hashlib.sha256(
        json.dumps(result, sort_keys=True,
                   separators=(",", ":"),
                   allow_nan=False).encode()
    ).hexdigest()


def test_daily_summary_cli(tmp_path):
    import subprocess
    import sys
    p = tmp_path / "requests.jsonl"
    p.write_bytes(encode(record()))
    run = subprocess.run(
        [sys.executable, "-m", "mcp_siu.traffic",
         str(p), "--daily-summary"],
        capture_output=True, text=True,
    )
    assert run.returncode == 0
    assert json.loads(run.stdout) == summarize(p.read_bytes())


def test_historical_comparison():
    first = record()
    second = record()
    second["ts"] = "2026-12-09T12:00:00Z"
    result = summarize(encode(first, second, second))
    comparison = result["comparisons"][0]
    assert comparison["observed_request_delta"] == 1
    assert comparison["observed_request_change_pct"] == 100.0
    assert comparison["coverage_comparability"] == "NOT_ESTABLISHED"
    assert comparison["threat_escalation"] == "NOT_ESTABLISHED"
