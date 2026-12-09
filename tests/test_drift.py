import json

from mcp_siu.drift import summarize_drift


def record(day, method="GET", headers=None):
    return {
        "ts": f"2026-12-{day:02d}T12:00:00Z",
        "method": method,
        "headers": headers or {},
    }


def run(*rows):
    raw = "\n".join(json.dumps(r) for r in rows).encode()
    return summarize_drift(raw)


def test_identical_composition():
    r = run(record(1), record(2), record(2))
    assert r["comparisons"][0]["composition_distance"] == 0


def test_complete_composition_change():
    r = run(record(1), record(2, "POST"))
    c = r["comparisons"][0]
    assert c["composition_distance"] == 1
    assert c["newly_observed_categories"] == ["POST"]
    assert c["no_longer_observed_categories"] == ["GET"]


def test_partial_composition_change():
    r = run(record(1), record(2), record(2, "POST"))
    assert r["comparisons"][0]["composition_distance"] == 0.5


def test_lab_exclusion():
    r = run(record(1), record(1, "POST", {"X-Lab-Run": "test"}))
    assert r["excluded_tagged_records"] == 1
    assert r["days"][0]["method_counts"] == {"GET": 1}


def test_healthcheck_exclusion():
    r = run(record(1, headers={"x-lab-run": "telemetry-healthcheck"}))
    assert r["status"] == "INDETERMINATE"
    assert r["excluded_tagged_records"] == 1


def test_unknown_category():
    r = run(record(1, "CUSTOM"))
    assert r["days"][0]["method_counts"] == {"OTHER": 1}


def test_missing_method():
    r = run(record(1, ""))
    assert r["days"][0]["method_counts"] == {"MISSING": 1}


def test_invalid_record():
    assert summarize_drift(b"invalid")["status"] == "INDETERMINATE"


def test_deterministic_report():
    assert run(record(1), record(2)) == run(record(1), record(2))


def test_no_unsupported_threat_claim():
    r = run(record(1), record(2, "POST"))
    c = r["comparisons"][0]
    assert c["threat_escalation"] == "NOT_ESTABLISHED"
    assert c["coverage_comparability"] == "NOT_ESTABLISHED"


def test_calendar_gap():
    c = run(record(1), record(3))["comparisons"][0]
    assert c["elapsed_days"] == 2
    assert c["intervening_unobserved_days"] == 1
    assert c["consecutive_calendar_days"] is False


def test_consecutive_days():
    c = run(record(1), record(2))["comparisons"][0]
    assert c["elapsed_days"] == 1
    assert c["intervening_unobserved_days"] == 0
    assert c["consecutive_calendar_days"] is True


def test_cli_reproduction(tmp_path):
    import subprocess
    import sys

    p = tmp_path / "records.jsonl"
    p.write_text("\n".join(map(json.dumps, [
        record(1), record(3, "POST")
    ])))
    cmd = [sys.executable, "-m", "mcp_siu.traffic",
           str(p), "--behavioral-drift"]
    a = subprocess.run(cmd, capture_output=True, text=True)
    b = subprocess.run(cmd, capture_output=True, text=True)
    assert a.returncode == b.returncode == 0
    assert a.stdout == b.stdout
    c = json.loads(a.stdout)["comparisons"][0]
    assert c["composition_distance"] == 1
    assert c["intervening_unobserved_days"] == 1


def test_cli_invalid_evidence(tmp_path):
    import subprocess
    import sys

    p = tmp_path / "invalid.jsonl"
    p.write_text("invalid")
    r = subprocess.run(
        [sys.executable, "-m", "mcp_siu.traffic",
         str(p), "--behavioral-drift"],
        capture_output=True, text=True
    )
    assert r.returncode == 30
    assert json.loads(r.stdout)["status"] == "INDETERMINATE"
