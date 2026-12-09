import hashlib
import json
import sys

from mcp_siu.traffic import main


def test_monitoring_integration(tmp_path, monkeypatch, capsys):
    log = tmp_path / "requests.jsonl"
    log.write_text(json.dumps({
        "ts": "2026-12-09T13:30:00Z",
        "client": "synthetic-client",
        "headers": {}
    }) + "\n")

    monitoring = tmp_path / "monitoring.json"
    monitoring.write_text(json.dumps({
        "start": "2026-12-09T13:30:00+00:00",
        "end": "2026-12-09T14:00:00+00:00",
        "observations": [
            {"ts": "2026-12-09T13:30:00+00:00", "status": 404},
            {"ts": "2026-12-09T13:45:00+00:00", "status": 404}
        ]
    }))

    monkeypatch.setattr(sys, "argv", [
        "mcp-siu-traffic", str(log),
        "--daily-summary", "--monitoring", str(monitoring)
    ])

    assert main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema"] == "behavior-v0.2"
    assert result["monitoring"]["status"] == "COMPLETE"
    assert result["monitoring"]["observation_coverage_pct"] == 100
    assert result["monitoring"]["continuous_uptime"] == "NOT_ESTABLISHED"
    assert result["monitoring_input_sha256"] == hashlib.sha256(
        monitoring.read_bytes()
    ).hexdigest()

    digest = result.pop("report_sha256")
    assert digest == hashlib.sha256(json.dumps(
        result, sort_keys=True, separators=(",", ":"),
        allow_nan=False
    ).encode()).hexdigest()


def test_healthchecks_excluded_from_growth():
    from mcp_siu.behavior import summarize

    records = [
        {"ts": "2026-12-08T12:00:00Z",
         "client": "a", "headers": {}},
        {"ts": "2026-12-09T12:00:00Z",
         "client": "b", "headers": {}},
    ]
    for i in range(96):
        records.append({
            "ts": "2026-12-09T13:00:00Z",
            "client": "monitor",
            "headers": {"X-Lab-Run": "telemetry-healthcheck"}
        })

    raw = "\n".join(map(json.dumps, records)).encode()
    result = summarize(raw)
    day = result["days"][1]

    assert day["requests"] == 97
    assert day["healthcheck_requests"] == 96
    assert day["non_healthcheck_requests"] == 1
    assert result["comparisons"][0]["observed_request_delta"] == 0
    assert result["comparisons"][0]["observed_request_change_pct"] == 0


def test_zero_non_healthcheck_baseline():
    from mcp_siu.behavior import summarize

    records = [
        {"ts": "2026-12-08T12:00:00Z",
         "client": "monitor",
         "headers": {"x-lab-run": "telemetry-healthcheck"}},
        {"ts": "2026-12-09T12:00:00Z",
         "client": "a", "headers": {}},
    ]

    result = summarize("\n".join(map(json.dumps, records)).encode())
    assert result["comparisons"][0]["observed_request_delta"] == 1
    assert result["comparisons"][0]["observed_request_change_pct"] is None


def test_daily_coverage_attribution(tmp_path, monkeypatch, capsys):
    log = tmp_path / "requests.jsonl"
    log.write_text("\n".join(json.dumps({
        "ts": f"2026-12-{day:02d}T12:00:00Z",
        "client": "synthetic",
        "headers": {}
    }) for day in (8, 9, 10)))

    monitoring = tmp_path / "monitoring.json"
    monitoring.write_text(json.dumps({
        "start": "2026-12-09T00:00:00+00:00",
        "end": "2026-12-10T00:00:00+00:00",
        "observations": [
            {"ts": "2026-12-09T00:00:00+00:00", "status": 404}
        ]
    }))

    monkeypatch.setattr(sys, "argv", [
        "mcp-siu-traffic", str(log),
        "--daily-summary", "--monitoring", str(monitoring)
    ])

    assert main() == 0
    days = json.loads(capsys.readouterr().out)["days"]

    assert "monitoring" not in days[0]
    assert days[1]["monitoring"]["expected_intervals"] == 96
    assert days[1]["monitoring"]["missing_intervals"] == 95
    assert days[1]["monitoring"]["status"] == "INCOMPLETE"
    assert "monitoring" not in days[2]
    assert all(d["collection_coverage"] == "NOT_ESTABLISHED"
               for d in days)
