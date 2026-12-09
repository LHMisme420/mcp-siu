from datetime import datetime, timedelta, timezone

import pytest

from mcp_siu.coverage import qualify_coverage

START = datetime(2026, 12, 9, 13, 30, tzinfo=timezone.utc)
END = START + timedelta(hours=1)


def observation(minutes, status=404):
    return START + timedelta(minutes=minutes), status


def test_complete_coverage():
    result = qualify_coverage(
        START, END, [observation(i) for i in (0, 15, 30, 45)]
    )
    assert result["status"] == "COMPLETE"
    assert result["observation_coverage_pct"] == 100
    assert result["continuous_uptime"] == "NOT_ESTABLISHED"


def test_missing_intervals():
    result = qualify_coverage(START, END, [observation(0)])
    assert result["missing_intervals"] == 3
    assert result["observation_coverage_pct"] == 25
    assert result["status"] == "INCOMPLETE"


def test_duplicate_observations():
    result = qualify_coverage(
        START, END, [observation(0), observation(1)]
    )
    assert result["observed_intervals"] == 1


def test_failed_interval():
    result = qualify_coverage(
        START, END,
        [observation(0, 500), observation(15),
         observation(30), observation(45)]
    )
    assert result["failed_intervals"] == 1
    assert result["status"] == "COMPLETE_WITH_FAILURES"


def test_conflicting_observations():
    result = qualify_coverage(
        START, END, [observation(0), observation(1, 500)]
    )
    assert result["successful_intervals"] == 0
    assert result["failed_intervals"] == 1


def test_no_observations():
    result = qualify_coverage(START, END, [])
    assert result["status"] == "NOT_ESTABLISHED"
    assert result["missing_intervals"] == 4


def test_outside_window():
    result = qualify_coverage(
        START, END, [observation(-1), observation(60)]
    )
    assert result["observed_intervals"] == 0


def test_partial_interval():
    result = qualify_coverage(
        START, START + timedelta(minutes=20),
        [observation(0), observation(15)]
    )
    assert result["expected_intervals"] == 1
    assert result["observed_intervals"] == 1


def test_invalid_window():
    with pytest.raises(ValueError):
        qualify_coverage(END, START, [])


def test_naive_timestamp():
    with pytest.raises(ValueError):
        qualify_coverage(START.replace(tzinfo=None), END, [])


def test_monitoring_window_is_explicit():
    result = qualify_coverage(START, END, [observation(0)])
    assert result["window_start_utc"] == START.isoformat()
    assert result["window_end_utc"] == END.isoformat()
    assert result["interval_minutes"] == 15
    assert result["provenance"] == "CALLER_SUPPLIED"
