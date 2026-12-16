import copy

import pytest

from mcp_siu.pcpa_windows import SCHEMA, RULES, analyze


def event(channel="Security", event_id=4698):
    return {
        "channel": channel,
        "event_id": event_id,
        "record_id": 100,
        "computer": "IIS-LAB",
        "timestamp": "2026-12-16T12:30:00Z",
        "data": {},
    }


def fixture(events=None):
    return {
        "schema": SCHEMA,
        "asset": "IIS-LAB",
        "window_start": "2026-12-16T12:00:00Z",
        "window_end": "2026-12-16T13:00:00Z",
        "events": [event()] if events is None else events,
    }


@pytest.mark.parametrize("channel,event_id", list(RULES))
def test_indicator(channel, event_id):
    result = analyze(fixture([event(channel, event_id)]))
    assert result["indicator_count"] == 1
    assert result["investigation_status"] == "REVIEW_REQUIRED"
    assert result["persistence_verdict"] == "INDETERMINATE"
    assert result["intent"] == "UNDETERMINED"


def test_empty_not_clean():
    result = analyze(fixture([]))
    assert result["indicator_count"] == 0
    assert result["persistence_verdict"] == "INDETERMINATE"
    assert result["coverage"] == "NOT_ESTABLISHED"


def test_unknown_event():
    result = analyze(fixture([event("Security", 4624)]))
    assert result["unmatched_events"] == 1
    assert result["indicator_count"] == 0


def test_wrong_channel():
    result = analyze(fixture([event("Application", 4698)]))
    assert result["indicator_count"] == 0


def test_duplicate_event():
    row = event()
    result = analyze(fixture([row, copy.deepcopy(row)]))
    assert result["duplicate_events"] == 1
    assert result["indicator_count"] == 1


def test_conflicting_event():
    first = event()
    second = copy.deepcopy(first)
    second["data"] = {"changed": True}
    with pytest.raises(ValueError):
        analyze(fixture([first, second]))


def test_wrong_asset():
    row = event()
    row["computer"] = "OTHER-SERVER"
    with pytest.raises(ValueError):
        analyze(fixture([row]))


@pytest.mark.parametrize("value", [
    "2026-12-16T11:59:59Z",
    "2026-12-16T13:00:00Z",
    "2026-12-16T12:30:00",
    "invalid",
])
def test_invalid_time(value):
    row = event()
    row["timestamp"] = value
    with pytest.raises(ValueError):
        analyze(fixture([row]))


@pytest.mark.parametrize("field", ["event_id", "record_id"])
@pytest.mark.parametrize("value", [True, "4698", -1, None])
def test_invalid_numeric_fields(field, value):
    row = event()
    row[field] = value
    with pytest.raises(ValueError):
        analyze(fixture([row]))


def test_deterministic():
    record = fixture()
    assert analyze(record) == analyze(copy.deepcopy(record))


def test_digest_binding():
    record = fixture()
    before = analyze(record)
    record["events"][0]["data"] = {"changed": True}
    after = analyze(record)
    assert before["input_sha256"] != after["input_sha256"]
    assert (
        before["indicators"][0]["event_sha256"]
        != after["indicators"][0]["event_sha256"]
    )


def test_invalid_window():
    record = fixture()
    record["window_end"] = record["window_start"]
    with pytest.raises(ValueError):
        analyze(record)


def test_no_raw_event_data_in_output():
    record = fixture()
    record["events"][0]["data"] = {
        "example": "SYNTHETIC-SENSITIVE-VALUE"
    }
    assert "SYNTHETIC-SENSITIVE-VALUE" not in str(analyze(record))
