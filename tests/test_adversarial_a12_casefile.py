"""A12: Malformed casefile evidence must be disclosed."""

import hashlib
import json
import pytest

from mcp_siu.casefile import build


def request():
    return {
        "ts": "2026-12-04T10:00:00Z",
        "client": "abcd1234",
        "method": "GET",
        "path": "/.env",
        "headers": {"user-agent": "test-agent"}
    }


@pytest.mark.parametrize("bad", [
    b'{"broken":',
    b'null',
    b'[]',
    b'123',
    b'\xff',
    b'{"client":"abcd1234","path":123}',
    b'{"client":"abcd1234","path":null}',
])
def test_malformed_request_evidence_disclosed(bad):
    raw = json.dumps(request()).encode() + b"\n" + bad
    original_hash = hashlib.sha256(raw).hexdigest()

    result = build(raw, b"", ["abcd1234"])

    assert result["evidence_coverage"]["complete"] is False
    assert result["evidence_coverage"]["excluded_records"] == 1
    assert result["evidence_coverage"]["exclusions"][0]["line"] == 2
    assert result["evidence_coverage"]["requests_sha256"] == original_hash
    assert result["verdict"] != "CLEAN"


def test_only_malformed_evidence_is_indeterminate():
    result = build(b'{"broken":', b"", ["abcd1234"])

    assert result["evidence_coverage"]["complete"] is False
    assert result["verdict"] == "INDETERMINATE"


def test_malformed_canary_evidence_disclosed():
    raw = json.dumps(request()).encode()

    result = build(raw, b'{"broken":', ["abcd1234"])

    assert result["evidence_coverage"]["complete"] is False
    assert result["evidence_coverage"]["excluded_records"] == 1
    assert result["evidence_coverage"]["exclusions"][0]["source"] == "canary"


def test_valid_evidence_coverage_complete():
    raw = json.dumps(request()).encode()

    result = build(raw, b"", ["abcd1234"])

    assert result["evidence_coverage"]["complete"] is True
    assert result["evidence_coverage"]["excluded_records"] == 0


def canary():
    return {
        "ts": "2026-12-04T10:01:00Z",
        "issued_client": "abcd1234",
        "hit_client": "abcd1234",
        "surface": "www-authenticate",
        "delay_s": 60,
        "valid": 1,
        "check_ok": 0,
    }


@pytest.mark.parametrize("flag", [
    "false", "0", "1", 2, -1, [], {}
])
def test_invalid_canary_flag_excluded(flag):
    hit = canary()
    hit["valid"] = flag
    result = build(b"", json.dumps(hit).encode(), ["abcd1234"])

    assert result["evidence_coverage"]["complete"] is False
    assert result["evidence_coverage"]["excluded_records"] == 1
    assert result["verdict"] == "INDETERMINATE"


@pytest.mark.parametrize("flag", ["1", 2, -1, [], {}])
def test_invalid_challenge_flag_excluded(flag):
    hit = canary()
    hit["check_ok"] = flag
    result = build(b"", json.dumps(hit).encode(), ["abcd1234"])

    assert result["evidence_coverage"]["complete"] is False
    assert result["verdict"] == "INDETERMINATE"


@pytest.mark.parametrize("ts", ["invalid", None, 123, []])
def test_invalid_canary_timestamp_excluded(ts):
    hit = canary()
    hit["ts"] = ts
    result = build(b"", json.dumps(hit).encode(), ["abcd1234"])

    assert result["evidence_coverage"]["complete"] is False
    assert result["verdict"] == "INDETERMINATE"


def test_valid_operator_flag_preserved():
    result = build(
        b"", json.dumps(canary()).encode(), ["abcd1234"]
    )
    assert result["evidence_coverage"]["complete"] is True
    assert result["verdict"] == "DECOY_RETURNED"


@pytest.mark.parametrize("ts", [
    "invalid-timestamp",
    None,
    123,
    [],
    "",
    "2026-12-04T10:00:00",
    "2026-99-99T10:00:00Z",
])
def test_invalid_request_timestamp_excluded(ts):
    row = request()
    row["ts"] = ts
    result = build(json.dumps(row).encode(), b"", ["abcd1234"])

    assert result["evidence_coverage"]["complete"] is False
    assert result["evidence_coverage"]["excluded_records"] == 1
    assert result["evidence_coverage"]["exclusions"][0]["reason"] == "INVALID_REQUEST_TIMESTAMP"
    assert result["verdict"] == "INDETERMINATE"
