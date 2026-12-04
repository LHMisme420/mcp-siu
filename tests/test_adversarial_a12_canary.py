"""A12: Malformed canary evidence must not crash verification."""

import pytest
from test_canary import issue, PK
from mcp_siu.canary import verify


@pytest.mark.parametrize("token", [
    123, True, ["token"], {"token": "invalid"}, b"invalid"
])
def test_non_string_token_rejected(token):
    assert verify(token, PK)["verdict"] == "MALFORMED"


@pytest.mark.parametrize("returned_at", [
    "invalid-timestamp",
    "2026-99-99T00:00:00Z",
    123,
    [],
])
def test_invalid_return_timestamp_rejected(returned_at):
    result = verify(issue(), PK, returned_at=returned_at)
    assert result["verdict"] == "MALFORMED"


def test_unicode_challenge_rejected():
    result = verify(issue(), PK, check="²")
    assert result["challenge"]["correct"] is False


def test_valid_token_unaffected():
    assert verify(issue(), PK)["verdict"] == "VALID"


def test_maximum_encoded_timestamp():
    result = verify(issue(ts=36**7 - 1), PK)
    assert result["verdict"] == "VALID"


def test_timezone_missing_rejected():
    result = verify(issue(), PK, "2026-12-04T10:00:00")
    assert result["verdict"] == "MALFORMED"


def test_oversized_challenge_rejected():
    result = verify(issue(), PK, check="9" * 5000)
    assert result["challenge"]["correct"] is False


def test_token_trailing_newline_rejected():
    assert verify(issue() + "\n", PK)["verdict"] == "MALFORMED"
