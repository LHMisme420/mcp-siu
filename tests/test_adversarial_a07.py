"""A07: Malformed authority must fail closed."""

import json
import pytest

from mcp_siu.reconcile import reconcile


def rows(*records):
    return "\n".join(json.dumps(r) for r in records).encode()


def mandate():
    return {
        "mandate_id": "m1",
        "principal": "test-principal",
        "agent": "agent-1",
        "tool": "pay",
        "payee": "vendor-1",
        "currency": "USD",
        "max_amount": "100.00",
        "not_before": "2026-12-04T09:00:00Z",
        "not_after": "2026-12-04T11:00:00Z",
        "max_uses": 1,
        "approval": {"ref": "test-approval"},
    }


def execution():
    return {
        "request_id": "r1",
        "ts": "2026-12-04T10:00:00Z",
        "agent": "agent-1",
        "tool": "pay",
        "arguments": {
            "mandate_id": "m1",
            "amount": "50.00",
            "currency": "USD",
            "payee": "vendor-1",
        },
    }


def assert_refused(m, e):
    result = reconcile(rows(m), rows(e))
    assert result["disposition"] == "REFER_TO_SIU"
    assert any(
        f["kind"] == "HARD"
        for f in result["transactions"][0]["findings"]
    )


def test_valid_mandate_reconciles():
    result = reconcile(rows(mandate()), rows(execution()))
    assert result["disposition"] == "RECONCILED"


@pytest.mark.parametrize("field,value", [
    ("max_amount", "invalid"),
    ("not_before", "invalid"),
    ("not_after", "invalid"),
    ("max_uses", "invalid"),
    ("max_uses", 1.5),
    ("max_uses", True),
    ("max_uses", None),
])
def test_invalid_mandate_referred(field, value):
    m = mandate()
    m[field] = value
    assert_refused(m, execution())


@pytest.mark.parametrize("value", ["invalid", None, ""])
def test_invalid_execution_timestamp_referred(value):
    e = execution()
    e["ts"] = value
    assert_refused(mandate(), e)


def test_inverted_authorization_window_referred():
    m = mandate()
    m["not_before"] = "2026-12-04T12:00:00Z"
    m["not_after"] = "2026-12-04T08:00:00Z"
    assert_refused(m, execution())
