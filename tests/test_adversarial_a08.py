"""A08: Invalid monetary values must fail closed."""

import pytest

from test_adversarial_a07 import (
    rows, mandate, execution, assert_refused,
)
from mcp_siu.reconcile import reconcile


@pytest.mark.parametrize("value", [
    "-50.00",
    "NaN",
    "sNaN",
    "Infinity",
    "-Infinity",
])
def test_invalid_execution_amount_referred(value):
    e = execution()
    e["arguments"]["amount"] = value
    assert_refused(mandate(), e)


@pytest.mark.parametrize("value", [
    "-100.00",
    "NaN",
    "Infinity",
    "-Infinity",
])
def test_invalid_mandate_amount_referred(value):
    m = mandate()
    m["max_amount"] = value
    assert_refused(m, execution())


def test_negative_amount_cannot_reduce_cumulative_spending():
    m = mandate()
    m["max_uses"] = 3

    first = execution()
    first["request_id"] = "r1"
    first["arguments"]["amount"] = "80.00"

    second = execution()
    second["request_id"] = "r2"
    second["arguments"]["amount"] = "-60.00"

    third = execution()
    third["request_id"] = "r3"
    third["arguments"]["amount"] = "80.00"

    result = reconcile(
        rows(m),
        rows(first, second, third),
    )

    tx = {
        t["request_id"]: t
        for t in result["transactions"]
    }

    assert tx["r2"]["disposition"] == "REFER_TO_SIU"
    assert tx["r3"]["disposition"] == "REFER_TO_SIU"
    assert any(
        f["id"] == "R10_AGGREGATE_EXCEEDS_AUTHORITY"
        for f in tx["r3"]["findings"]
    )


def test_valid_decimal_amount_reconciles():
    e = execution()
    e["arguments"]["amount"] = "49.99"

    result = reconcile(rows(mandate()), rows(e))
    assert result["disposition"] == "RECONCILED"
