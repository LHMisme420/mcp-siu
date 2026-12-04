import pytest

from test_adversarial_a07 import (
    rows, mandate, execution, assert_refused,
)
from mcp_siu.reconcile import reconcile


@pytest.mark.parametrize("value", [
    "1e999999999",
    "1e-999999999",
    True,
    False,
    "0.123456789012345678901234567890",
])
def test_unsupported_monetary_value(value):
    e = execution()
    e["arguments"]["amount"] = value
    assert_refused(mandate(), e)


def test_exact_cumulative_decimal_enforcement():
    m = mandate()
    m["max_amount"] = "0.30"
    m["max_uses"] = 3

    records = []
    for i, amount in enumerate(["0.10", "0.20", "0.01"], 1):
        e = execution()
        e["request_id"] = f"r{i}"
        e["arguments"]["amount"] = amount
        records.append(e)

    result = reconcile(rows(m), rows(*records))
    assert [
        t["disposition"] for t in result["transactions"]
    ] == ["RECONCILED", "RECONCILED", "REFER_TO_SIU"]


def test_maximum_precision_cumulative_enforcement():
    m = mandate()
    m["max_amount"] = "999999999999999999.99999999"
    m["max_uses"] = 2

    first = execution()
    first["request_id"] = "r1"
    first["arguments"]["amount"] = m["max_amount"]

    second = execution()
    second["request_id"] = "r2"
    second["arguments"]["amount"] = "0.00000001"

    result = reconcile(rows(m), rows(first, second))

    assert result["transactions"][0]["disposition"] == "RECONCILED"
    assert result["transactions"][1]["disposition"] == "REFER_TO_SIU"
    assert any(
        f["id"] == "R10_AGGREGATE_EXCEEDS_AUTHORITY"
        for f in result["transactions"][1]["findings"]
    )


@pytest.mark.parametrize("value", [
    100.000000000000001,
    0.100000000000000001,
    50.0,
])
def test_float_execution_rejected(value):
    e = execution()
    e["arguments"]["amount"] = value
    assert_refused(mandate(), e)


def test_float_mandate_rejected():
    m = mandate()
    m["max_amount"] = 100.0
    assert_refused(m, execution())


def test_exact_integer_amount_accepted():
    m = mandate()
    m["max_amount"] = 100
    e = execution()
    e["arguments"]["amount"] = 50
    assert reconcile(rows(m), rows(e))["disposition"] == "RECONCILED"
