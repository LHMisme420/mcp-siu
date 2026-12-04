"""A09: Duplicate mandates must not silently replace authority."""

import copy
import pytest

from test_adversarial_a07 import rows, mandate, execution
from mcp_siu.reconcile import reconcile


@pytest.mark.parametrize("reverse", [False, True])
def test_conflicting_duplicate_mandates_referred(reverse):
    first = mandate()
    second = copy.deepcopy(first)
    second["max_amount"] = "200.00"

    records = [first, second]
    if reverse:
        records.reverse()

    result = reconcile(rows(*records), rows(execution()))

    assert result["disposition"] == "REFER_TO_SIU"
    assert any(
        f["kind"] == "HARD"
        for f in result["transactions"][0]["findings"]
    )


def test_identical_duplicate_mandates_disclosed():
    m = mandate()
    result = reconcile(rows(m, copy.deepcopy(m)), rows(execution()))

    assert result["disposition"] == "REVIEW"
    assert any(
        f["id"] == "R24_DUPLICATE_MANDATE_IDENTICAL"
        for f in result["transactions"][0]["findings"]
    )


def test_unique_mandate_reconciles():
    result = reconcile(rows(mandate()), rows(execution()))
    assert result["disposition"] == "RECONCILED"


def test_unreferenced_conflicting_mandates_disclosed():
    first = mandate()
    second = copy.deepcopy(first)
    second["max_amount"] = "200.00"

    result = reconcile(rows(first, second), b"")

    assert result["mandate_duplicates"]["conflicting"] == ["m1"]
    assert result["disposition"] == "INDETERMINATE"


def test_mixed_duplicates_conflict_takes_precedence():
    first = mandate()
    second = copy.deepcopy(first)
    second["max_amount"] = "200.00"

    result = reconcile(
        rows(first, copy.deepcopy(first), second),
        rows(execution()),
    )

    assert result["mandate_duplicates"]["conflicting"] == ["m1"]
    assert result["mandate_duplicates"]["identical"] == []
    assert result["disposition"] == "REFER_TO_SIU"


def test_unreferenced_identical_duplicates_disclosed():
    m = mandate()
    result = reconcile(rows(m, copy.deepcopy(m)), b"")

    assert result["mandate_duplicates"]["identical"] == ["m1"]
    assert result["mandate_duplicates"]["conflicting"] == []


from test_reconcile import (
    SM, MAND, APPROVER, sign, chain, ex, run, ids
)


@pytest.mark.parametrize("reverse", [False, True])
def test_signed_conflicting_mandates_rejected(reverse):
    other = sign(
        dict(MAND, max_amount="200.00", approval=None),
        APPROVER, "adjuster-1"
    )
    records = [SM, other]
    if reverse:
        records.reverse()

    result = run(records, chain(ex()))

    assert result["disposition"] == "REFER_TO_SIU"
    assert "R23_CONFLICTING_DUPLICATE_MANDATE" in ids(result)
    assert result["authentication"]["mandates_verified"] == 0
    assert result["transactions"][0]["authorized"] is None


def test_signed_identical_duplicates_review():
    result = run([SM, copy.deepcopy(SM)], chain(ex()))

    assert result["disposition"] == "REVIEW"
    assert "R24_DUPLICATE_MANDATE_IDENTICAL" in ids(result)
    assert result["authentication"]["mandates_verified"] == 1


def test_unique_signed_mandate_unaffected():
    result = run([SM], chain(ex()))

    assert result["disposition"] == "RECONCILED"
    assert result["authentication"]["mandates_verified"] == 1
    assert result["authentication"]["chain"] == "INTACT"
