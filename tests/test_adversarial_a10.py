"""A10: Distinguish submission order from logical chain integrity."""

from test_reconcile import (
    MAND, APPROVER, sign, chain, ex, run, ids
)


def signed_fixture():
    m = sign(
        dict(MAND, max_uses=3, max_amount="300.00", approval=None),
        APPROVER, "adjuster-1"
    )
    receipts = chain(
        ex(request_id="a"),
        ex(request_id="b"),
        ex(request_id="c"),
        mandate=m
    )
    return m, receipts


def test_ordered_receipts():
    m, rc = signed_fixture()
    result = run([m], rc)
    assert result["authentication"]["chain"] == "INTACT"
    assert result["authentication"]["submission_order"] == "ORDERED"
    assert result["disposition"] == "RECONCILED"


def test_reordered_receipts_disclosed():
    m, rc = signed_fixture()
    result = run([m], [rc[2], rc[0], rc[1]])
    assert result["authentication"]["chain"] == "INTACT"
    assert result["authentication"]["submission_order"] == "REORDERED"
    assert result["disposition"] == "REVIEW"


def test_deleted_receipt_remains_hard_failure():
    m, rc = signed_fixture()
    result = run([m], [rc[0], rc[2]])
    assert result["authentication"]["chain"] == "BROKEN"
    assert result["disposition"] == "REFER_TO_SIU"


def test_duplicate_receipt_remains_hard_failure():
    m, rc = signed_fixture()
    result = run([m], [rc[0], rc[1], rc[1], rc[2]])
    assert result["authentication"]["chain"] == "BROKEN"
    assert result["disposition"] == "REFER_TO_SIU"


def test_duplicate_sequence_disclosed():
    m, rc = signed_fixture()
    result = run([m], [rc[0], rc[1], rc[1], rc[2]])
    assert result["authentication"]["submission_order"] == "DUPLICATE_SEQUENCE"
    assert result["authentication"]["chain"] == "BROKEN"
    assert result["disposition"] == "REFER_TO_SIU"


def test_empty_submission_disclosed():
    m, _ = signed_fixture()
    result = run([m], [])
    assert result["authentication"]["submission_order"] == "NO_RECEIPTS"
    assert result["disposition"] == "INDETERMINATE"


def test_invalid_sequence_referred():
    m, rc = signed_fixture()
    rc[0]["seq"] = True
    result = run([m], rc)
    assert result["authentication"]["submission_order"] == "INDETERMINATE"
    assert result["disposition"] == "REFER_TO_SIU"


def test_reordered_submission_finding():
    m, rc = signed_fixture()
    result = run([m], list(reversed(rc)))
    assert result["authentication"]["chain"] == "INTACT"
    assert "R25_RECEIPT_SUBMISSION_REORDERED" in ids(result)
    assert result["disposition"] == "REVIEW"
