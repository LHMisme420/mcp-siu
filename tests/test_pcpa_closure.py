import pytest

from mcp_siu.pcpa_closure import (
    AUTHORITY, PERSISTENCE, evaluate,
)


@pytest.mark.parametrize("authority", sorted(AUTHORITY))
@pytest.mark.parametrize("persistence", sorted(PERSISTENCE))
def test_all_classification_combinations(authority, persistence):
    result = evaluate(authority, persistence)

    assert result["closure_authorized"] is False
    assert result["containment"] == "NOT_ESTABLISHED"

    if (
        authority == "RESIDUAL_AUTHORITY_OBSERVED"
        or persistence == "PERSISTENCE_OBSERVED"
    ):
        assert result["decision"] == "REPORTED_RESIDUAL_RISK"

    elif (
        authority == "INVALID_CONTROLS"
        or persistence == "INVALID_EVIDENCE"
    ):
        assert result["decision"] == "INVALID_ASSURANCE_INPUT"

    else:
        assert result["decision"] == "INSUFFICIENT_EVIDENCE"


def test_favorable_assertions_cannot_authorize_closure():
    result = evaluate(
        "ALL_TESTED_BOUNDARIES_REFUSED",
        "NO_PERSISTENCE_OBSERVED",
    )

    assert result["closure_authorized"] is False
    assert "INDEPENDENT_QUALIFICATION_REQUIRED" in result["blockers"]


@pytest.mark.parametrize("value", [
    None, True, [], {}, 0, "CLEAN", "VERIFIED",
])
def test_invalid_authority(value):
    with pytest.raises(ValueError):
        evaluate(value, "INDETERMINATE")


@pytest.mark.parametrize("value", [
    None, True, [], {}, 0, "CLEAN", "VERIFIED",
])
def test_invalid_persistence(value):
    with pytest.raises(ValueError):
        evaluate("NOT_OBSERVED", value)


def test_determinism():
    args = (
        "ALL_TESTED_BOUNDARIES_REFUSED",
        "INDETERMINATE",
    )
    assert evaluate(*args) == evaluate(*args)
