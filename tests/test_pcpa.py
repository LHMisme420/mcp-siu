import copy
import json
import subprocess
import sys

import pytest

from mcp_siu.pcpa import DOMAINS, SCHEMA, assess


def fixture():
    return {
        "schema": SCHEMA,
        "asset": "synthetic-iis-lab",
        "observations": [
            {
                "domain": domain,
                "status": "NOT_OBSERVED",
                "evidence_refs": ["synthetic:" + domain],
            }
            for domain in DOMAINS
        ],
    }


def test_complete_negative():
    result = assess(fixture())
    assert result["verdict"] == "NO_PERSISTENCE_OBSERVED"
    assert result["domains_qualified"] == len(DOMAINS)
    assert result["evidence_authenticity"] == "NOT_VERIFIED"


@pytest.mark.parametrize("domain", DOMAINS)
def test_persistence(domain):
    record = fixture()
    for row in record["observations"]:
        if row["domain"] == domain:
            row["status"] = "OBSERVED"
    result = assess(record)
    assert result["verdict"] == "PERSISTENCE_OBSERVED"
    assert result["findings"] == [domain]


@pytest.mark.parametrize("status", [
    "NOT_ASSESSED", "INCONCLUSIVE"
])
def test_incomplete(status):
    record = fixture()
    record["observations"][0]["status"] = status
    assert assess(record)["verdict"] == "INDETERMINATE"


def test_missing_domain():
    record = fixture()
    record["observations"].pop()
    assert assess(record)["verdict"] == "INDETERMINATE"


def test_empty_observations():
    record = fixture()
    record["observations"] = []
    assert assess(record)["verdict"] == "INDETERMINATE"


def test_positive_overrides_incomplete():
    record = fixture()
    record["observations"][0]["status"] = "OBSERVED"
    record["observations"].pop()
    assert assess(record)["verdict"] == "PERSISTENCE_OBSERVED"


def test_duplicate_domain():
    record = fixture()
    record["observations"].append(
        copy.deepcopy(record["observations"][0])
    )
    with pytest.raises(ValueError):
        assess(record)


@pytest.mark.parametrize("status", [
    "OBSERVED", "NOT_OBSERVED"
])
def test_missing_evidence(status):
    record = fixture()
    record["observations"][0]["status"] = status
    record["observations"][0]["evidence_refs"] = []
    with pytest.raises(ValueError):
        assess(record)


def test_determinism():
    record = fixture()
    assert assess(record) == assess(copy.deepcopy(record))


@pytest.mark.parametrize("status,expected", [
    ("NOT_OBSERVED", 20),
    ("OBSERVED", 20),
    ("INCONCLUSIVE", 20),
    ("INVALID", 30),
])
def test_cli(tmp_path, status, expected):
    record = fixture()
    record["observations"][0]["status"] = status
    path = tmp_path / "evidence.json"
    path.write_text(json.dumps(record))
    run = subprocess.run(
        [sys.executable, "-m", "mcp_siu.pcpa", str(path)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert run.returncode == expected
    assert "verdict" in json.loads(run.stdout)


def test_duplicate_json_keys(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"schema":1,"schema":2}')
    run = subprocess.run(
        [sys.executable, "-m", "mcp_siu.pcaa"
         .replace("pcaa", "pcpa"), str(path)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert run.returncode == 30


@pytest.mark.parametrize("field", ["domain", "status"])
@pytest.mark.parametrize("value", [None, [], {}, True, 42])
def test_invalid_field_types(field, value):
    record = fixture()
    record["observations"][0][field] = value
    with pytest.raises(ValueError):
        assess(record)


@pytest.mark.parametrize("status,submitted", [
    ("NOT_OBSERVED", "NO_PERSISTENCE_OBSERVED"),
    ("OBSERVED", "PERSISTENCE_OBSERVED"),
])
def test_unverified_assertions_cannot_pass_gate(
    tmp_path, status, submitted
):
    record = fixture()
    record["observations"][0]["status"] = status
    path = tmp_path / "assertion.json"
    path.write_text(json.dumps(record))

    run = subprocess.run(
        [sys.executable, "-m", "mcp_siu.pcpa", str(path)],
        capture_output=True,
        text=True,
        timeout=10,
    )

    result = json.loads(run.stdout)

    assert run.returncode == 20
    assert result["verdict"] == "INDETERMINATE"
    assert result["submitted_verdict"] == submitted
    assert result["containment"] == "NOT_ESTABLISHED"
