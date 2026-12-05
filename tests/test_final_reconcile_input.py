import json
import pytest

from mcp_siu.reconcile import reconcile


@pytest.mark.parametrize("mandates,executions", [
    (b'{broken', b''),
    (b'[]', b''),
    (b'{}', b''),
    (b'{"mandate_id":[]}', b''),
    (b'{"mandate_id":null}', b''),
    (b'{"mandate_id":""}', b''),
    (b'\xff', b''),
    (b'', b'{broken'),
    (b'', b'[]'),
    (b'', b'{"arguments":[]}'),
    (b'', b'{"arguments":"invalid"}'),
    (b'', b'{"arguments":{"mandate_id":[]}}'),
    (b'', b'{"signature":"invalid"}'),
])
def test_malformed_reconciliation_evidence(mandates, executions):
    result = reconcile(mandates, executions, keys={})
    assert result["disposition"] in (
        "INDETERMINATE", "REFER_TO_SIU"
    )
    assert result["evidence_coverage"]["complete"] is False
    assert result["evidence_coverage"]["excluded_records"] >= 1


def test_malformed_evidence_preserves_input_hashes():
    import hashlib

    mandates = b'{broken'
    executions = b'[]'
    result = reconcile(mandates, executions)

    assert result["mandates_sha256"] == hashlib.sha256(
        mandates
    ).hexdigest()
    assert result["executions_sha256"] == hashlib.sha256(
        executions
    ).hexdigest()
    assert result["disposition"] == "INDETERMINATE"
    assert result["evidence_coverage"]["excluded_records"] == 2


def valid_mandate():
    return {
        "mandate_id": "m1",
        "principal": "organization",
        "agent": "agent1",
        "tool": "pay",
        "payee": "recipient",
        "currency": "USD",
        "max_amount": "500.00",
        "max_uses": 1,
        "not_before": "2026-12-04T00:00:00Z",
        "not_after": "2026-12-05T00:00:00Z",
        "approval": {"ref": "approval-1"},
    }


def valid_execution(amount="100.00"):
    return {
        "request_id": "r1",
        "ts": "2026-12-04T12:00:00Z",
        "agent": "agent1",
        "tool": "pay",
        "arguments": {
            "mandate_id": "m1",
            "payee": "recipient",
            "currency": "USD",
            "amount": amount,
        },
    }


def test_mixed_evidence_withholds_favorable_disposition():
    mandates = json.dumps(valid_mandate()).encode()
    executions = json.dumps(valid_execution()).encode()
    executions += b'\n{broken\n'

    result = reconcile(mandates, executions)

    assert result["disposition"] == "INDETERMINATE"
    coverage = result["evidence_coverage"]
    assert coverage["complete"] is False
    assert coverage["accepted_executions"] == 1
    assert coverage["excluded_records"] == 1
    assert coverage["exclusions"][0]["line"] == 2


def test_mixed_evidence_preserves_adverse_findings():
    mandates = json.dumps(valid_mandate()).encode()
    executions = json.dumps(
        valid_execution("600.00")
    ).encode() + b'\n{broken\n'

    result = reconcile(mandates, executions)

    assert result["disposition"] == "REFER_TO_SIU"
    assert result["evidence_coverage"]["complete"] is False
    assert any(
        f["id"] == "R07_AMOUNT_EXCEEDS_AUTHORITY"
        for f in result["transactions"][0]["findings"]
    )


def test_malformed_evidence_cli_exit(tmp_path):
    import subprocess
    import sys

    mandates = tmp_path / "mandates.jsonl"
    executions = tmp_path / "executions.jsonl"
    mandates.write_bytes(b'{broken')
    executions.write_bytes(b'[]')

    result = subprocess.run(
        [
            sys.executable, "-m", "mcp_siu.reconcile",
            str(mandates), str(executions),
        ],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 30
    report = json.loads(result.stdout)
    assert report["disposition"] == "INDETERMINATE"
    assert report["evidence_coverage"]["excluded_records"] == 2
    assert "Traceback" not in result.stderr
