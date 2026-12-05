import json
import subprocess
import sys

import pytest

from mcp_siu.traffic import analyze


def encode(*records):
    return "\n".join(
        json.dumps(r) for r in records
    ).encode()


@pytest.mark.parametrize("record", [
    [],
    {},
    {"path": None},
    {"path": 123},
    {"path": []},
    {"path": "/mcp", "headers": []},
    {"path": "/mcp", "headers": "invalid"},
    {"path": "/mcp", "headers": {"origin": []}},
])
def test_malformed_traffic_record(record):
    result = analyze(encode(record))
    assert result["verdict"] == "INDETERMINATE"


def test_optimized_python_validation():
    result = subprocess.run(
        [
            sys.executable, "-O", "-c",
            "from mcp_siu.traffic import analyze; "
            "import json; "
            "print(json.dumps(analyze(b'{}')))"
        ],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0
    assert json.loads(result.stdout)["verdict"] == "INDETERMINATE"


def test_partial_traffic_coverage():
    result = analyze(encode(
        {
            "client": "a",
            "method": "POST",
            "path": "/mcp",
            "body": '{"method":"initialize"}',
            "headers": {"origin": "https://example.invalid"},
        },
        {
            "client": "b",
            "method": "POST",
            "path": "/mcp",
            "headers": {},
        },
    ))

    coverage = result["coverage"]
    assert coverage["complete"] is False
    assert "request_bodies" in coverage["partial"]
    assert "origin_header" in coverage["partial"]


def test_missing_traffic_coverage():
    result = analyze(encode({
        "method": "POST",
        "path": "/mcp",
        "headers": {},
    }))

    coverage = result["coverage"]
    assert coverage["complete"] is False
    assert "request_bodies" in coverage["absent"]
    assert "origin_header" in coverage["absent"]


def test_complete_traffic_coverage():
    result = analyze(encode({
        "method": "POST",
        "path": "/mcp",
        "body": '{"method":"initialize"}',
        "headers": {"origin": "https://example.invalid"},
    }))

    assert result["coverage"]["complete"] is True
