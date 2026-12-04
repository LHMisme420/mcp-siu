"""A11: Sensitive data must not leak through ingestion."""

import json
from mcp_siu.ingest import convert


def test_cloudflare_sensitive_headers_redacted():
    line = json.dumps({
        "ClientIP": "192.0.2.10",
        "ClientRequestMethod": "GET",
        "ClientRequestURI": "/mcp",
        "EdgeStartTimestamp": "2026-12-04T10:00:00Z",
        "EdgeResponseStatus": 200,
        "RequestHeaders": {
            "Authorization": "Bearer synthetic-secret-001",
            "Cookie": "session=synthetic-secret-002",
            "X-API-Key": "synthetic-secret-003",
            "Origin": "https://example.com"
        }
    })

    records, skipped = convert([line], "cloudflare", salt="test")
    assert len(records) == 1 and not skipped

    output = json.dumps(records)
    for secret in (
        "synthetic-secret-001",
        "synthetic-secret-002",
        "synthetic-secret-003",
    ):
        assert secret not in output

    assert records[0]["headers"].get("authorization")
    assert records[0]["headers"]["origin"] == "https://example.com"


def test_nginx_query_and_referrer_redacted():
    line = (
        '192.0.2.1 - - [04/Dec/2026:10:00:00 +0000] '
        '"GET /mcp?token=synthetic-secret-004 HTTP/1.1" '
        '200 1 "https://example.com/?key=synthetic-secret-005" '
        '"test-agent"\n'
    )

    records, skipped = convert([line], "nginx", salt="test")
    assert len(records) == 1 and not skipped

    output = json.dumps(records)
    assert "synthetic-secret-004" not in output
    assert "synthetic-secret-005" not in output
    assert records[0]["path"].startswith("/mcp")
    assert records[0]["headers"]["user-agent"] == "test-agent"


import pytest
from mcp_siu.ingest import _read_salt_file


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_private_salt_file_accepted(tmp_path, mode):
    p = tmp_path / "salt"
    p.write_text("synthetic-test-salt\n")
    p.chmod(mode)
    assert _read_salt_file(p) == "synthetic-test-salt"


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o666])
def test_exposed_salt_file_rejected(tmp_path, mode):
    p = tmp_path / "salt"
    p.write_text("synthetic-test-salt")
    p.chmod(mode)
    with pytest.raises(ValueError):
        _read_salt_file(p)


def test_salt_symlink_rejected(tmp_path):
    p = tmp_path / "salt"
    p.write_text("synthetic-test-salt")
    p.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(p)
    with pytest.raises(OSError):
        _read_salt_file(link)


@pytest.mark.parametrize("content", ["", "   \n", "x" * 4097])
def test_invalid_salt_content_rejected(tmp_path, content):
    p = tmp_path / "salt"
    p.write_text(content)
    p.chmod(0o600)
    with pytest.raises(ValueError):
        _read_salt_file(p)


def test_salt_directory_rejected(tmp_path):
    with pytest.raises(ValueError):
        _read_salt_file(tmp_path)


def test_salt_file_cli(tmp_path):
    import subprocess
    import sys

    p = tmp_path / "salt"
    p.write_text("synthetic-test-salt")
    p.chmod(0o600)

    line = (
        '192.0.2.1 - - [04/Dec/2026:10:00:00 +0000] '
        '"GET /mcp HTTP/1.1" 200 1 "-" "test-agent"\n'
    )

    result = subprocess.run(
        [sys.executable, "-m", "mcp_siu.ingest", "-",
         "--format", "nginx", "--salt-file", str(p)],
        input=line, capture_output=True, text=True
    )

    assert result.returncode == 0
    assert "synthetic-test-salt" not in result.stdout
    assert "synthetic-test-salt" not in result.stderr

    expected, _ = convert(
        [line], "nginx", salt="synthetic-test-salt"
    )
    assert json.loads(result.stdout) == expected[0]


from mcp_siu.ingest import _sanitize_record


def test_header_allowlist_and_case_normalization():
    rec = _sanitize_record({
        "path": "/mcp?secret=hidden",
        "headers": {
            "AUTHORIZATION": "Bearer hidden",
            "Proxy-Authorization": "hidden",
            "Set-Cookie": "hidden",
            "X-Custom-Secret": "hidden",
            "User-Agent": "test-agent",
            "Origin": "https://example.com"
        }
    })
    assert rec["headers"] == {
        "authorization": "[REDACTED]",
        "user-agent": "test-agent",
        "origin": "https://example.com"
    }
    assert "hidden" not in json.dumps(rec)


@pytest.mark.parametrize("origin", [
    "https://user:secret@example.com",
    "https://example.com/?token=secret",
    "https://example.com/secret",
    "https://example.com#secret",
])
def test_invalid_origin_redacted(origin):
    rec = _sanitize_record({
        "path": "/mcp",
        "headers": {"origin": origin}
    })
    assert rec["headers"]["origin"] == "[INVALID_ORIGIN]"
    assert "secret" not in json.dumps(rec)


def test_empty_authorization_not_treated_as_present():
    rec = _sanitize_record({
        "path": "/mcp",
        "headers": {"Authorization": ""}
    })
    assert "authorization" not in rec["headers"]
