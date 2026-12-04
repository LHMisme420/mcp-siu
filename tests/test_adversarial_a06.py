"""A06: Investigative grouping must not establish identity."""

import json

from mcp_siu.casefile import build


def test_grouped_identifiers_do_not_establish_identity():
    raw = "\n".join(json.dumps({
        "client": client,
        "ts": "2026-12-04T10:00:00Z",
        "method": "GET",
        "path": "/.env",
        "headers": {},
    }) for client in [
        "abcd123411111111",
        "deadbeef22222222",
    ]).encode()

    cf = build(
        raw,
        b"",
        ["abcd123411111111", "deadbeef22222222"],
    )

    assert cf["actor"]["request_count"] == 2
    caveats = " ".join(cf["caveats"])
    assert "not established as one identity" in caveats
    assert "not proof of identity" in caveats
    assert "treated as one actor" not in caveats


def test_legacy_schema_fields_preserved():
    cf = build(b"", b"", ["abcd1234"])

    assert "actor" in cf
    assert "issued_to_actor_and_returned" in cf["decoy_activity"]
    assert "returned_by_actor" in cf["decoy_activity"]
