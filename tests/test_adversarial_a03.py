"""A03: Ambiguous prefixes must not establish actor relationships."""

import json
from mcp_siu.casefile import build


def rows(*items):
    return "\n".join(json.dumps(r) for r in items).encode()


def request(client, path="/.env"):
    return {
        "client": client,
        "ts": "2026-12-04T10:00:00Z",
        "method": "GET",
        "path": path,
        "headers": {},
    }


def test_ambiguous_prefix_excludes_requests():
    raw = rows(
        request("abcd123411111111"),
        request("abcd123422222222"),
    )
    cf = build(raw, b"", ["abcd1234"])

    assert cf["actor"]["request_count"] == 0
    assert cf["delivery_stages"]["bait_requested"] == []


def test_ambiguous_prefix_preserves_candidates():
    raw = rows(
        request("abcd123411111111"),
        request("abcd123422222222"),
    )
    cf = build(raw, b"", ["abcd1234"])

    candidates = cf["candidate_relationships"]
    assert candidates
    assert all(
        c["status"] == "CANDIDATE_NOT_ESTABLISHED"
        for c in candidates
    )


def test_unique_prefix_remains_accepted():
    raw = rows(request("abcd123411111111"))
    cf = build(raw, b"", ["abcd1234"])

    assert cf["actor"]["request_count"] == 1


def test_exact_full_identifier_remains_accepted():
    raw = rows(
        request("abcd123411111111"),
        request("abcd123422222222"),
    )
    cf = build(raw, b"", ["abcd123411111111"])

    assert cf["actor"]["request_count"] == 1
    assert cf["actor"]["observed_client_ids"] == [
        "abcd123411111111"
    ]


def hit(issued, returned):
    return {
        "ts": "2026-12-04T10:01:00Z",
        "surface": "test",
        "issued_client": issued,
        "hit_client": returned,
        "delay_s": 60,
        "valid": 1,
        "check_ok": 0,
    }


def test_ambiguous_canary_relationship_excluded():
    raw = rows(
        request("abcd123411111111"),
        request("abcd123422222222"),
    )
    hits = rows(hit("abcd1234", "abcd1234"))
    cf = build(raw, hits, ["abcd1234"])

    assert cf["delivery_stages"]["token_returned"] == []
    assert cf["decoy_activity"]["issued_to_actor_and_returned"] == []
    assert cf["verdict"] != "DECOY_RETURNED"


def test_unique_canary_relationship_preserved():
    raw = rows(request("abcd123411111111"))
    hits = rows(hit("abcd1234", "abcd1234"))
    cf = build(raw, hits, ["abcd1234"])

    assert cf["verdict"] == "DECOY_RETURNED"
    assert len(cf["delivery_stages"]["token_returned"]) == 1


def test_unrelated_ambiguity_does_not_create_candidates():
    raw = rows(
        request("abcd123411111111"),
        request("abcd123422222222"),
        request("deadbeef11111111"),
    )
    hits = rows(hit("abcd1234", "abcd1234"))
    cf = build(raw, hits, ["deadbeef11111111"])

    assert cf["actor"]["request_count"] == 1
    assert cf["candidate_relationships"] == []
    assert cf["delivery_stages"]["token_returned"] == []


def test_exact_identifier_excludes_ambiguous_canary():
    raw = rows(
        request("abcd123411111111"),
        request("abcd123422222222"),
    )
    hits = rows(hit("abcd1234", "abcd1234"))
    cf = build(raw, hits, ["abcd123411111111"])

    assert cf["actor"]["request_count"] == 1
    assert cf["delivery_stages"]["token_returned"] == []


def test_ambiguous_issuance_not_classified_as_foreign():
    raw = rows(
        request("abcd123411111111"),
        request("abcd123422222222"),
    )
    hits = rows(hit("abcd1234", "abcd123411111111"))
    cf = build(raw, hits, ["abcd123411111111"])

    finding = next(
        f for f in cf["findings"]
        if f["id"] == "C04_USED_DECOY_CREDENTIAL"
    )

    assert "ambiguous issuance identifiers" in finding["detail"]
    assert "nonmatching issuance identifiers" not in finding["detail"]


def test_nonmatching_issuance_does_not_infer_transfer():
    raw = rows(request("abcd123411111111"))
    hits = rows(hit("deadbeef", "abcd123411111111"))
    cf = build(raw, hits, ["abcd123411111111"])

    finding = next(
        f for f in cf["findings"]
        if f["id"] == "C04_USED_DECOY_CREDENTIAL"
    )

    detail = finding["detail"]
    assert "nonmatching issuance identifiers" in detail
    assert "transfer mechanism unknown" in detail
    assert "handoff" not in detail.lower()
    assert "resale" not in detail.lower()
    assert "different actor" not in detail.lower()
