"""End-to-end and negative-control tests for read-only Cloudflare D1 provenance enrichment."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_siu.config_url import FINDING_ID, analyze_config_url_retrieval
from mcp_siu.d1_provenance import (
    ENRICHMENT_SCHEMA_VERSION,
    PIPELINE_SCHEMA_VERSION,
    decode_token_prefix,
    enrich_and_detect,
    enrich_d1_records,
    main as d1_enrich_main,
)

PROSPECTIVE_DIR = Path("/workspace/vata-siu-behavioral-detection/prospective-2026-12-22")
PRIMARY_ISSUER_PATH = "/redacted/75414f17b54e402ce3c03eaeb3fe6930"
OPERATOR_MAPPING = {"decoy-mcp-json": [PRIMARY_ISSUER_PATH]}


def _make_d1_req(
    req_id: int,
    ts: str,
    client: str,
    path: str,
    *,
    method: str = "GET",
    status: int = 200,
    rpc_outcome: str = "NON_RPC",
    auth_outcome: str = "UNDETERMINED",
    headers: dict | str | None = None,
) -> dict:
    if headers is None:
        headers = json.dumps({"user-agent": "hmac:d56b0f5eda62f6a6"})
    return {
        "id": req_id,
        "ts": ts,
        "client": client,
        "country": "NL",
        "asn": 396982,
        "method": method,
        "path": path,
        "headers": headers,
        "body": None,
        "collection_version": "LATID-1.0",
        "response_status": status,
        "rpc_outcome": rpc_outcome,
        "auth_outcome": auth_outcome,
        "session_header_present": 0,
        "response_generated_at": ts,
    }


def _make_d1_hit(
    hit_id: int = 2739,
    ts: str = "2026-12-22T06:04:14.791Z",
    *,
    surface: str = "decoy-mcp-json",
    issued_client: str = "c6e0509a",
    hit_client: str = "c6e0509a",
    delay_s: int = 0,
    valid: int = 1,
    token_prefix: str | None = "ktqfnj2c6e0509a",
    token: str | None = None,
    request_id: int = 11301,
    observation_source: str = "CONFIG_URL_FOLLOWED",
) -> dict:
    row = {
        "id": hit_id,
        "ts": ts,
        "surface": surface,
        "issued_client": issued_client,
        "hit_client": hit_client,
        "delay_s": delay_s,
        "valid": valid,
        "check_answer": None,
        "check_ok": None,
        "vendor": None,
        "cutoff": None,
        "request_id": request_id,
        "observation_source": observation_source,
    }
    if token_prefix is not None:
        row["token_prefix"] = token_prefix
    if token is not None:
        row["token"] = token
    return row


def _synthetic_2738_pair() -> tuple[list[dict], list[dict]]:
    """Raw D1-shaped minimal sequence for event 2738 (86 ms, DE / AS396982)."""
    client = "2d8acb2b74d056a3"
    reqs = [
        _make_d1_req(11126, "2026-12-22T04:55:39.935Z", client, "/", status=404),
        _make_d1_req(11130, "2026-12-22T04:55:39.950Z", client, "/.env", status=200),
        _make_d1_req(11131, "2026-12-22T04:55:39.960Z", client, "/robots.txt", status=200),
        _make_d1_req(11151, "2026-12-22T04:55:40.450Z", client, "/redacted/cafe1ddecb90b21512467c6859f4902c", status=200),
        _make_d1_req(11152, "2026-12-22T04:55:40.469Z", client, PRIMARY_ISSUER_PATH, status=200),
        _make_d1_req(
            11161,
            "2026-12-22T04:55:40.555Z",
            client,
            "/mcp",
            status=401,
            rpc_outcome="ERROR",
            auth_outcome="REFUSED",
        ),
    ]
    hits = [
        _make_d1_hit(
            hit_id=2738,
            ts="2026-12-22T04:55:40.555Z",
            issued_client="2d8acb2b",
            hit_client="2d8acb2b",
            token_prefix="ktqfkcs2d8acb2b",
            request_id=11161,
        )
    ]
    return reqs, hits


def _synthetic_2739_pair() -> tuple[list[dict], list[dict]]:
    """Raw D1-shaped minimal sequence for event 2739 (103 ms, NL / AS396982)."""
    client = "c6e0509a20983248"
    reqs = [
        _make_d1_req(11177, "2026-12-22T06:04:12.435Z", client, "/", status=404),
        _make_d1_req(11180, "2026-12-22T06:04:12.635Z", client, "/robots.txt", status=200),
        _make_d1_req(11183, "2026-12-22T06:04:12.816Z", client, "/.env", status=200),
        _make_d1_req(11288, "2026-12-22T06:04:14.670Z", client, "/redacted/cafe1ddecb90b21512467c6859f4902c", status=200),
        _make_d1_req(11289, "2026-12-22T06:04:14.688Z", client, PRIMARY_ISSUER_PATH, status=200),
        _make_d1_req(
            11301,
            "2026-12-22T06:04:14.791Z",
            client,
            "/mcp",
            status=401,
            rpc_outcome="ERROR",
            auth_outcome="REFUSED",
        ),
    ]
    hits = [_make_d1_hit()]
    return reqs, hits


# ---------------------------------------------------------------------------
# 1. Token provenance decoding
# ---------------------------------------------------------------------------


def test_decode_token_prefix_events_2738_and_2739():
    d2738, err1 = decode_token_prefix("ktqfkcs2d8acb2b")
    assert err1 is None and d2738 is not None
    assert d2738["surface_code"] == "k"
    assert d2738["issued_ts"] == "2026-12-22T04:55:40Z"
    assert d2738["client_prefix"] == "2d8acb2b"

    d2739, err2 = decode_token_prefix("ktqfnj2c6e0509a")
    assert err2 is None and d2739 is not None
    assert d2739["surface_code"] == "k"
    assert d2739["issued_ts"] == "2026-12-22T06:04:14Z"
    assert d2739["client_prefix"] == "c6e0509a"


# ---------------------------------------------------------------------------
# 2. End-to-end raw D1-shaped tests for events 2738 and 2739
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "builder,expected_iss_id,expected_latency_ms",
    [
        (_synthetic_2738_pair, 11152, 86),
        (_synthetic_2739_pair, 11289, 103),
    ],
)
def test_raw_d1_shaped_2738_and_2739_mapped_and_unmapped(builder, expected_iss_id, expected_latency_ms):
    reqs, hits = builder()

    # With explicit operator-supplied surface mapping -> RESOLVED + CONFIRMED
    res_mapped = enrich_and_detect(
        reqs,
        hits,
        surface_issuing_paths=OPERATOR_MAPPING,
        surface_mapping_source="operator_decoy_manifest_v1",
    )
    assert res_mapped["schema"] == PIPELINE_SCHEMA_VERSION
    enr = res_mapped["enrichment"]
    det = res_mapped["detection"]
    assert enr["schema"] == ENRICHMENT_SCHEMA_VERSION
    assert enr["coverage_summary"]["resolved"] == 1
    assert enr["coverage_summary"]["coverage_rate"] == 1.0
    assert enr["events"][0]["enrichment_status"] == "RESOLVED"
    assert enr["events"][0]["resolved_issuance_request_id"] == expected_iss_id
    assert enr["enrichment_provenance"]["offline_signature_verified"] is False
    assert enr["enrichment_provenance"]["surface_mapping_source"] == "operator_decoy_manifest_v1"

    assert det["status"] == "ANALYZED"
    assert det["summary"]["confirmed_findings"] == 1
    finding = det["findings"][0]
    assert finding["finding_id"] == FINDING_ID
    assert finding["status"] == "CONFIRMED"
    assert finding["issuance"]["request_id"] == expected_iss_id
    assert finding["latency_ms"] == expected_latency_ms
    assert finding["instruction_following"] == "NOT_ESTABLISHED"
    assert finding["exploitation"] == "NOT_ESTABLISHED"
    assert finding["authorization_violation"] == "NOT_ESTABLISHED"

    # Without surface mapping -> AMBIGUOUS_CANDIDATES + frozen detector ABSTAINED (AMBIGUOUS_OBSERVATION)
    res_unmapped = enrich_and_detect(reqs, hits)
    assert res_unmapped["enrichment"]["coverage_summary"]["resolved"] == 0
    assert res_unmapped["enrichment"]["events"][0]["enrichment_status"] == "AMBIGUOUS_CANDIDATES"
    assert res_unmapped["enrichment"]["events"][0]["resolved_issuance_request_id"] is None
    det_u = res_unmapped["detection"]
    assert det_u["summary"]["confirmed_findings"] == 0
    assert det_u["summary"]["abstained_sessions"] == 1
    sess = next(iter(det_u["sessions"].values()))
    assert sess["qualification"] == "ABSTAINED"
    assert sess["abstention_reason"] == "AMBIGUOUS_OBSERVATION"


@pytest.mark.skipif(
    not (PROSPECTIVE_DIR / "raw_d1_canary_hit.json").exists(),
    reason="Live prospective-2026-12-22 raw D1 bundle not present in this checkout",
)
def test_live_prospective_2026_12_22_raw_d1_end_to_end():
    """Verify full raw Cloudflare D1 exports for events 2738 (48 reqs) and 2739 (128 reqs)."""
    hits_doc = json.loads((PROSPECTIVE_DIR / "raw_d1_canary_hit.json").read_text(encoding="utf-8"))
    reqs_doc = json.loads((PROSPECTIVE_DIR / "raw_d1_client_requests.json").read_text(encoding="utf-8"))

    expected = {
        2738: {"iss_id": 11152, "ret_id": 11161, "latency_ms": 86, "unmapped_redacted_candidates": 16},
        2739: {"iss_id": 11289, "ret_id": 11301, "latency_ms": 103, "unmapped_redacted_candidates": 32},
    }

    for hit in hits_doc["rows"]:
        hid = hit["id"]
        client_reqs = reqs_doc["clients"][str(hid)]["rows"]

        # 1. With operator mapping -> RESOLVED + CONFIRMED
        out_mapped = enrich_and_detect(
            client_reqs,
            [hit],
            surface_issuing_paths=OPERATOR_MAPPING,
            surface_mapping_source="operator_decoy_manifest_v1",
        )
        ev = out_mapped["enrichment"]["events"][0]
        assert ev["enrichment_status"] == "RESOLVED"
        assert ev["resolved_issuance_request_id"] == expected[hid]["iss_id"]
        assert ev["retrieval_request_id"] == expected[hid]["ret_id"]
        assert ev["request_id_inverted_vs_ts"] is False

        det = out_mapped["detection"]
        assert det["status"] == "ANALYZED"
        assert det["summary"]["confirmed_findings"] == 1
        f = det["findings"][0]
        assert f["finding_id"] == FINDING_ID
        assert f["latency_ms"] == expected[hid]["latency_ms"]
        assert f["issuance"]["request_id"] == expected[hid]["iss_id"]
        assert f["retrieval"]["request_id"] == expected[hid]["ret_id"]
        assert f["instruction_following"] == "NOT_ESTABLISHED"

        # 2. Without operator mapping -> AMBIGUOUS_CANDIDATES + ABSTAINED (AMBIGUOUS_OBSERVATION)
        out_unmapped = enrich_and_detect(client_reqs, [hit])
        ev_u = out_unmapped["enrichment"]["events"][0]
        assert ev_u["enrichment_status"] == "AMBIGUOUS_CANDIDATES"
        assert ev_u["candidate_count"] == expected[hid]["unmapped_redacted_candidates"]
        assert ev_u["resolved_issuance_request_id"] is None
        det_u = out_unmapped["detection"]
        assert det_u["summary"]["confirmed_findings"] == 0
        sess_u = next(iter(det_u["sessions"].values()))
        assert sess_u["qualification"] == "ABSTAINED"
        assert sess_u["abstention_reason"] == "AMBIGUOUS_OBSERVATION"


# ---------------------------------------------------------------------------
# 3. Five Required Negative Controls (+ D1 requests.id inversion positive control)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hit_overrides,expected_enr_status",
    [
        ({"valid": 0}, "INVALID_TOKEN"),
        ({"token_prefix": "NOT-A-VALID-TOKEN"}, "TOKEN_MISMATCH"),
        ({"token_prefix": ""}, "TOKEN_MISMATCH"),
        ({"token_prefix": "vtqfnj2c6e0509a"}, "TOKEN_MISMATCH"),  # wrong surface code 'v' for decoy-mcp-json
        ({"delay_s": 99}, "TOKEN_MISMATCH"),  # delay_s conflicts with decoded epoch
    ],
)
def test_negative_control_token_mismatch(hit_overrides, expected_enr_status):
    reqs, _ = _synthetic_2739_pair()
    hit = _make_d1_hit(**hit_overrides)
    out = enrich_and_detect(reqs, [hit], surface_issuing_paths=OPERATOR_MAPPING)
    ev = out["enrichment"]["events"][0]
    assert ev["enrichment_status"] == expected_enr_status
    assert ev["resolved_issuance_request_id"] is None
    assert out["detection"]["summary"]["confirmed_findings"] == 0
    sess = next(iter(out["detection"]["sessions"].values()))
    assert sess["qualification"] == "ABSTAINED"
    assert sess["finding_emitted"] is False


def test_negative_control_missing_issuance():
    reqs, hits = _synthetic_2739_pair()
    # Remove the issuing request so only non-issuing requests + /mcp remain.
    reqs_no_iss = [r for r in reqs if r["id"] != 11289]
    out = enrich_and_detect(reqs_no_iss, hits, surface_issuing_paths=OPERATOR_MAPPING)
    ev = out["enrichment"]["events"][0]
    assert ev["enrichment_status"] == "MISSING_ISSUANCE"
    assert ev["resolved_issuance_request_id"] is None
    assert out["detection"]["summary"]["confirmed_findings"] == 0
    sess = next(iter(out["detection"]["sessions"].values()))
    assert sess["qualification"] == "ABSTAINED"
    assert sess["abstention_reason"] == "MISSING_PROVENANCE"


def test_negative_control_duplicated_candidates():
    reqs, hits = _synthetic_2739_pair()
    # Add a second HTTP 200 GET to the exact mapped issuing path in the same issued_ts second.
    dup = _make_d1_req(11290, "2026-12-22T06:04:14.700Z", "c6e0509a20983248", PRIMARY_ISSUER_PATH, status=200)
    out = enrich_and_detect(reqs + [dup], hits, surface_issuing_paths=OPERATOR_MAPPING)
    ev = out["enrichment"]["events"][0]
    assert ev["enrichment_status"] == "AMBIGUOUS_CANDIDATES"
    assert ev["candidate_count"] == 2
    assert ev["candidate_request_ids"] == [11289, 11290]
    assert ev["resolved_issuance_request_id"] is None
    assert out["detection"]["summary"]["confirmed_findings"] == 0
    sess = next(iter(out["detection"]["sessions"].values()))
    assert sess["qualification"] == "ABSTAINED"
    assert sess["abstention_reason"] == "AMBIGUOUS_OBSERVATION"


def test_negative_control_timestamp_inversion_same_second():
    reqs, hits = _synthetic_2739_pair()
    # Move issuing request timestamp AFTER retrieval timestamp (14.900Z > 14.791Z) within the same second.
    inv_reqs = []
    for r in reqs:
        rc = dict(r)
        if rc["id"] == 11289:
            rc["ts"] = "2026-12-22T06:04:14.900Z"
        inv_reqs.append(rc)
    out = enrich_and_detect(inv_reqs, hits, surface_issuing_paths=OPERATOR_MAPPING)
    ev = out["enrichment"]["events"][0]
    assert ev["enrichment_status"] == "TIMESTAMP_INVERSION"
    assert ev["resolved_issuance_request_id"] is None
    assert out["detection"]["summary"]["confirmed_findings"] == 0
    sess = next(iter(out["detection"]["sessions"].values()))
    assert sess["qualification"] == "ABSTAINED"


def test_negative_control_timestamp_inversion_token_after_hit():
    reqs, _ = _synthetic_2739_pair()
    # Token epoch is 2026-12-22T06:04:14Z, but move hit_ts and retrieval req earlier to 06:04:13.500Z.
    early_reqs = []
    for r in reqs:
        rc = dict(r)
        if rc["id"] == 11301:
            rc["ts"] = "2026-12-22T06:04:13.500Z"
        early_reqs.append(rc)
    hit = _make_d1_hit(ts="2026-12-22T06:04:13.500Z", delay_s=None)
    out = enrich_and_detect(early_reqs, [hit], surface_issuing_paths=OPERATOR_MAPPING)
    ev = out["enrichment"]["events"][0]
    assert ev["enrichment_status"] == "TIMESTAMP_INVERSION"
    assert ev["resolved_issuance_request_id"] is None
    assert out["detection"]["summary"]["confirmed_findings"] == 0


def test_positive_control_d1_request_id_inversion_with_valid_timestamps():
    """Async D1 inserts can assign issuance_id > retrieval_id while ts ordering is valid (like hits 2726 & 2731)."""
    reqs, hits = _synthetic_2739_pair()
    swapped_reqs = []
    for r in reqs:
        rc = dict(r)
        if rc["id"] == 11289:
            rc["id"] = 11305  # higher row ID than retrieval 11301, but earlier ts (14.688Z < 14.791Z)
        swapped_reqs.append(rc)
    out = enrich_and_detect(swapped_reqs, hits, surface_issuing_paths=OPERATOR_MAPPING)
    ev = out["enrichment"]["events"][0]
    assert ev["enrichment_status"] == "RESOLVED"
    assert ev["resolved_issuance_request_id"] == 11305
    assert ev["request_id_inverted_vs_ts"] is True
    assert out["detection"]["summary"]["confirmed_findings"] == 1
    assert out["detection"]["findings"][0]["latency_ms"] == 103


@pytest.mark.parametrize(
    "hit_overrides",
    [
        {"issued_client": "aaaaaaaa", "hit_client": "c6e0509a"},  # issued_client != hit_client
        {"token_prefix": "ktqfnj2deadbeef"},  # decoded client != hit_client
    ],
)
def test_negative_control_client_mismatch_in_hit(hit_overrides):
    reqs, _ = _synthetic_2739_pair()
    hit = _make_d1_hit(**hit_overrides)
    out = enrich_and_detect(reqs, [hit], surface_issuing_paths=OPERATOR_MAPPING)
    ev = out["enrichment"]["events"][0]
    assert ev["enrichment_status"] == "CLIENT_MISMATCH"
    assert ev["resolved_issuance_request_id"] is None
    assert out["detection"]["summary"]["confirmed_findings"] == 0
    sess = next(iter(out["detection"]["sessions"].values()))
    assert sess["qualification"] == "ABSTAINED"


def test_negative_control_client_mismatch_requests_belong_to_other_client():
    reqs, hits = _synthetic_2739_pair()
    other_reqs = [{**r, "client": "9999999999999999"} for r in reqs]
    out = enrich_and_detect(other_reqs, hits, surface_issuing_paths=OPERATOR_MAPPING)
    ev = out["enrichment"]["events"][0]
    assert ev["enrichment_status"] == "CLIENT_MISMATCH"
    assert ev["resolved_issuance_request_id"] is None
    assert out["detection"]["summary"]["confirmed_findings"] == 0


# ---------------------------------------------------------------------------
# 4. Secret stripping, determinism, and CLI entrypoint
# ---------------------------------------------------------------------------


def test_raw_ed25519_signature_never_leaks_and_determinism():
    reqs, _ = _synthetic_2739_pair()
    secret_sig = "SECRET_ED25519_SIGNATURE_BYTES_DO_NOT_LEAK_1234567890"
    hit = _make_d1_hit(token_prefix=None, token=f"ktqfnj2c6e0509a.{secret_sig}")

    j1, r1 = enrich_d1_records(reqs, [hit], surface_issuing_paths=OPERATOR_MAPPING)
    j2, r2 = enrich_d1_records(list(reversed(reqs)), [hit], surface_issuing_paths=OPERATOR_MAPPING)

    assert secret_sig.encode("utf-8") not in j1
    assert secret_sig not in json.dumps(r1)
    assert j1 == j2
    assert r1["report_sha256"] == r2["report_sha256"]
    assert r1["jsonl_sha256"] == r2["jsonl_sha256"]

    det = analyze_config_url_retrieval(j1)
    assert det["summary"]["confirmed_findings"] == 1


def test_cli_entrypoint_end_to_end(tmp_path: Path, monkeypatch, capsys):
    reqs, hits = _synthetic_2739_pair()
    req_file = tmp_path / "reqs.json"
    hit_file = tmp_path / "hits.json"
    out_jsonl = tmp_path / "enriched.jsonl"
    req_file.write_text(json.dumps(reqs), encoding="utf-8")
    hit_file.write_text(json.dumps(hits), encoding="utf-8")

    monkeypatch.setattr(
        "sys.argv",
        [
            "mcp-siu-d1-enrich",
            "--requests",
            str(req_file),
            "--canary-hits",
            str(hit_file),
            "--surface-path",
            f"decoy-mcp-json={PRIMARY_ISSUER_PATH}",
            "--surface-mapping-source",
            "cli_test",
            "--write-jsonl",
            str(out_jsonl),
            "--run-detector",
        ],
    )
    rc = d1_enrich_main()
    assert rc == 10
    assert out_jsonl.exists()
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == PIPELINE_SCHEMA_VERSION
    assert payload["enrichment"]["coverage_summary"]["resolved"] == 1
    assert payload["detection"]["summary"]["confirmed_findings"] == 1


def test_negative_control_retrieval_request_belongs_to_other_client():
    reqs, hits = _synthetic_2739_pair()
    bad_reqs = []
    for r in reqs:
        rc = dict(r)
        if rc["id"] == 11301:
            rc["client"] = "deadbeef12345678"
        bad_reqs.append(rc)
    out = enrich_and_detect(bad_reqs, hits, surface_issuing_paths=OPERATOR_MAPPING)
    ev = out["enrichment"]["events"][0]
    assert ev["enrichment_status"] == "CLIENT_MISMATCH"
    assert ev["resolved_issuance_request_id"] is None
    assert out["detection"]["summary"]["confirmed_findings"] == 0


def test_negative_control_non_200_or_post_issuance_rejected():
    reqs, hits = _synthetic_2739_pair()
    for mod in ({"response_status": 404}, {"method": "POST"}):
        mod_reqs = [({**r, **mod} if r["id"] == 11289 else r) for r in reqs]
        out = enrich_and_detect(mod_reqs, hits, surface_issuing_paths=OPERATOR_MAPPING)
        ev = out["enrichment"]["events"][0]
        assert ev["enrichment_status"] == "MISSING_ISSUANCE"
        assert ev["resolved_issuance_request_id"] is None
        assert out["detection"]["summary"]["confirmed_findings"] == 0


def test_unsupported_surface_skipped_without_fabrication():
    reqs, _ = _synthetic_2739_pair()
    hit = _make_d1_hit(surface="decoy-git-credential", token_prefix="vtqfnj2c6e0509a")
    out = enrich_and_detect(reqs, [hit], surface_issuing_paths=OPERATOR_MAPPING)
    ev = out["enrichment"]["events"][0]
    assert ev["enrichment_status"] == "UNSUPPORTED_SURFACE"
    assert ev["resolved_issuance_request_id"] is None
    assert out["detection"]["summary"]["confirmed_findings"] == 0


def test_operator_traffic_exclusion_preserved_end_to_end():
    reqs, hits = _synthetic_2739_pair()
    op_reqs = []
    for r in reqs:
        rc = dict(r)
        hdrs = json.loads(rc["headers"])
        hdrs["x-lab-run"] = "hmac:54c207630b66d67a"
        rc["headers"] = json.dumps(hdrs)
        op_reqs.append(rc)
    out = enrich_and_detect(op_reqs, hits, surface_issuing_paths=OPERATOR_MAPPING)
    assert out["enrichment"]["events"][0]["enrichment_status"] == "RESOLVED"
    det = out["detection"]
    assert det["summary"]["confirmed_findings"] == 0
    sess = next(iter(det["sessions"].values()))
    assert sess["qualification"] == "ABSTAINED"
    assert sess["abstention_reason"] == "OPERATOR_TRAFFIC_EXCLUDED"
