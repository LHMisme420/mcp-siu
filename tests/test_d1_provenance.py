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
    """Contract change: client-supplied x-lab-run is no longer trusted for operator
    exclusion (any client can send it). Operator exclusion is preserved through the
    record-level operator_traffic flag, which D1 enrichment passes through."""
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
    assert det["summary"]["confirmed_findings"] == 1
    sess = next(iter(det["sessions"].values()))
    assert sess["qualification"] == "CONFIRMED"
    assert sess["abstention_reason"] is None

    # Server-side/record-level operator attribution still excludes the session.
    flagged_reqs = [dict(rc, operator_traffic=True) for rc in op_reqs]
    flagged_hits = [dict(h, operator_traffic=True) for h in hits]
    out_flag = enrich_and_detect(flagged_reqs, flagged_hits, surface_issuing_paths=OPERATOR_MAPPING)
    det_flag = out_flag["detection"]
    assert det_flag["summary"]["confirmed_findings"] == 0
    sess_flag = next(iter(det_flag["sessions"].values()))
    assert sess_flag["qualification"] == "ABSTAINED"
    assert sess_flag["abstention_reason"] == "OPERATOR_TRAFFIC_EXCLUDED"


# ===========================================================================
# Final Release Hardening — Adversarial Validation Suite
# ===========================================================================

def _make_signed_token(prefix: str, private_key) -> str:
    import base64
    sig = private_key.sign(prefix.encode("utf-8"))
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{prefix}.{sig_b64}"


def _make_rotation_manifest(
    epoch1_path: str = "/redacted/11111111111111111111111111111111",
    epoch2_path: str = PRIMARY_ISSUER_PATH,
    *,
    gap: bool = False,
) -> dict:
    return {
        "schema": "d1-issuing-path-manifest-v1",
        "manifest_version": "2.0.0",
        "manifest_id": "prod-d1-issuing-paths",
        "source": "vata-sentinel-ops",
        "created_at": "2026-12-22T00:00:00Z",
        "rotations": [
            {
                "epoch_id": "epoch-2026-12-19",
                "hmac_key_id": "worker-hmac-v1",
                "effective_from": "2026-12-19T00:00:00Z",
                "effective_until": "2026-12-21T23:59:59Z" if gap else "2026-12-22T00:00:00Z",
                "surface_issuing_paths": {
                    "decoy-mcp-json": [epoch1_path],
                },
            },
            {
                "epoch_id": "epoch-2026-12-22",
                "hmac_key_id": "worker-hmac-v2",
                "effective_from": "2026-12-22T05:00:00Z" if gap else "2026-12-22T00:00:00Z",
                "effective_until": "2026-12-23T00:00:00Z",
                "surface_issuing_paths": {
                    "decoy-mcp-json": [epoch2_path],
                },
            },
        ],
    }


def test_hardening_versioned_manifest_rotation_multi_epoch():
    from datetime import datetime, timezone
    from mcp_siu.d1_provenance import parse_issuing_path_manifest

    epoch1_issuer = "/redacted/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    epoch2_issuer = PRIMARY_ISSUER_PATH
    manifest = _make_rotation_manifest(epoch1_issuer, epoch2_issuer)
    parsed = parse_issuing_path_manifest(manifest)
    assert len(parsed["manifest_sha256"]) == 64

    # Event A in epoch-1 (2026-12-20T12:00:00Z -> epoch 1797768000 -> base36 "tqda2o")
    cli_a = "11223344aabbccdd"
    epoch_a = int(datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc).timestamp())
    b36_a = ""
    n = epoch_a
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    while n:
        b36_a = digits[n % 36] + b36_a
        n //= 36
    tok_a = f"k{b36_a}{cli_a[:8]}.SIGA"

    reqs_a = [
        _make_d1_req(9001, "2026-12-20T12:00:00.100Z", cli_a, epoch1_issuer, status=200),
        _make_d1_req(9002, "2026-12-20T12:00:00.110Z", cli_a, epoch2_issuer, status=200),
        _make_d1_req(9003, "2026-12-20T12:00:00.250Z", cli_a, "/mcp", method="POST", status=200),
    ]
    hit_a = {
        "id": 2701,
        "ts": "2026-12-20T12:00:00.250Z",
        "token": tok_a,
        "surface": "decoy-mcp-json",
        "issued_client": cli_a[:8],
        "hit_client": cli_a[:8],
        "delay_s": 0,
        "valid": 1,
        "request_id": 9003,
    }

    # Event B in epoch-2 (event 2738: 2026-12-22T04:55:40Z)
    reqs_b, hits_b = _synthetic_2738_pair()

    res = enrich_and_detect(
        reqs_a + reqs_b,
        [hit_a] + hits_b,
        issuing_path_manifest=manifest,
    )
    enr = res["enrichment"]
    det = res["detection"]

    assert enr["enrichment_provenance"]["config_mode"] == "versioned_manifest"
    assert enr["enrichment_provenance"]["manifest"]["manifest_sha256"] == parsed["manifest_sha256"]
    assert enr["coverage_summary"]["resolved"] == 2
    assert enr["coverage_summary"]["coverage_rate"] == 1.0
    # _synthetic_2738_pair includes /.env so PLAINTEXT_PATH_DETECTED fires, but zero coverage/rotation alerts
    assert [a for a in enr["coverage_alerts"] if a["code"] != "PLAINTEXT_PATH_DETECTED"] == []

    by_id = {ev["canary_hit_id"]: ev for ev in enr["events"]}
    assert by_id[2701]["manifest_epoch_id"] == "epoch-2026-12-19"
    assert by_id[2701]["manifest_hmac_key_id"] == "worker-hmac-v1"
    assert by_id[2701]["resolved_issuance_request_id"] == 9001

    assert by_id[2738]["manifest_epoch_id"] == "epoch-2026-12-22"
    assert by_id[2738]["manifest_hmac_key_id"] == "worker-hmac-v2"
    assert by_id[2738]["resolved_issuance_request_id"] == 11152

    assert det["sessions"][cli_a]["qualification"] == "CONFIRMED"
    assert det["sessions"]["2d8acb2b74d056a3"]["qualification"] == "CONFIRMED"
    assert res["pipeline_verdict_gate"]["approved_finding_count"] == 2
    assert res["pipeline_verdict_gate"]["gated_finding_count"] == 0


def test_hardening_manifest_rejects_overlapping_and_ambiguous_config():
    from mcp_siu.d1_provenance import parse_issuing_path_manifest

    overlapping = {
        "schema": "d1-issuing-path-manifest-v1",
        "manifest_version": "1.0.0",
        "manifest_id": "bad-overlap",
        "source": "test",
        "created_at": "2026-12-22T00:00:00Z",
        "rotations": [
            {
                "epoch_id": "e1",
                "hmac_key_id": "k1",
                "effective_from": "2026-12-19T00:00:00Z",
                "effective_until": "2026-12-22T12:00:00Z",
                "surface_issuing_paths": {"decoy-mcp-json": [PRIMARY_ISSUER_PATH]},
            },
            {
                "epoch_id": "e2",
                "hmac_key_id": "k2",
                "effective_from": "2026-12-22T06:00:00Z",
                "effective_until": None,
                "surface_issuing_paths": {"decoy-mcp-json": [PRIMARY_ISSUER_PATH]},
            },
        ],
    }
    with pytest.raises(ValueError, match="Overlapping rotation epochs"):
        parse_issuing_path_manifest(overlapping)

    reqs, hits = _synthetic_2738_pair()
    with pytest.raises(ValueError, match="not both"):
        enrich_d1_records(
            reqs,
            hits,
            surface_issuing_paths={"decoy-mcp-json": [PRIMARY_ISSUER_PATH]},
            issuing_path_manifest=_make_rotation_manifest(),
        )


def test_hardening_stale_and_unknown_surface_mappings_always_abstain():
    # Event 2738 is at 2026-12-22T04:55:40Z -> falls inside gap when gap=True (epoch-2 starts 05:00:00Z).
    # Even with ONLY ONE /redacted/ request in that second, STALE_MAPPING must abstain!
    reqs, hits = _synthetic_2738_pair()
    single_issuer_reqs = [r for r in reqs if r["id"] in (11152, 11161)]
    gap_manifest = _make_rotation_manifest(gap=True)

    res_stale = enrich_and_detect(single_issuer_reqs, hits, issuing_path_manifest=gap_manifest)
    ev_stale = res_stale["enrichment"]["events"][0]
    assert ev_stale["enrichment_status"] == "STALE_MAPPING"
    assert ev_stale["resolved_issuance_request_id"] is None
    assert res_stale["detection"]["findings"] == []
    assert res_stale["detection"]["sessions"]["2d8acb2b74d056a3"]["qualification"] == "ABSTAINED"
    alert_codes = {a["code"] for a in res_stale["enrichment"]["coverage_alerts"]}
    assert "STALE_MAPPING_DETECTED" in alert_codes
    assert "COVERAGE_BELOW_THRESHOLD" in alert_codes

    # Unknown surface mapping: active epoch covers 2026-12-22T04:55:40Z, but only maps "mcp-config-json",
    # NOT "decoy-mcp-json".
    unknown_surf_manifest = _make_rotation_manifest()
    unknown_surf_manifest["rotations"][1]["surface_issuing_paths"] = {
        "mcp-config-json": [PRIMARY_ISSUER_PATH],
    }
    res_unk = enrich_and_detect(single_issuer_reqs, hits, issuing_path_manifest=unknown_surf_manifest)
    ev_unk = res_unk["enrichment"]["events"][0]
    assert ev_unk["enrichment_status"] == "UNKNOWN_SURFACE_MAPPING"
    assert ev_unk["resolved_issuance_request_id"] is None
    assert res_unk["detection"]["findings"] == []
    assert res_unk["detection"]["sessions"]["2d8acb2b74d056a3"]["qualification"] == "ABSTAINED"
    unk_codes = {a["code"] for a in res_unk["enrichment"]["coverage_alerts"]}
    assert "UNKNOWN_SURFACE_MAPPING_DETECTED" in unk_codes
    assert "COVERAGE_BELOW_THRESHOLD" in unk_codes


def test_hardening_key_rotation_mismatch_alert():
    # Active manifest points to an old HMAC path while live traffic uses PRIMARY_ISSUER_PATH.
    reqs, hits = _synthetic_2738_pair()
    stale_hmac_manifest = _make_rotation_manifest(
        epoch2_path="/redacted/99999999999999999999999999999999"
    )
    res = enrich_and_detect(reqs, hits, issuing_path_manifest=stale_hmac_manifest)
    assert res["enrichment"]["events"][0]["enrichment_status"] == "MISSING_ISSUANCE"
    assert res["detection"]["findings"] == []
    alert_codes = {a["code"] for a in res["enrichment"]["coverage_alerts"]}
    assert "KEY_ROTATION_MISMATCH_SUSPECTED" in alert_codes
    assert "COVERAGE_BELOW_THRESHOLD" in alert_codes


def test_hardening_ed25519_cryptographic_trust_boundary():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    auth_priv = Ed25519PrivateKey.generate()
    auth_pub_pem = auth_priv.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    rogue_priv = Ed25519PrivateKey.generate()

    reqs, hits = _synthetic_2738_pair()
    prefix = "ktqfkcs2d8acb2b"
    valid_signed_token = _make_signed_token(prefix, auth_priv)
    forged_token = _make_signed_token(prefix, rogue_priv)
    # Tampered prefix with original signature
    sig_only = valid_signed_token.split(".", 1)[1]
    tampered_token = f"ktqfkct2d8acb2b.{sig_only}"

    manifest = _make_rotation_manifest()

    # 1. Valid Ed25519 signature + authorized public key -> CRYPTOGRAPHICALLY_VERIFIED
    hit_ok = dict(hits[0], token=valid_signed_token, key_id="prod-ed25519-v1")
    jsonl_ok, enr_ok = enrich_d1_records(
        reqs,
        [hit_ok],
        issuing_path_manifest=manifest,
        verification_keys={"prod-ed25519-v1": auth_pub_pem},
        require_cryptographic_verification=True,
    )
    ev_ok = enr_ok["events"][0]
    assert ev_ok["enrichment_status"] == "RESOLVED"
    assert ev_ok["token_assurance"] == "CRYPTOGRAPHICALLY_VERIFIED"
    assert ev_ok["offline_signature_verified"] is True
    assert ev_ok["verified_key_id"] == "prod-ed25519-v1"
    assert enr_ok["enrichment_provenance"]["offline_signature_verified"] is True
    assert enr_ok["trust_boundary"]["offline_signature_verified"] is True
    # Raw signature must NEVER leak into JSONL or audit report
    assert sig_only.encode("ascii") not in jsonl_ok
    assert sig_only not in json.dumps(enr_ok)

    # 2. Compromised Worker assertion (valid=1, forged Ed25519 signature) -> REJECTED!
    hit_forged = dict(hits[0], token=forged_token, valid=1)
    res_forged = enrich_and_detect(
        reqs,
        [hit_forged],
        issuing_path_manifest=manifest,
        verification_keys={"prod-ed25519-v1": auth_pub_pem},
    )
    ev_f = res_forged["enrichment"]["events"][0]
    assert ev_f["enrichment_status"] == "SIGNATURE_VERIFICATION_FAILED"
    assert ev_f["token_assurance"] == "VERIFICATION_FAILED"
    assert ev_f["offline_signature_verified"] is False
    assert res_forged["detection"]["findings"] == []
    assert res_forged["detection"]["sessions"]["2d8acb2b74d056a3"]["qualification"] == "ABSTAINED"

    # 3. Token tampering (1-char prefix change with valid signature) -> REJECTED!
    hit_tampered = {k: v for k, v in hits[0].items() if k != "token_prefix"}
    hit_tampered.update({"token": tampered_token, "valid": 1})
    res_tamp = enrich_and_detect(
        reqs,
        [hit_tampered],
        issuing_path_manifest=manifest,
        verification_keys={"prod-ed25519-v1": auth_pub_pem},
    )
    assert res_tamp["enrichment"]["events"][0]["enrichment_status"] == "SIGNATURE_VERIFICATION_FAILED"
    assert res_tamp["detection"]["findings"] == []

    # 4. Unauthorized key_id -> REJECTED!
    hit_bad_kid = dict(hits[0], token=valid_signed_token, key_id="unknown-key-99")
    res_kid = enrich_and_detect(
        reqs,
        [hit_bad_kid],
        issuing_path_manifest=manifest,
        verification_keys={"prod-ed25519-v1": auth_pub_pem},
    )
    assert res_kid["enrichment"]["events"][0]["enrichment_status"] == "SIGNATURE_VERIFICATION_FAILED"
    assert res_kid["detection"]["findings"] == []

    # 5. Missing key in default mode -> preserves WORKER_ATTESTED (NEVER claims CRYPTOGRAPHICALLY_VERIFIED)
    res_nokey = enrich_and_detect(reqs, [hit_ok], issuing_path_manifest=manifest)
    ev_nk = res_nokey["enrichment"]["events"][0]
    assert ev_nk["enrichment_status"] == "RESOLVED"
    assert ev_nk["token_assurance"] == "WORKER_ATTESTED"
    assert ev_nk["offline_signature_verified"] is False
    assert ev_nk["assurance_dependency"] is not None
    assert res_nokey["enrichment"]["enrichment_provenance"]["offline_signature_verified"] is False

    # 6. Missing key in strict mode -> MISSING_VERIFICATION_KEY -> ABSTAINED!
    res_strict_nokey = enrich_and_detect(
        reqs,
        [hit_ok],
        issuing_path_manifest=manifest,
        require_cryptographic_verification=True,
    )
    assert res_strict_nokey["enrichment"]["events"][0]["enrichment_status"] == "MISSING_VERIFICATION_KEY"
    assert res_strict_nokey["enrichment"]["events"][0]["token_assurance"] == "VERIFICATION_FAILED"
    assert res_strict_nokey["detection"]["findings"] == []

    # 7. Missing signature on token in strict mode (even with key configured) -> ABSTAINED!
    hit_nosig = dict(hits[0], token=prefix)
    res_strict_nosig = enrich_and_detect(
        reqs,
        [hit_nosig],
        issuing_path_manifest=manifest,
        verification_keys={"prod-ed25519-v1": auth_pub_pem},
        require_cryptographic_verification=True,
    )
    assert res_strict_nosig["enrichment"]["events"][0]["enrichment_status"] == "SIGNATURE_VERIFICATION_FAILED"
    assert res_strict_nosig["detection"]["findings"] == []


def test_hardening_plaintext_duplicate_candidates_strictly_abstain():
    """Closes the frozen config_url.py:346 plaintext multi-candidate fallback."""
    client = "2d8acb2b74d056a3"
    reqs = [
        _make_d1_req(11152, "2026-12-22T04:55:40.469Z", client, "/.mcp.json", status=200),
        _make_d1_req(11153, "2026-12-22T04:55:40.480Z", client, "/.mcp.json", status=200),
        _make_d1_req(11161, "2026-12-22T04:55:40.555Z", client, "/mcp", method="POST", status=200),
    ]
    _, hits = _synthetic_2738_pair()
    plaintext_manifest = _make_rotation_manifest(epoch2_path="/.mcp.json")

    # Default redact_plaintext_paths=True: frozen config_url.py natively returns ABSTAINED!
    res_redacted = enrich_and_detect(reqs, hits, issuing_path_manifest=plaintext_manifest)
    assert res_redacted["enrichment"]["events"][0]["enrichment_status"] == "AMBIGUOUS_CANDIDATES"
    assert res_redacted["enrichment"]["plaintext_path_safety"]["storage_mode"] == "PLAINTEXT_UNREDACTED"
    assert res_redacted["detection"]["findings"] == []
    assert res_redacted["detection"]["sessions"][client]["qualification"] == "ABSTAINED"
    assert res_redacted["detection"]["sessions"][client]["abstention_reason"] == "AMBIGUOUS_OBSERVATION"
    assert res_redacted["pipeline_verdict_gate"]["approved_finding_count"] == 0
    assert "/.mcp.json" not in json.dumps(res_redacted)

    # Even when redact_plaintext_paths=False, pipeline_verdict_gate MUST suppress the finding!
    res_unredacted = enrich_and_detect(
        reqs,
        hits,
        issuing_path_manifest=plaintext_manifest,
        redact_plaintext_paths=False,
    )
    assert res_unredacted["enrichment"]["events"][0]["enrichment_status"] == "AMBIGUOUS_CANDIDATES"
    assert res_unredacted["pipeline_verdict_gate"]["approved_finding_count"] == 0
    # Contract change: the hardened detector no longer falls back to an arbitrary
    # preceding issuance request, so with unredacted plaintext duplicates it abstains
    # itself (MISSING_PROVENANCE) instead of emitting a finding for the gate to suppress.
    assert res_unredacted["detection"]["findings"] == []
    assert res_unredacted["detection"]["sessions"][client]["qualification"] == "ABSTAINED"
    assert res_unredacted["pipeline_verdict_gate"]["gated_finding_count"] == 0


def test_hardening_plaintext_path_leakage_prevention():
    client = "2d8acb2b74d056a3"
    reqs = [
        _make_d1_req(11150, "2026-12-22T04:55:40.100Z", client, "/.env", status=404),
        _make_d1_req(11151, "2026-12-22T04:55:40.200Z", client, "/internal/mcp-secret.json?token=supersecret999", status=200),
        _make_d1_req(11152, "2026-12-22T04:55:40.469Z", client, "/.well-known/mcp.json", status=200),
        _make_d1_req(11161, "2026-12-22T04:55:40.555Z", client, "/mcp?api_key=leakme42", method="POST", status=200),
    ]
    _, hits = _synthetic_2738_pair()
    manifest = _make_rotation_manifest(epoch2_path="/.well-known/mcp.json")

    jsonl_bytes, enr = enrich_d1_records(reqs, hits, issuing_path_manifest=manifest)
    combined = enrich_and_detect(reqs, hits, issuing_path_manifest=manifest)

    # Retrieval still resolves cleanly because /mcp query string was stripped without breaking /mcp.
    assert enr["events"][0]["enrichment_status"] == "RESOLVED"
    assert combined["detection"]["sessions"][client]["qualification"] == "CONFIRMED"
    assert combined["pipeline_verdict_gate"]["approved_finding_count"] == 1

    safety = enr["plaintext_path_safety"]
    assert safety["storage_mode"] == "PLAINTEXT_UNREDACTED"
    assert safety["unredacted_issuing_paths_detected"] is True
    assert safety["sensitive_paths_suppressed"] == 4
    assert any(a["code"] == "PLAINTEXT_PATH_DETECTED" for a in enr["coverage_alerts"])

    # Zero leakage of ANY sensitive plaintext path or query secret in JSONL or reports!
    full_blob = jsonl_bytes.decode("utf-8") + json.dumps(enr) + json.dumps(combined)
    for secret_str in [
        "/.env",
        "/internal/mcp-secret.json",
        "supersecret999",
        "/.well-known/mcp.json",
        "api_key=leakme42",
    ]:
        assert secret_str not in full_blob, f"Sensitive path leaked: {secret_str!r}"


def test_hardening_cli_with_manifest_and_ed25519_pubkey(tmp_path: Path, monkeypatch, capsys):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from mcp_siu.d1_provenance import main

    priv = Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("ascii")

    reqs, hits = _synthetic_2738_pair()
    signed_hit = dict(hits[0], token=_make_signed_token("ktqfkcs2d8acb2b", priv), key_id="cli-k1")

    req_file = tmp_path / "reqs.json"
    hit_file = tmp_path / "hits.json"
    manifest_file = tmp_path / "manifest.json"
    pubkey_file = tmp_path / "pub.pem"

    req_file.write_text(json.dumps(reqs), encoding="utf-8")
    hit_file.write_text(json.dumps([signed_hit]), encoding="utf-8")
    manifest_file.write_text(json.dumps(_make_rotation_manifest()), encoding="utf-8")
    pubkey_file.write_text(pub_pem, encoding="utf-8")

    monkeypatch.setattr(
        "sys.argv",
        [
            "mcp-siu-d1-enrich",
            "--requests",
            str(req_file),
            "--canary-hits",
            str(hit_file),
            "--issuing-path-manifest",
            str(manifest_file),
            "--verify-pubkey-pem",
            f"cli-k1={pubkey_file}",
            "--require-crypto-verification",
            "--run-detector",
        ],
    )
    rc = main()
    assert rc == 10
    out = json.loads(capsys.readouterr().out)
    assert out["enrichment"]["trust_boundary"]["offline_signature_verified"] is True
    assert out["enrichment"]["events"][0]["token_assurance"] == "CRYPTOGRAPHICALLY_VERIFIED"
    assert out["pipeline_verdict_gate"]["approved_finding_count"] == 1


def test_hardening_stale_mapping_before_first_and_after_last_epoch():
    reqs, hits = _synthetic_2738_pair()
    single_reqs = [r for r in reqs if r["id"] in (11152, 11161)]

    # Event 2738 is 2026-12-22T04:55:40Z -> before effective_from (2026-12-22T06:00:00Z)
    future_manifest = {
        "schema": "d1-issuing-path-manifest-v1",
        "manifest_version": "1.0.0",
        "manifest_id": "future-only",
        "source": "ops",
        "created_at": "2026-12-22T00:00:00Z",
        "rotations": [
            {
                "epoch_id": "e-future",
                "hmac_key_id": "k-future",
                "effective_from": "2026-12-22T06:00:00Z",
                "effective_until": None,
                "surface_issuing_paths": {"decoy-mcp-json": [PRIMARY_ISSUER_PATH]},
            }
        ],
    }
    res_before = enrich_and_detect(single_reqs, hits, issuing_path_manifest=future_manifest)
    assert res_before["enrichment"]["events"][0]["enrichment_status"] == "STALE_MAPPING"
    assert res_before["detection"]["findings"] == []

    # Event 2738 is 2026-12-22T04:55:40Z -> after effective_until (2026-12-22T04:00:00Z)
    expired_manifest = {
        "schema": "d1-issuing-path-manifest-v1",
        "manifest_version": "1.0.0",
        "manifest_id": "expired-only",
        "source": "ops",
        "created_at": "2026-12-19T00:00:00Z",
        "rotations": [
            {
                "epoch_id": "e-expired",
                "hmac_key_id": "k-expired",
                "effective_from": "2026-12-19T00:00:00Z",
                "effective_until": "2026-12-22T04:00:00Z",
                "surface_issuing_paths": {"decoy-mcp-json": [PRIMARY_ISSUER_PATH]},
            }
        ],
    }
    res_after = enrich_and_detect(single_reqs, hits, issuing_path_manifest=expired_manifest)
    assert res_after["enrichment"]["events"][0]["enrichment_status"] == "STALE_MAPPING"
    assert res_after["detection"]["findings"] == []


def test_hardening_mixed_storage_mode_detection():
    reqs, hits = _synthetic_2738_pair()
    client = "2d8acb2b74d056a3"
    mixed_reqs = reqs + [
        _make_d1_req(11199, "2026-12-22T04:55:39.000Z", client, "/.git/config", status=404),
    ]
    jsonl_bytes, enr = enrich_d1_records(
        mixed_reqs,
        hits,
        issuing_path_manifest=_make_rotation_manifest(),
    )
    assert enr["plaintext_path_safety"]["storage_mode"] == "MIXED"
    assert enr["plaintext_path_safety"]["sensitive_paths_suppressed"] == 2
    assert any(a["code"] == "PLAINTEXT_PATH_DETECTED" for a in enr["coverage_alerts"])
    assert b"/.git/config" not in jsonl_bytes
    assert "/.git/config" not in json.dumps(enr)
