"""Deterministic, read-only Cloudflare D1 provenance enrichment for MCP-SIU.

Transforms raw Cloudflare D1 `requests` and `canary_hits` rows into sanitized
`config-url-retrieval-v1` JSONL telemetry for the frozen
`mcp_siu.config_url.analyze_config_url_retrieval()` detector.

Core guarantees:
1. Read-only: never mutates input files, databases, or historical evidence.
2. Zero fabrication: resolves `issuance_request_id` and `issued_ts` ONLY when
   verifiable token provenance and request telemetry uniquely identify a single
   preceding HTTP 200 GET issuing request for the same client.
3. Safe abstention: malformed tokens, invalid signatures (`valid != 1`),
   client mismatches, timestamp inversions, missing issuance candidates, or
   duplicated/ambiguous candidates NEVER receive fabricated provenance and
   preserve safe abstention in the frozen detector.
4. Deterministic: identical raw inputs + identical parameters produce
   byte-identical JSONL and identical `seal()` SHA-256 digests (no wall-clock
   reads).
5. Frozen detector preservation: does not modify classification rules or
   verdict semantics in `mcp_siu.config_url`, `mcp_siu.engine`, or
   `mcp_siu.traffic`.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

from mcp_siu.behavior import seal
from mcp_siu.config_url import (
    CONFIG_ISSUANCE_PATHS,
    CONFIG_ISSUANCE_SURFACES,
    DEFAULT_MAX_AUTOMATED_LATENCY_S,
    DEFAULT_RETRIEVAL_PATHS,
    analyze_config_url_retrieval,
)

ENRICHMENT_SCHEMA_VERSION = "d1-provenance-enrichment-v1"
PIPELINE_SCHEMA_VERSION = "d1-enrichment-detection-v1"

# Surface code -> expected first character of honeypot canary token prefix.
# Example: "ktqfnj2c6e0509a" -> surface_code="k" (decoy-mcp-json),
# base36 epoch="tqfnj2" (2026-12-22T06:04:14Z), client_prefix="c6e0509a".
SURFACE_CODE_MAP: dict[str, str] = {
    "decoy-mcp-json": "k",
    "mcp-config-json": "k",
}

TOKEN_PREFIX_RE = re.compile(r"^([a-z])([0-9a-z]{6})([0-9a-f]{8})$")

# Plausible UTC bounds for base36-encoded epoch seconds (2020-01-01 to 2100-01-01).
MIN_PLAUSIBLE_EPOCH_S = 1577836800
MAX_PLAUSIBLE_EPOCH_S = 4102444800

ENRICHMENT_LIMITATIONS = [
    "Offline Ed25519 signature verification is not performed; valid=1 reflects the collector Worker's recorded verification.",
    "HMAC-redacted /redacted/<hex> paths cannot be cryptographically inverted offline without the collector's HMAC key.",
    "When surface_issuing_paths is supplied, path-to-surface mapping relies on operator-supplied provenance recorded in enrichment_provenance.",
    "Enrichment resolves issuance_request_id only when exactly one preceding HTTP 200 GET candidate matches; ambiguous or missing evidence preserves safe abstention.",
]


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _norm_path(raw_path: str) -> str:
    return urlparse(raw_path).path


def _norm_headers(raw_headers: Any) -> dict[str, str]:
    if raw_headers is None:
        return {}
    if isinstance(raw_headers, str):
        parsed = json.loads(raw_headers)
    elif isinstance(raw_headers, dict):
        parsed = raw_headers
    else:
        raise ValueError("headers must be a JSON object or JSON-encoded object string")
    if not isinstance(parsed, dict):
        raise ValueError("headers must decode to a JSON object")
    out: dict[str, str] = {}
    for k, v in parsed.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValueError("header keys and values must be strings")
        out[k.lower()] = v
    return dict(sorted(out.items()))


def extract_token_prefix(hit: Mapping[str, Any]) -> str | None:
    """Extract only the non-secret token prefix (never the Ed25519 signature)."""
    raw_prefix = hit.get("token_prefix")
    if isinstance(raw_prefix, str) and raw_prefix.strip():
        val = raw_prefix.strip()
        return val.split(".", 1)[0]
    raw_token = hit.get("token")
    if isinstance(raw_token, str) and raw_token.strip():
        return raw_token.strip().split(".", 1)[0]
    return None


def decode_token_prefix(prefix: str | None) -> tuple[dict[str, Any] | None, str | None]:
    """Decode and structurally validate a honeypot canary token prefix.

    Returns (decoded_dict, None) on success or (None, error_reason) on failure.
    Format: <1-char lowercase surface code><6-char base36 UTC epoch><8-hex client prefix>.
    """
    if not isinstance(prefix, str) or not prefix:
        return None, "missing_token_prefix"
    m = TOKEN_PREFIX_RE.match(prefix.strip().lower())
    if not m:
        return None, "malformed_token_prefix"
    surface_code, b36_epoch, client_prefix = m.groups()
    try:
        epoch_s = int(b36_epoch, 36)
    except ValueError:
        return None, "invalid_base36_epoch"
    if not (MIN_PLAUSIBLE_EPOCH_S <= epoch_s <= MAX_PLAUSIBLE_EPOCH_S):
        return None, "epoch_out_of_plausible_bounds"
    issued_dt = datetime.fromtimestamp(epoch_s, tz=timezone.utc)
    token_id = "d1-prefix-" + hashlib.sha256(prefix.strip().lower().encode("utf-8")).hexdigest()[:16]
    return (
        {
            "surface_code": surface_code,
            "issued_epoch_s": epoch_s,
            "issued_ts": _iso_z(issued_dt),
            "client_prefix": client_prefix,
            "token_id": token_id,
        },
        None,
    )


def _normalize_surface_paths(
    surface_issuing_paths: Mapping[str, Sequence[str]] | None,
) -> dict[str, list[str]]:
    if not surface_issuing_paths:
        return {}
    out: dict[str, list[str]] = {}
    for surface, paths in sorted(surface_issuing_paths.items()):
        if not isinstance(surface, str) or not surface.strip():
            raise ValueError("surface_issuing_paths keys must be non-empty strings")
        if isinstance(paths, (str, bytes)) or not isinstance(paths, Sequence):
            raise ValueError(f"surface_issuing_paths[{surface!r}] must be a sequence of path strings")
        normed = sorted({_norm_path(p.strip()) for p in paths if isinstance(p, str) and p.strip()})
        if normed:
            out[surface.strip()] = normed
    return out


def _build_sanitized_request(raw_req: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a raw D1 request row into a sanitized config-url-retrieval-v1 record."""
    headers = _norm_headers(raw_req.get("headers"))
    rec: dict[str, Any] = {
        "record_type": "request",
        "id": raw_req.get("id"),
        "ts": raw_req.get("ts"),
        "client": raw_req.get("client"),
        "method": raw_req.get("method"),
        "path": raw_req.get("path"),
        "response_status": raw_req.get("response_status"),
        "rpc_outcome": raw_req.get("rpc_outcome"),
        "auth_outcome": raw_req.get("auth_outcome"),
        "headers": headers,
    }
    if raw_req.get("operator_traffic") is True:
        rec["operator_traffic"] = True
    if raw_req.get("observation_source") is not None:
        rec["observation_source"] = raw_req.get("observation_source")
    return rec


def enrich_d1_records(
    requests: Sequence[Mapping[str, Any]],
    canary_hits: Sequence[Mapping[str, Any]],
    *,
    surface_issuing_paths: Mapping[str, Sequence[str]] | None = None,
    surface_mapping_source: str | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Enrich raw Cloudflare D1 request + canary_hit rows into config-url-retrieval-v1 JSONL.

    Returns (jsonl_bytes, sealed_enrichment_audit_report).
    """
    norm_surface_paths = _normalize_surface_paths(surface_issuing_paths)
    if surface_mapping_source is None:
        mapping_source = "operator_supplied" if norm_surface_paths else "none"
    else:
        mapping_source = str(surface_mapping_source)

    # Index and sanitize request rows (read-only copy).
    sanitized_reqs: list[dict[str, Any]] = []
    parsed_reqs: list[dict[str, Any]] = []
    req_by_id: dict[Any, dict[str, Any]] = {}
    reqs_by_client_prefix: dict[str, list[dict[str, Any]]] = {}

    for idx, raw_req in enumerate(requests):
        if not isinstance(raw_req, Mapping):
            raise ValueError(f"request row at index {idx} must be a mapping")
        sreq = _build_sanitized_request(raw_req)
        sanitized_reqs.append(sreq)
        req_ts = _parse_ts(sreq.get("ts"))
        client = sreq.get("client")
        meta = {
            "raw": sreq,
            "ts": req_ts,
            "id": sreq.get("id"),
            "client": client.strip().lower() if isinstance(client, str) else "",
            "path": _norm_path(sreq["path"]) if isinstance(sreq.get("path"), str) else "",
            "method": sreq["method"].upper() if isinstance(sreq.get("method"), str) else "",
            "status": sreq.get("response_status"),
        }
        parsed_reqs.append(meta)
        if meta["id"] is not None:
            req_by_id[meta["id"]] = meta
        if len(meta["client"]) >= 8:
            reqs_by_client_prefix.setdefault(meta["client"][:8], []).append(meta)

    # Deterministic request ordering by (parsed_ts, id) for JSONL output.
    def _req_sort_key(r: dict[str, Any]) -> tuple[int, str, str]:
        dt = _parse_ts(r.get("ts"))
        return (
            0 if dt is not None else 1,
            _iso_z(dt) if dt is not None else str(r.get("ts") or ""),
            str(r.get("id") if r.get("id") is not None else ""),
        )

    sanitized_reqs.sort(key=_req_sort_key)

    enriched_canaries: list[dict[str, Any]] = []
    event_audits: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}

    def _record_status(st: str) -> None:
        status_counts[st] = status_counts.get(st, 0) + 1

    # Process canary hits deterministically by (ts, id).
    sorted_hits = sorted(
        canary_hits,
        key=lambda h: (
            str(h.get("ts") or ""),
            str(h.get("id") if h.get("id") is not None else ""),
        ),
    )

    for hit in sorted_hits:
        hit_id = hit.get("id")
        surface = hit.get("surface")
        hit_ts_raw = hit.get("ts")
        hit_ts = _parse_ts(hit_ts_raw)
        valid_raw = hit.get("valid")
        is_valid = valid_raw is True or valid_raw == 1
        issued_client = (
            hit["issued_client"].strip().lower()
            if isinstance(hit.get("issued_client"), str) and hit["issued_client"].strip()
            else None
        )
        hit_client = (
            hit["hit_client"].strip().lower()
            if isinstance(hit.get("hit_client"), str) and hit["hit_client"].strip()
            else None
        )
        retrieval_req_id = hit.get("request_id")
        obs_source = hit.get("observation_source")
        delay_s = hit.get("delay_s")

        prefix = extract_token_prefix(hit)
        decoded, decode_err = decode_token_prefix(prefix)

        # Base sanitized canary_hit record (NEVER contains raw Ed25519 signature).
        # Full 16-char client is resolved only when matching requests unambiguously belong to hit_client.
        matched_client_reqs = reqs_by_client_prefix.get(hit_client, []) if hit_client else []
        distinct_full_clients = sorted({m["client"] for m in matched_client_reqs if m["client"]})
        canonical_client = distinct_full_clients[0] if len(distinct_full_clients) == 1 else hit_client

        canary_out: dict[str, Any] = {
            "record_type": "canary_hit",
            "id": hit_id,
            "ts": hit_ts_raw,
            "surface": surface,
            "issued_client": issued_client,
            "hit_client": hit_client,
            "valid": bool(is_valid),
            "request_id": retrieval_req_id,
            "observation_source": obs_source,
        }
        if canonical_client:
            canary_out["client"] = canonical_client
        if decoded is not None:
            canary_out["token_id"] = decoded["token_id"]
        elif hit_id is not None:
            canary_out["token_id"] = f"d1-unverified-{hit_id}"
        if hit.get("operator_traffic") is True:
            canary_out["operator_traffic"] = True

        audit: dict[str, Any] = {
            "canary_hit_id": hit_id,
            "surface": surface,
            "hit_ts": hit_ts_raw,
            "issued_client": issued_client,
            "hit_client": hit_client,
            "retrieval_request_id": retrieval_req_id,
            "valid_flag": bool(is_valid),
            "decoded_token": decoded,
            "enrichment_status": None,
            "detail": None,
            "candidate_count": 0,
            "candidate_request_ids": [],
            "resolved_issuance_request_id": None,
            "resolved_issued_ts": None,
            "request_id_inverted_vs_ts": None,
            "surface_path_filter_applied": False,
        }

        # 1. Surface eligibility check.
        if surface not in CONFIG_ISSUANCE_SURFACES:
            audit["enrichment_status"] = "UNSUPPORTED_SURFACE"
            audit["detail"] = f"Surface {surface!r} is not in CONFIG_ISSUANCE_SURFACES; no provenance enrichment applied."
            _record_status("UNSUPPORTED_SURFACE")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        # 2. Token validity & structural decoding checks.
        if not is_valid:
            audit["enrichment_status"] = "INVALID_TOKEN"
            audit["detail"] = "Canary hit has valid != 1; refusing provenance enrichment."
            _record_status("INVALID_TOKEN")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        if decoded is None:
            canary_out["valid"] = False
            audit["enrichment_status"] = "TOKEN_MISMATCH"
            audit["detail"] = f"Cannot decode verifiable token provenance ({decode_err}); refusing provenance enrichment."
            _record_status("TOKEN_MISMATCH")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        # 3. Surface code verification against token prefix.
        expected_code = SURFACE_CODE_MAP.get(surface)
        if expected_code is not None and decoded["surface_code"] != expected_code:
            canary_out["valid"] = False
            audit["enrichment_status"] = "TOKEN_MISMATCH"
            audit["detail"] = (
                f"Token surface code {decoded['surface_code']!r} does not match "
                f"expected code {expected_code!r} for surface {surface!r}."
            )
            _record_status("TOKEN_MISMATCH")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        # 4. Client provenance checks (issued_client, hit_client, decoded token client prefix, and request client).
        if not issued_client or not hit_client or issued_client != hit_client:
            audit["enrichment_status"] = "CLIENT_MISMATCH"
            audit["detail"] = (
                f"Canary issued_client ({issued_client!r}) and hit_client ({hit_client!r}) "
                "do not match."
            )
            _record_status("CLIENT_MISMATCH")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        if decoded["client_prefix"] != hit_client:
            canary_out["valid"] = False
            audit["enrichment_status"] = "CLIENT_MISMATCH"
            audit["detail"] = (
                f"Token-decoded client prefix ({decoded['client_prefix']!r}) disagrees with "
                f"canary hit_client ({hit_client!r})."
            )
            _record_status("CLIENT_MISMATCH")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        if len(distinct_full_clients) > 1:
            audit["enrichment_status"] = "CLIENT_MISMATCH"
            audit["detail"] = (
                f"Ambiguous 8-hex client prefix {hit_client!r} matches multiple distinct "
                f"16-hex request clients: {distinct_full_clients}."
            )
            _record_status("CLIENT_MISMATCH")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        if not matched_client_reqs:
            if parsed_reqs:
                audit["enrichment_status"] = "CLIENT_MISMATCH"
                audit["detail"] = (
                    f"No request records match canary client prefix {hit_client!r} "
                    f"(supplied requests belong to different client(s))."
                )
                _record_status("CLIENT_MISMATCH")
            else:
                audit["enrichment_status"] = "MISSING_ISSUANCE"
                audit["detail"] = "No request records supplied to resolve issuance provenance."
                _record_status("MISSING_ISSUANCE")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        # 5. Retrieval timestamp and retrieval request verification.
        if hit_ts is None:
            audit["enrichment_status"] = "MISSING_ISSUANCE"
            audit["detail"] = "Canary hit is missing a valid timezone-aware timestamp."
            _record_status("MISSING_ISSUANCE")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        ret_meta = req_by_id.get(retrieval_req_id) if retrieval_req_id is not None else None
        if retrieval_req_id is not None and ret_meta is not None:
            if not ret_meta["client"].startswith(hit_client):
                audit["enrichment_status"] = "CLIENT_MISMATCH"
                audit["detail"] = (
                    f"Retrieval request_id={retrieval_req_id} belongs to client "
                    f"{ret_meta['client']!r}, not canary hit_client {hit_client!r}."
                )
                _record_status("CLIENT_MISMATCH")
                enriched_canaries.append(canary_out)
                event_audits.append(audit)
                continue
            if ret_meta["ts"] is not None:
                effective_hit_ts = ret_meta["ts"]
            else:
                effective_hit_ts = hit_ts
        else:
            effective_hit_ts = hit_ts

        issued_epoch_s = decoded["issued_epoch_s"]
        hit_epoch_s = int(effective_hit_ts.timestamp())

        # Check delay_s consistency when integer delay_s is present.
        if isinstance(delay_s, int) and not isinstance(delay_s, bool):
            observed_delay_s = hit_epoch_s - issued_epoch_s
            if abs(observed_delay_s - delay_s) > 1:
                canary_out["valid"] = False
                audit["enrichment_status"] = "TOKEN_MISMATCH"
                audit["detail"] = (
                    f"Token-decoded epoch ({decoded['issued_ts']}) conflicts with recorded "
                    f"delay_s={delay_s} relative to hit_ts ({_iso_z(effective_hit_ts)})."
                )
                _record_status("TOKEN_MISMATCH")
                enriched_canaries.append(canary_out)
                event_audits.append(audit)
                continue

        # Token-level timestamp inversion check (issuance second strictly after hit second).
        if issued_epoch_s > hit_epoch_s:
            audit["enrichment_status"] = "TIMESTAMP_INVERSION"
            audit["detail"] = (
                f"Token-decoded issuance second ({decoded['issued_ts']}) is strictly after "
                f"retrieval timestamp ({_iso_z(effective_hit_ts)})."
            )
            _record_status("TIMESTAMP_INVERSION")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        # 6. Candidate issuing request resolution within the decoded issued_ts second.
        mapped_paths = norm_surface_paths.get(surface, [])
        audit["surface_path_filter_applied"] = bool(mapped_paths)

        in_second_candidates: list[dict[str, Any]] = []
        for rm in matched_client_reqs:
            if rm["method"] != "GET" or rm["status"] != 200 or rm["ts"] is None:
                continue
            if int(rm["ts"].timestamp()) != issued_epoch_s:
                continue
            if mapped_paths:
                if rm["path"] in mapped_paths or rm["path"].lower() in CONFIG_ISSUANCE_PATHS:
                    in_second_candidates.append(rm)
            else:
                if rm["path"].lower() in CONFIG_ISSUANCE_PATHS or rm["path"].startswith("/redacted/"):
                    in_second_candidates.append(rm)

        # Sort candidates strictly by timestamp (never row ID) for deterministic inspection.
        in_second_candidates.sort(key=lambda rm: (rm["ts"], str(rm["id"])))

        preceding = [rm for rm in in_second_candidates if rm["ts"] <= effective_hit_ts]
        inverted = [rm for rm in in_second_candidates if rm["ts"] > effective_hit_ts]

        audit["candidate_count"] = len(preceding)
        audit["candidate_request_ids"] = [rm["id"] for rm in preceding]

        if len(preceding) == 0:
            if inverted:
                audit["enrichment_status"] = "TIMESTAMP_INVERSION"
                audit["candidate_count"] = len(inverted)
                audit["candidate_request_ids"] = [rm["id"] for rm in inverted]
                audit["detail"] = (
                    f"Candidate issuing request(s) {audit['candidate_request_ids']} in "
                    f"issued_ts second ({decoded['issued_ts']}) occur AFTER retrieval "
                    f"timestamp ({_iso_z(effective_hit_ts)})."
                )
                _record_status("TIMESTAMP_INVERSION")
            else:
                audit["enrichment_status"] = "MISSING_ISSUANCE"
                audit["detail"] = (
                    f"No HTTP 200 GET issuing request matched client {hit_client!r} "
                    f"in decoded issued_ts second ({decoded['issued_ts']})."
                )
                _record_status("MISSING_ISSUANCE")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        if len(preceding) > 1:
            audit["enrichment_status"] = "AMBIGUOUS_CANDIDATES"
            audit["detail"] = (
                f"Found {len(preceding)} preceding HTTP 200 GET issuing candidates in "
                f"decoded issued_ts second ({decoded['issued_ts']}); refusing arbitrary "
                "selection to preserve safe abstention."
            )
            # Emit decoded issued_ts (provenance-verified) WITHOUT issuance_request_id so
            # frozen config_url.py independently observes the multi-candidate ambiguity and
            # returns ABSTAINED (AMBIGUOUS_OBSERVATION).
            canary_out["issued_ts"] = decoded["issued_ts"]
            _record_status("AMBIGUOUS_CANDIDATES")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        # Exactly 1 preceding candidate -> RESOLVED!
        chosen = preceding[0]
        if chosen["id"] is None:
            audit["enrichment_status"] = "MISSING_ISSUANCE"
            audit["detail"] = "Unique issuing candidate lacks a request id; refusing to fabricate issuance_request_id."
            _record_status("MISSING_ISSUANCE")
            enriched_canaries.append(canary_out)
            event_audits.append(audit)
            continue

        id_inverted = (
            isinstance(chosen["id"], int)
            and isinstance(retrieval_req_id, int)
            and chosen["id"] > retrieval_req_id
        )
        canary_out["issuance_request_id"] = chosen["id"]
        canary_out["issued_ts"] = decoded["issued_ts"]

        audit["enrichment_status"] = "RESOLVED"
        audit["resolved_issuance_request_id"] = chosen["id"]
        audit["resolved_issued_ts"] = decoded["issued_ts"]
        audit["request_id_inverted_vs_ts"] = id_inverted
        audit["detail"] = (
            f"Uniquely resolved issuance_request_id={chosen['id']} "
            f"(ts={_iso_z(chosen['ts'])}) for canary hit {hit_id} "
            f"(retrieval_request_id={retrieval_req_id}, id_inverted_vs_ts={id_inverted})."
        )
        _record_status("RESOLVED")
        enriched_canaries.append(canary_out)
        event_audits.append(audit)

    # Assemble canonical JSONL bytes.
    jsonl_lines = [
        json.dumps(r, sort_keys=True, separators=(",", ":"))
        for r in sanitized_reqs
    ] + [
        json.dumps(c, sort_keys=True, separators=(",", ":"))
        for c in enriched_canaries
    ]
    jsonl_bytes = ("\n".join(jsonl_lines) + ("\n" if jsonl_lines else "")).encode("utf-8")
    jsonl_sha256 = hashlib.sha256(jsonl_bytes).hexdigest()

    total_hits = len(event_audits)
    resolved_count = status_counts.get("RESOLVED", 0)
    unresolved_count = total_hits - resolved_count

    enrichment_report = {
        "schema": ENRICHMENT_SCHEMA_VERSION,
        "enrichment_provenance": {
            "read_only": True,
            "offline_signature_verified": False,
            "surface_mapping_source": mapping_source,
            "surface_issuing_paths": norm_surface_paths,
        },
        "input_counts": {
            "requests": len(sanitized_reqs),
            "canary_hits": total_hits,
        },
        "coverage_summary": {
            "total_canary_hits": total_hits,
            "resolved": resolved_count,
            "unresolved": unresolved_count,
            "coverage_rate": round(resolved_count / total_hits, 6) if total_hits else None,
            "status_counts": dict(sorted(status_counts.items())),
        },
        "events": event_audits,
        "jsonl_sha256": jsonl_sha256,
        "limitations": list(ENRICHMENT_LIMITATIONS),
    }
    return jsonl_bytes, seal(enrichment_report)


def enrich_and_detect(
    requests: Sequence[Mapping[str, Any]],
    canary_hits: Sequence[Mapping[str, Any]],
    *,
    surface_issuing_paths: Mapping[str, Sequence[str]] | None = None,
    surface_mapping_source: str | None = None,
    max_automated_latency_s: float = DEFAULT_MAX_AUTOMATED_LATENCY_S,
    operator_clients: tuple[str, ...] | list[str] | set[str] = (),
    operator_user_agents: tuple[str, ...] | list[str] | set[str] = (),
    retrieval_paths: tuple[str, ...] | list[str] | set[str] = DEFAULT_RETRIEVAL_PATHS,
) -> dict[str, Any]:
    """Run deterministic D1 provenance enrichment followed by the frozen detector unchanged."""
    jsonl_bytes, enrichment_report = enrich_d1_records(
        requests,
        canary_hits,
        surface_issuing_paths=surface_issuing_paths,
        surface_mapping_source=surface_mapping_source,
    )
    detection_report = analyze_config_url_retrieval(
        jsonl_bytes,
        max_automated_latency_s=max_automated_latency_s,
        operator_clients=operator_clients,
        operator_user_agents=operator_user_agents,
        retrieval_paths=retrieval_paths,
    )
    return seal(
        {
            "schema": PIPELINE_SCHEMA_VERSION,
            "enrichment": enrichment_report,
            "detection": detection_report,
        }
    )


def _load_rows(path: str) -> list[dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        if isinstance(data.get("rows"), list):
            return data["rows"]
        if isinstance(data.get("clients"), dict):
            rows: list[dict[str, Any]] = []
            for entry in data["clients"].values():
                if isinstance(entry, dict) and isinstance(entry.get("rows"), list):
                    rows.extend(entry["rows"])
            return rows
    raise ValueError(f"Unsupported D1 JSON structure in {path}")


def _parse_surface_path_args(items: Sequence[str]) -> dict[str, list[str]]:
    mapping: dict[str, list[str]] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"--surface-path must be formatted as SURFACE=PATH, got {item!r}")
        surface, path = item.split("=", 1)
        surface = surface.strip()
        path = path.strip()
        if not surface or not path:
            raise ValueError(f"Invalid --surface-path {item!r}")
        mapping.setdefault(surface, []).append(path)
    return mapping


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(
        prog="mcp-siu-d1-enrich",
        description="Read-only Cloudflare D1 provenance enrichment for frozen MCP-SIU config-URL detector.",
    )
    ap.add_argument("--requests", required=True, help="Path to raw D1 requests JSON file (read-only)")
    ap.add_argument("--canary-hits", required=True, help="Path to raw D1 canary_hits JSON file (read-only)")
    ap.add_argument(
        "--surface-path",
        action="append",
        default=[],
        help="Operator-supplied surface-to-path mapping as SURFACE=PATH (repeatable)",
    )
    ap.add_argument(
        "--surface-mapping-source",
        default=None,
        help="Provenance label for --surface-path mapping (e.g. operator_manifest_v1)",
    )
    ap.add_argument(
        "--write-jsonl",
        default=None,
        help="Optional output path to write sanitized config-url-retrieval-v1 JSONL",
    )
    ap.add_argument(
        "--run-detector",
        action="store_true",
        help="Run frozen analyze_config_url_retrieval() on enriched JSONL and emit combined sealed report",
    )
    ap.add_argument(
        "--max-latency-s",
        type=float,
        default=DEFAULT_MAX_AUTOMATED_LATENCY_S,
        help=f"Maximum automated latency in seconds (default: {DEFAULT_MAX_AUTOMATED_LATENCY_S})",
    )
    ap.add_argument(
        "--operator-client",
        action="append",
        default=[],
        help="Client ID or prefix to exclude as operator traffic (repeatable)",
    )
    ap.add_argument(
        "--operator-ua",
        action="append",
        default=[],
        help="User-Agent (or hmac: digest) to exclude as operator traffic (repeatable)",
    )
    args = ap.parse_args()

    reqs = _load_rows(args.requests)
    hits = _load_rows(args.canary_hits)
    surface_paths = _parse_surface_path_args(args.surface_path)

    jsonl_bytes, enrichment_report = enrich_d1_records(
        reqs,
        hits,
        surface_issuing_paths=surface_paths or None,
        surface_mapping_source=args.surface_mapping_source,
    )
    if args.write_jsonl:
        with open(args.write_jsonl, "wb") as out_f:
            out_f.write(jsonl_bytes)

    if args.run_detector:
        detection_report = analyze_config_url_retrieval(
            jsonl_bytes,
            max_automated_latency_s=args.max_latency_s,
            operator_clients=args.operator_client,
            operator_user_agents=args.operator_ua,
        )
        combined = seal(
            {
                "schema": PIPELINE_SCHEMA_VERSION,
                "enrichment": enrichment_report,
                "detection": detection_report,
            }
        )
        print(json.dumps(combined, indent=2, sort_keys=True))
        if detection_report["status"] != "ANALYZED":
            return 30
        return 10 if detection_report["findings"] else 0

    print(json.dumps(enrichment_report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
