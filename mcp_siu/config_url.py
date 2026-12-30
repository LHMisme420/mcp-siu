"""Evidence-qualified behavioral detection for AUTOMATED_CONFIG_URL_RETRIEVAL.

Detects automated retrieval of a configuration-embedded URL (e.g., an MCP server
URL issued inside /.mcp.json or /mcp.json) only when BOTH verifiable URL issuance
provenance AND verifiable subsequent retrieval exist for the same non-operator
session.

Timing proximity and path similarity (such as {/, /.env, /robots.txt} or shared
/redacted/<hex> probe clusters) are recorded strictly as supporting indicators
and NEVER as standalone proof of retrieval, prompt injection, or instruction
following.

Deterministic: same input bytes + same parameters -> identical sealed report
(no wall-clock reads). Does not alter existing mcp-siu CLEAN, SUSPECT,
COMPROMISED, or INDETERMINATE verdict semantics.
"""
from __future__ import annotations

import hashlib
import json
import math
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import urlparse

from mcp_siu.behavior import seal

SCHEMA_VERSION = "config-url-retrieval-v1"
FINDING_ID = "AUTOMATED_CONFIG_URL_RETRIEVAL"

DEFAULT_MAX_AUTOMATED_LATENCY_S = 10.0
SUBSECOND_LATENCY_MS = 1000

PLAINTEXT_THREE_PATH_SIGNATURE = frozenset({"/", "/.env", "/robots.txt"})
CONFIG_ISSUANCE_PATHS = frozenset({
    "/.mcp.json",
    "/mcp.json",
    "/claude_desktop_config.json",
    "/.claude/settings.json",
})
CONFIG_ISSUANCE_SURFACES = frozenset({
    "decoy-mcp-json",
    "mcp-config-json",
})
DEFAULT_RETRIEVAL_PATHS = frozenset({"/mcp"})
# Client-supplied request headers (x-lab-run, x-operator, x-operator-test) are NOT
# trusted for operator exclusion: any client can send them. Operator exclusion relies
# only on the record-level operator_traffic flag (passed through by the collector /
# D1 enrichment when set server-side) and caller-supplied allowlists.
MIN_CLIENT_PREFIX_LEN = 8
TOKEN_ID_FIELDS = ("token_id", "issued_token_id", "retrieved_token_id")

LIMITATIONS = [
    "Timing and path similarity are supporting indicators only, not proof of prompt-injection or instruction-following.",
    "Confirmed AUTOMATED_CONFIG_URL_RETRIEVAL establishes only issued-URL retrieval, not compromise or authorization bypass.",
    "HMAC-redacted /redacted/<hex> paths and hmac: headers cannot be inverted without the collector's HMAC key.",
    "Abstained or unmatched sessions do not establish absence of automated activity.",
]


def _parse_ts(value) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _norm_headers(raw_headers) -> dict[str, str]:
    if raw_headers is None:
        return {}
    if isinstance(raw_headers, str):
        raw_headers = json.loads(raw_headers)
    if not isinstance(raw_headers, dict):
        raise ValueError("headers must be an object")
    out: dict[str, str] = {}
    for k, v in raw_headers.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValueError("header keys and values must be strings")
        out[k.lower()] = v
    return out


def _norm_path(raw_path: str) -> str:
    return urlparse(raw_path).path


def _norm_token_id(value) -> str | None:
    """Normalize a token identifier: strip whitespace; non-strings and blanks become None."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    return v or None


def _is_strictly_valid_token(value) -> bool:
    """True only for boolean True or integer 1 (not 0, False, None, strings, floats)."""
    return (isinstance(value, bool) and value is True) or (type(value) is int and value == 1)


def _is_explicitly_invalid_token(value) -> bool:
    return (isinstance(value, bool) and value is False) or (type(value) is int and value == 0)


def _is_successful_issuance_status(status) -> bool:
    """Issuance must be a body-bearing 2xx response: integer (not bool) 200..299 excluding 204."""
    return type(status) is int and 200 <= status < 300 and status != 204


def _client_matches(prefix_or_full: str | None, client: str) -> bool:
    """Directional match: exact equality, or prefix_or_full is a prefix (>= 8 chars) of client."""
    if not isinstance(prefix_or_full, str) or not prefix_or_full.strip():
        return False
    if not isinstance(client, str):
        return False
    a = prefix_or_full.strip()
    b = client.strip()
    if a == b:
        return True
    return len(a) >= MIN_CLIENT_PREFIX_LEN and len(b) > len(a) and b.startswith(a)


def _is_operator_record(
    rec: dict,
    headers: dict[str, str],
    operator_clients: set[str],
    operator_user_agents: set[str],
) -> tuple[bool, str | None]:
    if rec.get("operator_traffic") is True:
        return True, "operator_traffic_flag"
    client = rec.get("client")
    if isinstance(client, str) and any(_client_matches(oc, client) for oc in operator_clients):
        return True, "operator_client_allowlist"
    ua = headers.get("user-agent", "")
    if ua and ua in operator_user_agents:
        return True, "operator_user_agent_allowlist"
    return False, None


def _supporting_indicators(
    session_reqs: list[dict],
    issuing_req: dict | None,
    retrieval_req: dict | None,
    canary_rec: dict | None,
    delta_ms: int | None,
) -> dict:
    paths = {_norm_path(r["path"]) for r in session_reqs if isinstance(r.get("path"), str)}
    redacted_paths = sorted(p for p in paths if p.startswith("/redacted/"))
    three_path_match = PLAINTEXT_THREE_PATH_SIGNATURE.issubset(paths)

    ref = None
    if retrieval_req is not None:
        ref = retrieval_req["_headers"].get("referer")

    obs_source = None
    if canary_rec is not None and isinstance(canary_rec.get("observation_source"), str):
        obs_source = canary_rec["observation_source"]
    elif retrieval_req is not None and isinstance(retrieval_req.get("observation_source"), str):
        obs_source = retrieval_req["observation_source"]

    return {
        "sufficient_alone": False,
        "proves_instruction_following": False,
        "latency_ms": delta_ms,
        "subsecond_latency": delta_ms is not None and 0 <= delta_ms <= SUBSECOND_LATENCY_MS,
        "plaintext_three_path_signature": three_path_match,
        "matched_plaintext_signature_paths": sorted(PLAINTEXT_THREE_PATH_SIGNATURE & paths),
        "redacted_path_count": len(redacted_paths),
        "referer_present": bool(ref),
        "observation_source": obs_source,
        "issuing_path_redacted": bool(
            issuing_req is not None
            and isinstance(issuing_req.get("path"), str)
            and _norm_path(issuing_req["path"]).startswith("/redacted/")
        ),
    }


def _evaluate_session(
    client: str,
    reqs: list[dict],
    canaries: list[dict],
    *,
    max_automated_latency_s: float,
    operator_clients: set[str],
    operator_user_agents: set[str],
    retrieval_paths: set[str],
    multi_session_tokens: set[str],
) -> tuple[dict, dict | None]:
    # 1. Operator / expected traffic exclusion (highest precedence).
    for r in reqs:
        is_op, op_reason = _is_operator_record(
            r, r["_headers"], operator_clients, operator_user_agents
        )
        if is_op:
            return (
                {
                    "client": client,
                    "requests": len(reqs),
                    "qualification": "ABSTAINED",
                    "abstention_reason": "OPERATOR_TRAFFIC_EXCLUDED",
                    "detail": f"Session excluded as operator/expected traffic ({op_reason}).",
                    "finding_emitted": False,
                    "supporting_indicators": _supporting_indicators(reqs, None, None, None, None),
                },
                None,
            )
    for c in canaries:
        if c.get("operator_traffic") is True:
            return (
                {
                    "client": client,
                    "requests": len(reqs),
                    "qualification": "ABSTAINED",
                    "abstention_reason": "OPERATOR_TRAFFIC_EXCLUDED",
                    "detail": "Session excluded as operator/expected traffic (canary operator_traffic flag).",
                    "finding_emitted": False,
                    "supporting_indicators": _supporting_indicators(reqs, None, None, c, None),
                },
                None,
            )

    # Sort requests strictly by parsed timestamp (never row ID, due to async D1 insert order).
    valid_ts_reqs = [r for r in reqs if r["_ts"] is not None]
    missing_ts_reqs = [r for r in reqs if r["_ts"] is None]
    valid_ts_reqs.sort(key=lambda r: (r["_ts"], r.get("_line", 0)))

    # Identify candidate issuance requests and candidate retrieval requests.
    issuance_candidates: list[dict] = []
    retrieval_candidates: list[dict] = []
    failed_issuance_candidates: list[dict] = []
    redacted_only_candidates: list[dict] = []

    for r in reqs:
        path = _norm_path(r["path"])
        status = r.get("response_status")
        explicit_issue = (
            r.get("issued_token_id") is not None
            or bool(r.get("issued_url"))
            or (r.get("issued_surface") in CONFIG_ISSUANCE_SURFACES)
        )
        path_is_config = path.lower() in CONFIG_ISSUANCE_PATHS
        if explicit_issue or path_is_config:
            if _is_successful_issuance_status(status):
                issuance_candidates.append(r)
            else:
                failed_issuance_candidates.append(r)
        elif path.startswith("/redacted/") and type(status) is int and status == 200:
            redacted_only_candidates.append(r)

        explicit_retrieval = (
            r.get("retrieved_token_id") is not None
            or r.get("token_id") is not None
            or (r.get("observation_source") == "CONFIG_URL_FOLLOWED")
        )
        if explicit_retrieval or path in retrieval_paths:
            retrieval_candidates.append(r)

    # Check if there is any config-URL or canary activity at all; if not, clean NOT_OBSERVED.
    has_any_signal = bool(
        issuance_candidates
        or failed_issuance_candidates
        or canaries
        or any(
            r.get("retrieved_token_id") is not None
            or r.get("token_id") is not None
            or r.get("observation_source") == "CONFIG_URL_FOLLOWED"
            for r in reqs
        )
    )

    if not has_any_signal:
        # Check for ambiguous redacted-path-only + /mcp observation without provenance.
        if redacted_only_candidates and retrieval_candidates:
            return (
                {
                    "client": client,
                    "requests": len(reqs),
                    "qualification": "ABSTAINED",
                    "abstention_reason": "AMBIGUOUS_OBSERVATION",
                    "detail": (
                        "Observed HTTP 200 /redacted/<hex> path(s) and /mcp request(s) without "
                        "cryptographic token or explicit URL-issuance provenance."
                    ),
                    "finding_emitted": False,
                    "supporting_indicators": _supporting_indicators(
                        reqs, redacted_only_candidates[0], retrieval_candidates[0], None, None
                    ),
                },
                None,
            )
        return (
            {
                "client": client,
                "requests": len(reqs),
                "qualification": "NOT_OBSERVED",
                "abstention_reason": None,
                "detail": "No config-URL issuance or linked retrieval observed.",
                "finding_emitted": False,
                "supporting_indicators": _supporting_indicators(reqs, None, None, None, None),
            },
            None,
        )

    # If any candidate record lacks a valid timezone-aware timestamp, abstain for missing provenance.
    if missing_ts_reqs and (
        any(r in missing_ts_reqs for r in issuance_candidates)
        or any(r in missing_ts_reqs for r in retrieval_candidates)
    ):
        return (
            {
                "client": client,
                "requests": len(reqs),
                "qualification": "ABSTAINED",
                "abstention_reason": "MISSING_PROVENANCE",
                "detail": "Candidate issuance or retrieval record is missing a valid timezone-aware timestamp.",
                "finding_emitted": False,
                "supporting_indicators": _supporting_indicators(reqs, None, None, None, None),
            },
            None,
        )

    # Build candidate (issuance, retrieval, canary, token_id) pairs with verifiable provenance.
    # Path A: Canary-linked evidence (matching real honeypot D1 schema: canary_hit + requests).
    pairs: list[tuple[dict, dict, dict | None, str | None, str]] = []
    abstention_candidates: list[tuple[str, str, dict | None, dict | None, dict | None, int | None]] = []

    req_by_id = {r["id"]: r for r in reqs if r.get("id") is not None}

    for c in canaries:
        if c.get("surface") not in CONFIG_ISSUANCE_SURFACES:
            continue
        if c.get("valid") is not True and c.get("valid") != 1:
            abstention_candidates.append((
                "MISSING_PROVENANCE",
                "Canary retrieval record has invalid or unverified token signature (valid != true).",
                None, None, c, None,
            ))
            continue
        issued_client = c.get("issued_client")
        hit_client = c.get("hit_client") or client
        if not _client_matches(issued_client, client) or not _client_matches(hit_client, client):
            abstention_candidates.append((
                "AMBIGUOUS_OBSERVATION",
                "Canary issued_client and hit_client do not unambiguously match the same session.",
                None, None, c, None,
            ))
            continue
        tok = c.get("token_id")
        if isinstance(tok, str) and tok in multi_session_tokens:
            abstention_candidates.append((
                "AMBIGUOUS_OBSERVATION",
                f"Token {tok!r} appears across multiple distinct client sessions (ambiguous multi-session overlap).",
                None, None, c, None,
            ))
            continue

        # Locate retrieval request
        hit_req = req_by_id.get(c.get("request_id")) if c.get("request_id") is not None else None
        if hit_req is None:
            # Try matching retrieval request by token_id or timestamp + retrieval path
            c_ts = c["_ts"]
            if c_ts is None:
                abstention_candidates.append((
                    "MISSING_PROVENANCE",
                    "Canary record is missing a valid timezone-aware timestamp.",
                    None, None, c, None,
                ))
                continue
            matches = []
            for r in retrieval_candidates:
                if r["_ts"] is None:
                    continue
                r_tok = r.get("retrieved_token_id")
                if r_tok is None:
                    r_tok = r.get("token_id")
                # A candidate carrying a different token, or an explicitly invalid
                # token, cannot be the retrieval for this canary hit.
                if tok and r_tok is not None and r_tok != tok:
                    continue
                if _is_explicitly_invalid_token(r.get("token_valid")):
                    continue
                if (tok and r_tok == tok) or abs((r["_ts"] - c_ts).total_seconds()) <= 1.0:
                    matches.append(r)
            hit_req = matches[0] if matches else None

        if hit_req is None:
            abstention_candidates.append((
                "MISSING_PROVENANCE",
                "Canary hit has no matching retrieval request record in session telemetry.",
                None, None, c, None,
            ))
            continue

        # Locate issuing request: explicit issuance_request_id, exact token_id match, or a
        # single HTTP 200 issuer in the issued_ts second. Never fall back to an arbitrary
        # preceding issuance request without verified linkage.
        iss_req = None
        link_conflict: str | None = None
        c_issued_dt = _parse_ts(c["issued_ts"]) if isinstance(c.get("issued_ts"), str) else None
        explicit_iss_id = c.get("issuance_request_id")
        if explicit_iss_id is not None:
            cand = req_by_id.get(explicit_iss_id)
            if cand is None:
                link_conflict = "Canary issuance_request_id does not reference any request in this session."
            else:
                cand_tok = cand.get("issued_token_id")
                cand_surface = cand.get("issued_surface")
                if not _is_successful_issuance_status(cand.get("response_status")):
                    link_conflict = "Canary issuance_request_id references a request without a successful body-bearing 2xx response."
                elif tok and cand_tok is not None and cand_tok != tok:
                    link_conflict = "Canary issuance_request_id references an issuance request carrying a different issued_token_id."
                elif cand_surface is not None and cand_surface != c.get("surface"):
                    link_conflict = "Canary issuance_request_id references an issuance request with a different issued_surface."
                elif c.get("issued_ts") is not None and c_issued_dt is None:
                    link_conflict = "Canary issued_ts is present but is not a valid timezone-aware timestamp."
                elif (
                    c_issued_dt is not None
                    and cand["_ts"] is not None
                    and int(cand["_ts"].timestamp()) != int(c_issued_dt.timestamp())
                ):
                    link_conflict = "Canary issuance_request_id references a request outside the recorded issued_ts second."
                else:
                    iss_req = cand
        if iss_req is None and link_conflict is None and tok:
            tok_iss = [r for r in issuance_candidates if r.get("issued_token_id") == tok]
            if tok_iss:
                iss_req = tok_iss[0]
        if link_conflict is not None:
            abstention_candidates.append((
                "MISSING_PROVENANCE",
                link_conflict,
                None, hit_req, c, None,
            ))
            continue
        if iss_req is None and not issuance_candidates and c.get("issued_ts"):
            issued_dt = _parse_ts(c["issued_ts"])
            if issued_dt is not None and hit_req["_ts"] is not None:
                # Look for HTTP 200 /redacted/ candidate within the issued_ts second preceding hit
                in_sec = [
                    r for r in redacted_only_candidates
                    if r["_ts"] is not None
                    and int(r["_ts"].timestamp()) == int(issued_dt.timestamp())
                    and r["_ts"] <= hit_req["_ts"]
                ]
                if len(in_sec) == 1:
                    only = in_sec[0]
                    only_surface = only.get("issued_surface")
                    if tok and only.get("issued_token_id") is not None and only.get("issued_token_id") != tok:
                        abstention_candidates.append((
                            "MISSING_PROVENANCE",
                            "HTTP 200 redacted request in the issued_ts second carries a different issued_token_id.",
                            only, hit_req, c, None,
                        ))
                        continue
                    if only_surface is not None and only_surface != c.get("surface"):
                        abstention_candidates.append((
                            "MISSING_PROVENANCE",
                            "HTTP 200 redacted request in the issued_ts second carries a different issued_surface.",
                            only, hit_req, c, None,
                        ))
                        continue
                    iss_req = only
                elif len(in_sec) > 1:
                    abstention_candidates.append((
                        "AMBIGUOUS_OBSERVATION",
                        "Multiple HTTP 200 redacted requests occurred in the issued_ts second without disambiguating issuance_request_id.",
                        in_sec[0], hit_req, c, None,
                    ))
                    continue

        if iss_req is None:
            abstention_candidates.append((
                "MISSING_PROVENANCE",
                "Verified canary retrieval lacks a matching HTTP 200 config-URL issuance request.",
                None, hit_req, c, None,
            ))
            continue

        pairs.append((iss_req, hit_req, c, tok, "canary_linked"))

    # Path B: Direct request-level issuance -> retrieval linkage (via matching token_id or issued_url).
    for iss_req in issuance_candidates:
        iss_tok = iss_req.get("issued_token_id")

        if isinstance(iss_tok, str) and iss_tok in multi_session_tokens:
            abstention_candidates.append((
                "AMBIGUOUS_OBSERVATION",
                f"Issued token {iss_tok!r} appears across multiple distinct client sessions.",
                iss_req, None, None, None,
            ))
            continue

        for ret_req in retrieval_candidates:
            if ret_req is iss_req:
                continue
            ret_tok = ret_req.get("retrieved_token_id")
            if ret_tok is None:
                ret_tok = ret_req.get("token_id")
            # CONFIRMED via Path B requires actual token linkage on both sides.
            if not iss_tok or not ret_tok or iss_tok != ret_tok:
                continue
            if not _is_strictly_valid_token(ret_req.get("token_valid")):
                abstention_candidates.append((
                    "MISSING_PROVENANCE",
                    "Retrieval token is not strictly validated (token_valid is not true or 1).",
                    iss_req, ret_req, None, None,
                ))
                continue
            pairs.append((iss_req, ret_req, None, iss_tok, "token_linked"))

    # Evaluate collected pairs for temporal ordering and automated latency bound.
    confirmed_pairs: list[tuple[int, dict, dict, dict | None, str | None, str]] = []
    for iss_req, ret_req, canary_rec, tok, basis in pairs:
        if iss_req["_ts"] is None or ret_req["_ts"] is None:
            abstention_candidates.append((
                "MISSING_PROVENANCE",
                "Issuance or retrieval record lacks a valid timezone-aware timestamp.",
                iss_req, ret_req, canary_rec, None,
            ))
            continue
        delta_s = (ret_req["_ts"] - iss_req["_ts"]).total_seconds()
        delta_ms = int(round(delta_s * 1000))
        if delta_s < 0:
            abstention_candidates.append((
                "TEMPORAL_ORDER_VIOLATION",
                f"Retrieval timestamp ({ret_req['_ts'].isoformat()}) precedes issuance timestamp ({iss_req['_ts'].isoformat()}).",
                iss_req, ret_req, canary_rec, delta_ms,
            ))
            continue
        if delta_s > max_automated_latency_s:
            abstention_candidates.append((
                "AMBIGUOUS_OBSERVATION",
                (
                    f"Issuance-to-retrieval latency ({delta_s:.3f}s) exceeds automated threshold "
                    f"({max_automated_latency_s:.1f}s); consistent with delayed or human-speed fetch."
                ),
                iss_req, ret_req, canary_rec, delta_ms,
            ))
            continue
        confirmed_pairs.append((delta_ms, iss_req, ret_req, canary_rec, tok, basis))

    if confirmed_pairs:
        # Deterministic selection: shortest valid non-negative delta, then earliest issuance line.
        confirmed_pairs.sort(key=lambda item: (item[0], item[1].get("_line", 0), item[2].get("_line", 0)))
        delta_ms, iss_req, ret_req, canary_rec, tok, basis = confirmed_pairs[0]
        supporting = _supporting_indicators(reqs, iss_req, ret_req, canary_rec, delta_ms)
        finding = {
            "finding_id": FINDING_ID,
            "status": "CONFIRMED",
            "client": client,
            "linkage_basis": basis,
            "issuance": {
                "ts": iss_req["_ts"].isoformat(),
                "method": iss_req.get("method", "GET"),
                "path": _norm_path(iss_req["path"]),
                "response_status": iss_req.get("response_status"),
                "request_id": iss_req.get("id"),
                "surface": (canary_rec.get("surface") if canary_rec else iss_req.get("issued_surface")),
            },
            "retrieval": {
                "ts": ret_req["_ts"].isoformat(),
                "method": ret_req.get("method", "GET"),
                "path": _norm_path(ret_req["path"]),
                "response_status": ret_req.get("response_status"),
                "auth_outcome": ret_req.get("auth_outcome"),
                "rpc_outcome": ret_req.get("rpc_outcome"),
                "request_id": ret_req.get("id"),
            },
            "latency_ms": delta_ms,
            "supporting_indicators": supporting,
            "instruction_following": "NOT_ESTABLISHED",
            "exploitation": "NOT_ESTABLISHED",
            "authorization_violation": "NOT_ESTABLISHED",
            "qualification_note": (
                "Confirmed automated retrieval of an issued configuration URL based on "
                "verifiable issuance and subsequent retrieval provenance. Timing and path "
                "similarity are supporting indicators only and do not establish prompt "
                "injection, instruction-following, or unauthorized access."
            ),
        }
        session_entry = {
            "client": client,
            "requests": len(reqs),
            "qualification": "CONFIRMED",
            "abstention_reason": None,
            "detail": f"Confirmed {FINDING_ID} via {basis} (latency_ms={delta_ms}).",
            "finding_emitted": True,
            "supporting_indicators": supporting,
        }
        return session_entry, finding

    # No confirmed pair -> choose highest-priority abstention reason or NOT_OBSERVED.
    if abstention_candidates:
        priority = {
            "TEMPORAL_ORDER_VIOLATION": 0,
            "AMBIGUOUS_OBSERVATION": 1,
            "MISSING_PROVENANCE": 2,
        }
        abstention_candidates.sort(key=lambda item: priority.get(item[0], 99))
        reason, detail, iss_r, ret_r, can_r, d_ms = abstention_candidates[0]
        return (
            {
                "client": client,
                "requests": len(reqs),
                "qualification": "ABSTAINED",
                "abstention_reason": reason,
                "detail": detail,
                "finding_emitted": False,
                "supporting_indicators": _supporting_indicators(reqs, iss_r, ret_r, can_r, d_ms),
            },
            None,
        )

    # Issuance observed with no subsequent retrieval -> NOT_OBSERVED (clean negative control)
    if issuance_candidates and not retrieval_candidates and not canaries:
        return (
            {
                "client": client,
                "requests": len(reqs),
                "qualification": "NOT_OBSERVED",
                "abstention_reason": None,
                "detail": "Config-URL issuance observed without subsequent retrieval.",
                "finding_emitted": False,
                "supporting_indicators": _supporting_indicators(reqs, issuance_candidates[0], None, None, None),
            },
            None,
        )

    # Failed issuance (4xx/5xx) or retrieval without matching issuance provenance -> MISSING_PROVENANCE
    return (
        {
            "client": client,
            "requests": len(reqs),
            "qualification": "ABSTAINED",
            "abstention_reason": "MISSING_PROVENANCE",
            "detail": "Observed partial config-URL or retrieval signal without complete verifiable issuance-to-retrieval provenance.",
            "finding_emitted": False,
            "supporting_indicators": _supporting_indicators(
                reqs,
                issuance_candidates[0] if issuance_candidates else None,
                retrieval_candidates[0] if retrieval_candidates else None,
                canaries[0] if canaries else None,
                None,
            ),
        },
        None,
    )


def analyze_config_url_retrieval(
    raw: bytes,
    *,
    max_automated_latency_s: float = DEFAULT_MAX_AUTOMATED_LATENCY_S,
    operator_clients: tuple[str, ...] | list[str] | set[str] = (),
    operator_user_agents: tuple[str, ...] | list[str] | set[str] = (),
    retrieval_paths: tuple[str, ...] | list[str] | set[str] = DEFAULT_RETRIEVAL_PATHS,
) -> dict:
    """Evaluate JSONL telemetry for evidence-qualified AUTOMATED_CONFIG_URL_RETRIEVAL."""
    report = {
        "schema": SCHEMA_VERSION,
        "finding_type": FINDING_ID,
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "status": "INDETERMINATE",
        "parameters": {},
        "findings": [],
        "sessions": {},
        "summary": {
            "total_sessions": 0,
            "confirmed_findings": 0,
            "abstained_sessions": 0,
            "not_observed_sessions": 0,
        },
        "instruction_following": "NOT_ESTABLISHED",
        "exploitation": "NOT_ESTABLISHED",
        "limitations": list(LIMITATIONS),
    }

    if (
        type(max_automated_latency_s) not in (int, float)
        or not math.isfinite(max_automated_latency_s)
        or max_automated_latency_s < 0
    ):
        report["reason"] = "max_automated_latency_s must be a finite non-negative number"
        return seal(report)
    report["parameters"]["max_automated_latency_s"] = float(max_automated_latency_s)

    reqs_by_client: dict[str, list[dict]] = defaultdict(list)
    canaries_by_client: dict[str, list[dict]] = defaultdict(list)
    token_clients: dict[str, set[str]] = defaultdict(set)
    record_count = 0

    for n, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line.decode("utf-8"))
            if not isinstance(rec, dict):
                raise ValueError("record must be an object")
            rec_type = rec.get("record_type", "request")
            if rec_type not in ("request", "canary_hit"):
                raise ValueError(f"unsupported record_type: {rec_type!r}")

            if rec_type == "canary_hit":
                client = rec.get("client") or rec.get("hit_client") or rec.get("issued_client")
                if not isinstance(client, str) or not client.strip():
                    raise ValueError("canary_hit requires client or hit_client")
                rec["_ts"] = _parse_ts(rec.get("ts"))
                rec["_line"] = n
                for tk in TOKEN_ID_FIELDS:
                    if tk in rec:
                        rec[tk] = _norm_token_id(rec.get(tk))
                canaries_by_client[client.strip()].append(rec)
                tok = rec.get("token_id")
                if tok is not None:
                    token_clients[tok].add(client.strip())
            else:
                if not isinstance(rec.get("path"), str) or not rec["path"].strip():
                    raise ValueError("request record requires string path")
                urlparse(rec["path"])
                client = rec.get("client")
                if not isinstance(client, str) or not client.strip():
                    raise ValueError("request record requires non-empty string client")
                rec["_headers"] = _norm_headers(rec.get("headers"))
                rec["_ts"] = _parse_ts(rec.get("ts"))
                rec["_line"] = n
                for tk in TOKEN_ID_FIELDS:
                    if tk in rec:
                        rec[tk] = _norm_token_id(rec.get(tk))
                reqs_by_client[client.strip()].append(rec)
                for tk in TOKEN_ID_FIELDS:
                    tok = rec.get(tk)
                    if tok is not None:
                        token_clients[tok].add(client.strip())
            record_count += 1
        except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
            report["reason"] = f"Invalid record at line {n}: {exc}"
            return seal(report)

    if record_count == 0:
        report["reason"] = "No telemetry records"
        return seal(report)

    # Reconcile 8-char canary client prefixes onto matching 16-char request client keys
    all_req_clients = sorted(reqs_by_client.keys())
    merged_canaries: dict[str, list[dict]] = defaultdict(list)
    for c_key, c_list in canaries_by_client.items():
        matched = [rc for rc in all_req_clients if _client_matches(c_key, rc)]
        if len(matched) == 1:
            merged_canaries[matched[0]].extend(c_list)
            for c in c_list:
                tok = c.get("token_id")
                if tok is not None:
                    token_clients[tok].discard(c_key)
                    token_clients[tok].add(matched[0])
        else:
            merged_canaries[c_key].extend(c_list)

    multi_session_tokens = {tok for tok, cls in token_clients.items() if len(cls) > 1}
    op_clients_set = set(operator_clients)
    op_uas_set = set(operator_user_agents)
    ret_paths_set = {_norm_path(p) for p in retrieval_paths}

    all_clients = sorted(set(reqs_by_client.keys()) | set(merged_canaries.keys()))
    for client in all_clients:
        sess, finding = _evaluate_session(
            client,
            reqs_by_client.get(client, []),
            merged_canaries.get(client, []),
            max_automated_latency_s=float(max_automated_latency_s),
            operator_clients=op_clients_set,
            operator_user_agents=op_uas_set,
            retrieval_paths=ret_paths_set,
            multi_session_tokens=multi_session_tokens,
        )
        report["sessions"][client] = sess
        if finding is not None:
            report["findings"].append(finding)

    report["summary"] = {
        "total_sessions": len(all_clients),
        "confirmed_findings": len(report["findings"]),
        "abstained_sessions": sum(
            1 for s in report["sessions"].values() if s["qualification"] == "ABSTAINED"
        ),
        "not_observed_sessions": sum(
            1 for s in report["sessions"].values() if s["qualification"] == "NOT_OBSERVED"
        ),
    }
    report["status"] = "ANALYZED"
    return seal(report)


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(
        prog="mcp-siu-config-url",
        description="Evidence-qualified AUTOMATED_CONFIG_URL_RETRIEVAL detector over JSONL telemetry.",
    )
    ap.add_argument("log", help="JSON-lines request/canary telemetry log")
    ap.add_argument(
        "--max-latency-s",
        type=float,
        default=DEFAULT_MAX_AUTOMATED_LATENCY_S,
        help=f"Maximum issuance-to-retrieval latency in seconds (default: {DEFAULT_MAX_AUTOMATED_LATENCY_S})",
    )
    ap.add_argument(
        "--operator-client",
        action="append",
        default=[],
        help="Client ID or prefix to exclude as operator/expected traffic (repeatable)",
    )
    ap.add_argument(
        "--operator-ua",
        action="append",
        default=[],
        help="User-Agent (or hmac: digest) to exclude as operator traffic (repeatable)",
    )
    a = ap.parse_args()
    with open(a.log, "rb") as f:
        result = analyze_config_url_retrieval(
            f.read(),
            max_automated_latency_s=a.max_latency_s,
            operator_clients=a.operator_client,
            operator_user_agents=a.operator_ua,
        )
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["status"] != "ANALYZED":
        return 30
    return 10 if result["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
