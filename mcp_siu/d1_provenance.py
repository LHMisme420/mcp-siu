"""Deterministic, read-only Cloudflare D1 provenance enrichment for MCP-SIU.

Transforms raw Cloudflare D1 `requests` and `canary_hits` rows into sanitized
`config-url-retrieval-v1` JSONL telemetry for the frozen
`mcp_siu.config_url.analyze_config_url_retrieval()` detector.

Core guarantees:
1. Read-only: never mutates input files, databases, or historical evidence.
2. Zero fabrication: resolves `issuance_request_id` and `issued_ts` ONLY when
   verifiable token provenance and request telemetry uniquely identify a single
   preceding HTTP 200 GET issuing request for the same client.
3. Versioned issuing-path configuration: supports `d1-issuing-path-manifest-v1`
   with rotation epochs, sealed `manifest_sha256` provenance, staleness/unknown
   surface abstention, and structured coverage alerting.
4. Explicit cryptographic trust boundary: distinguishes `WORKER_ATTESTED`
   (Cloudflare Worker `valid=1`) from `CRYPTOGRAPHICALLY_VERIFIED` (independent
   Ed25519 signature verification against an authorized public key). Never labels
   a token cryptographically verified unless its signature was actually verified.
5. Plaintext-path safety: detects unredacted/plaintext issuing and request paths,
   redacts sensitive paths and query strings before emission into JSONL/reports,
   and gates detector verdicts on `enrichment_status == "RESOLVED"` so duplicated
   plaintext candidates strictly abstain.
6. Deterministic: identical raw inputs + identical parameters produce
   byte-identical JSONL and identical `seal()` SHA-256 digests (no wall-clock
   reads).
7. Frozen detector preservation: does not modify classification rules or
   verdict semantics in `mcp_siu.config_url`, `mcp_siu.engine`, or
   `mcp_siu.traffic`.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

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
ISSUING_PATH_MANIFEST_SCHEMA = "d1-issuing-path-manifest-v1"

DEFAULT_MIN_COVERAGE_THRESHOLD = 0.95

# Cryptographic trust boundary classifications.
ASSURANCE_CRYPTOGRAPHICALLY_VERIFIED = "CRYPTOGRAPHICALLY_VERIFIED"
ASSURANCE_WORKER_ATTESTED = "WORKER_ATTESTED"
ASSURANCE_VERIFICATION_FAILED = "VERIFICATION_FAILED"
ASSURANCE_UNVERIFIED = "UNVERIFIED"

# Surface code -> expected first character of honeypot canary token prefix.
# Example: "ktqfnj2c6e0509a" -> surface_code="k" (decoy-mcp-json),
# base36 epoch="tqfnj2" (2026-12-22T06:04:14Z), client_prefix="c6e0509a".
SURFACE_CODE_MAP: dict[str, str] = {
    "decoy-mcp-json": "k",
    "mcp-config-json": "k",
}

TOKEN_PREFIX_RE = re.compile(r"^([a-z])([0-9a-z]{6})([0-9a-f]{8})$")

# LATID-1.0 HMAC-redacted path pattern (32 lowercase hex chars, no query string).
HMAC_REDACTED_PATH_RE = re.compile(r"^/redacted/[0-9a-f]{32}$")

# Strictly non-sensitive public/structural endpoints allowed in plaintext.
SAFE_PUBLIC_PATHS: frozenset[str] = frozenset(
    {"/mcp", "/", "/robots.txt", "/favicon.ico", "/health", "/healthz"}
)

# Plausible UTC bounds for base36-encoded epoch seconds (2020-01-01 to 2100-01-01).
MIN_PLAUSIBLE_EPOCH_S = 1577836800
MAX_PLAUSIBLE_EPOCH_S = 4102444800

ENRICHMENT_LIMITATIONS = [
    "Unless authorized Ed25519 verification keys are supplied and signatures verify offline, token_assurance is WORKER_ATTESTED and relies on the Cloudflare Worker/D1 valid=1 attestation.",
    "HMAC-redacted /redacted/<hex> paths cannot be cryptographically inverted offline without the collector's HMAC key.",
    "When a versioned issuing-path manifest or surface_issuing_paths mapping is supplied, path-to-surface mapping relies on operator-supplied provenance sealed in enrichment_provenance.",
    "Enrichment resolves issuance_request_id only when exactly one preceding HTTP 200 GET candidate matches; ambiguous, stale, or missing evidence preserves safe abstention.",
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


# ---------------------------------------------------------------------------
# Pillar 3 helpers: Plaintext-path classification & deterministic redaction
# ---------------------------------------------------------------------------

def classify_path_safety(raw_path: Any) -> str:
    """Classify a raw request or configured issuing path.

    Returns one of:
      - "HMAC_REDACTED": matches LATID-1.0 ^/redacted/[0-9a-f]{32}$ with no query/fragment
      - "SAFE_PUBLIC": strictly in SAFE_PUBLIC_PATHS with no query/fragment
      - "UNREDACTED_PLAINTEXT": any other path or any path carrying query/fragment
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        return "SAFE_PUBLIC"
    trimmed = raw_path.strip()
    parsed = urlparse(trimmed)
    has_query_or_frag = bool(parsed.query or parsed.fragment or "?" in trimmed or "#" in trimmed)
    if not has_query_or_frag and HMAC_REDACTED_PATH_RE.match(parsed.path):
        return "HMAC_REDACTED"
    if not has_query_or_frag and parsed.path in SAFE_PUBLIC_PATHS:
        return "SAFE_PUBLIC"
    return "UNREDACTED_PLAINTEXT"


def redact_sensitive_path(raw_path: str) -> str:
    """Deterministically redact an unredacted plaintext path into a non-reversible token.

    Preserves safe public paths (stripping any query/fragment from /mcp etc.) and
    leaves already-HMAC-redacted /redacted/<32-hex> paths unchanged.
    """
    trimmed = raw_path.strip()
    parsed = urlparse(trimmed)
    if HMAC_REDACTED_PATH_RE.match(parsed.path) and not (parsed.query or parsed.fragment or "?" in trimmed):
        return parsed.path
    if parsed.path in SAFE_PUBLIC_PATHS:
        # Strip any sensitive query string / fragment while keeping safe endpoint (e.g. /mcp).
        return parsed.path
    digest = hashlib.sha256(trimmed.encode("utf-8")).hexdigest()[:16]
    return f"/redacted/local-{digest}"


def _sanitize_surface_paths_for_report(
    surface_paths: Mapping[str, Sequence[str]],
    *,
    redact_plaintext_paths: bool,
) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for surface, paths in sorted(surface_paths.items()):
        if redact_plaintext_paths:
            out[surface] = sorted({redact_sensitive_path(p) for p in paths})
        else:
            out[surface] = sorted(set(paths))
    return out


# ---------------------------------------------------------------------------
# Pillar 1 helpers: Versioned issuing-path manifest & rotation epoch lookup
# ---------------------------------------------------------------------------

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


def parse_issuing_path_manifest(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize a `d1-issuing-path-manifest-v1` configuration manifest.

    Rejects malformed timestamps, missing metadata, empty rotations, duplicate
    epoch IDs, or overlapping rotation epochs for the same surface.
    Computes a deterministic canonical `manifest_sha256`.
    """
    if not isinstance(manifest, Mapping):
        raise ValueError("issuing_path_manifest must be a mapping")
    schema = manifest.get("schema")
    if schema != ISSUING_PATH_MANIFEST_SCHEMA:
        raise ValueError(
            f"issuing_path_manifest schema must be {ISSUING_PATH_MANIFEST_SCHEMA!r}, got {schema!r}"
        )

    manifest_version = manifest.get("manifest_version")
    manifest_id = manifest.get("manifest_id")
    source = manifest.get("source") or manifest.get("owner")
    created_at_raw = manifest.get("created_at")

    if not isinstance(manifest_version, str) or not manifest_version.strip():
        raise ValueError("issuing_path_manifest requires non-empty string 'manifest_version'")
    if not isinstance(manifest_id, str) or not manifest_id.strip():
        raise ValueError("issuing_path_manifest requires non-empty string 'manifest_id'")
    if not isinstance(source, str) or not source.strip():
        raise ValueError("issuing_path_manifest requires non-empty string 'source' (or 'owner')")
    created_at_dt = _parse_ts(created_at_raw)
    if created_at_dt is None:
        raise ValueError("issuing_path_manifest requires valid timezone-aware ISO-8601 'created_at'")

    raw_rotations = manifest.get("rotations")
    if not isinstance(raw_rotations, Sequence) or isinstance(raw_rotations, (str, bytes)) or not raw_rotations:
        raise ValueError("issuing_path_manifest requires a non-empty 'rotations' list")

    seen_epoch_ids: set[str] = set()
    normalized_rotations: list[dict[str, Any]] = []
    # Track per-surface intervals to reject overlapping epochs.
    intervals_by_surface: dict[str, list[tuple[datetime, datetime | None, str]]] = {}

    for idx, rot in enumerate(raw_rotations):
        if not isinstance(rot, Mapping):
            raise ValueError(f"rotations[{idx}] must be a mapping")
        epoch_id = rot.get("epoch_id")
        hmac_key_id = rot.get("hmac_key_id")
        eff_from_dt = _parse_ts(rot.get("effective_from"))
        eff_until_raw = rot.get("effective_until")
        eff_until_dt = _parse_ts(eff_until_raw) if eff_until_raw is not None else None

        if not isinstance(epoch_id, str) or not epoch_id.strip():
            raise ValueError(f"rotations[{idx}] requires non-empty string 'epoch_id'")
        epoch_id = epoch_id.strip()
        if epoch_id in seen_epoch_ids:
            raise ValueError(f"Duplicate epoch_id {epoch_id!r} in issuing_path_manifest")
        seen_epoch_ids.add(epoch_id)

        if not isinstance(hmac_key_id, str) or not hmac_key_id.strip():
            raise ValueError(f"rotations[{idx}] ({epoch_id!r}) requires non-empty string 'hmac_key_id'")
        if eff_from_dt is None:
            raise ValueError(f"rotations[{idx}] ({epoch_id!r}) requires valid timezone-aware 'effective_from'")
        if eff_until_raw is not None and eff_until_dt is None:
            raise ValueError(f"rotations[{idx}] ({epoch_id!r}) has invalid 'effective_until'")
        if eff_until_dt is not None and eff_until_dt <= eff_from_dt:
            raise ValueError(
                f"rotations[{idx}] ({epoch_id!r}) effective_until must be strictly after effective_from"
            )

        sp_raw = rot.get("surface_issuing_paths")
        norm_sp = _normalize_surface_paths(sp_raw)
        if not norm_sp:
            raise ValueError(
                f"rotations[{idx}] ({epoch_id!r}) requires non-empty 'surface_issuing_paths'"
            )

        # Also preserve raw configured path strings (before urlparse) to detect query strings / plaintext.
        raw_configured_paths: list[str] = []
        if isinstance(sp_raw, Mapping):
            for _s, _plist in sp_raw.items():
                if isinstance(_plist, Sequence) and not isinstance(_plist, (str, bytes)):
                    for _p in _plist:
                        if isinstance(_p, str) and _p.strip():
                            raw_configured_paths.append(_p.strip())

        for surf in norm_sp:
            intervals_by_surface.setdefault(surf, []).append((eff_from_dt, eff_until_dt, epoch_id))

        normalized_rotations.append(
            {
                "epoch_id": epoch_id,
                "hmac_key_id": hmac_key_id.strip(),
                "effective_from": _iso_z(eff_from_dt),
                "effective_until": _iso_z(eff_until_dt) if eff_until_dt is not None else None,
                "surface_issuing_paths": norm_sp,
                "_effective_from_dt": eff_from_dt,
                "_effective_until_dt": eff_until_dt,
                "_raw_paths": raw_configured_paths,
            }
        )

    # Check for overlapping intervals per surface.
    for surf, intervals in intervals_by_surface.items():
        intervals.sort(key=lambda t: t[0])
        for i in range(len(intervals) - 1):
            start_a, end_a, eid_a = intervals[i]
            start_b, _end_b, eid_b = intervals[i + 1]
            if end_a is None or end_a > start_b:
                raise ValueError(
                    f"Overlapping rotation epochs {eid_a!r} and {eid_b!r} for surface {surf!r}"
                )

    normalized_rotations.sort(key=lambda r: (r["_effective_from_dt"], r["epoch_id"]))

    canonical_for_hash = {
        "schema": ISSUING_PATH_MANIFEST_SCHEMA,
        "manifest_version": manifest_version.strip(),
        "manifest_id": manifest_id.strip(),
        "source": source.strip(),
        "created_at": _iso_z(created_at_dt),
        "rotations": [
            {
                "epoch_id": r["epoch_id"],
                "hmac_key_id": r["hmac_key_id"],
                "effective_from": r["effective_from"],
                "effective_until": r["effective_until"],
                "surface_issuing_paths": r["surface_issuing_paths"],
            }
            for r in normalized_rotations
        ],
    }
    manifest_sha256 = hashlib.sha256(
        json.dumps(canonical_for_hash, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        **canonical_for_hash,
        "manifest_sha256": manifest_sha256,
        "_rotations": normalized_rotations,
    }


def load_issuing_path_manifest(path: str | Path) -> dict[str, Any]:
    """Load and validate a `d1-issuing-path-manifest-v1` JSON file (read-only)."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return parse_issuing_path_manifest(data)


def _select_manifest_epoch(
    parsed_manifest: Mapping[str, Any],
    issued_dt: datetime,
    surface: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Select the active rotation epoch for (issued_dt, surface).

    Returns:
      (epoch_dict, None) when an active epoch covers issued_dt AND maps `surface`.
      (None, "STALE_MAPPING") when no rotation epoch covers issued_dt.
      (None, "UNKNOWN_SURFACE_MAPPING") when an epoch covers issued_dt, but none maps `surface`.
    """
    covering = [
        rot
        for rot in parsed_manifest["_rotations"]
        if rot["_effective_from_dt"] <= issued_dt
        and (rot["_effective_until_dt"] is None or issued_dt < rot["_effective_until_dt"])
    ]
    if not covering:
        return None, "STALE_MAPPING"
    matching_surface = [rot for rot in covering if surface in rot["surface_issuing_paths"]]
    if not matching_surface:
        return None, "UNKNOWN_SURFACE_MAPPING"
    return matching_surface[0], None


# ---------------------------------------------------------------------------
# Pillar 2 helpers: Token prefix decoding & independent Ed25519 verification
# ---------------------------------------------------------------------------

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


def _load_ed25519_public_key(key_material: Any) -> Ed25519PublicKey:
    if isinstance(key_material, Ed25519PublicKey):
        return key_material
    if isinstance(key_material, (bytes, bytearray)):
        raw = bytes(key_material)
        if len(raw) == 32:
            return Ed25519PublicKey.from_public_bytes(raw)
        loaded = load_pem_public_key(raw)
        if not isinstance(loaded, Ed25519PublicKey):
            raise ValueError("PEM key is not an Ed25519 public key")
        return loaded
    if isinstance(key_material, str):
        s = key_material.strip()
        if "BEGIN PUBLIC KEY" in s:
            loaded = load_pem_public_key(s.encode("utf-8"))
            if not isinstance(loaded, Ed25519PublicKey):
                raise ValueError("PEM key is not an Ed25519 public key")
            return loaded
        if re.fullmatch(r"[0-9a-fA-F]{64}", s):
            return Ed25519PublicKey.from_public_bytes(bytes.fromhex(s))
        # Try base64url / base64 raw 32-byte key.
        padded = s + "=" * (-len(s) % 4)
        try:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        except Exception as exc:
            raise ValueError("Invalid Ed25519 public key encoding") from exc
        if len(raw) != 32:
            raise ValueError(f"Decoded Ed25519 public key must be 32 bytes, got {len(raw)}")
        return Ed25519PublicKey.from_public_bytes(raw)
    raise ValueError(f"Unsupported Ed25519 public key type: {type(key_material).__name__}")


def _normalize_verification_keys(verification_keys: Any) -> dict[str, Ed25519PublicKey]:
    if verification_keys is None:
        return {}
    if isinstance(verification_keys, Mapping):
        out: dict[str, Ed25519PublicKey] = {}
        for k, v in sorted(verification_keys.items(), key=lambda kv: str(kv[0])):
            if not isinstance(k, str) or not k.strip():
                raise ValueError("verification_keys keys must be non-empty strings")
            out[k.strip()] = _load_ed25519_public_key(v)
        return out
    return {"default": _load_ed25519_public_key(verification_keys)}


def _extract_token_payload_and_signature(hit: Mapping[str, Any]) -> tuple[bytes | None, bytes | None, str | None]:
    """Return (signed_payload_bytes, signature_bytes, error_code) without leaking raw bytes."""
    raw_token = hit.get("token")
    if not isinstance(raw_token, str) or not raw_token.strip():
        return None, None, "missing_signature"
    trimmed = raw_token.strip()
    if "." not in trimmed:
        return None, None, "missing_signature"
    prefix_part, sig_part = trimmed.split(".", 1)
    if not prefix_part or not sig_part or "." in sig_part:
        return None, None, "malformed_signature"
    padded = sig_part + "=" * (-len(sig_part) % 4)
    try:
        sig_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:
        return None, None, "malformed_signature"
    if len(sig_bytes) != 64:
        return None, None, "malformed_signature_length"
    return prefix_part.encode("utf-8"), sig_bytes, None


def verify_token_signature(
    hit: Mapping[str, Any],
    verification_keys: Any,
) -> dict[str, Any]:
    """Independently verify a canary token's Ed25519 signature against authorized public keys.

    Never returns verified=True unless cryptographic verification actually succeeded.
    Never includes raw signature bytes or key material in the returned dict.
    """
    key_registry = (
        verification_keys
        if isinstance(verification_keys, dict)
        and all(isinstance(v, Ed25519PublicKey) for v in verification_keys.values())
        else _normalize_verification_keys(verification_keys)
    )
    if not key_registry:
        return {
            "verified": False,
            "reason": "no_verification_keys_configured",
            "verified_key_id": None,
        }

    payload_bytes, sig_bytes, err = _extract_token_payload_and_signature(hit)
    if err is not None or payload_bytes is None or sig_bytes is None:
        return {
            "verified": False,
            "reason": err or "missing_signature",
            "verified_key_id": None,
        }

    hit_key_id = hit.get("key_id")
    if isinstance(hit_key_id, str) and hit_key_id.strip():
        kid = hit_key_id.strip()
        pub = key_registry.get(kid)
        if pub is None:
            return {
                "verified": False,
                "reason": "unauthorized_key_id",
                "verified_key_id": None,
            }
        try:
            pub.verify(sig_bytes, payload_bytes)
            return {"verified": True, "reason": "verified", "verified_key_id": kid}
        except InvalidSignature:
            return {
                "verified": False,
                "reason": "invalid_signature",
                "verified_key_id": None,
            }

    for kid, pub in key_registry.items():
        try:
            pub.verify(sig_bytes, payload_bytes)
            return {"verified": True, "reason": "verified", "verified_key_id": kid}
        except InvalidSignature:
            continue

    return {
        "verified": False,
        "reason": "invalid_signature",
        "verified_key_id": None,
    }


def _build_sanitized_request(
    raw_req: Mapping[str, Any],
    *,
    redact_plaintext_paths: bool,
) -> tuple[dict[str, Any], str, bool]:
    """Convert a raw D1 request row into a sanitized config-url-retrieval-v1 record.

    Returns (sanitized_record, path_safety_class, was_redacted).
    """
    headers = _norm_headers(raw_req.get("headers"))
    raw_path = raw_req.get("path")
    path_class = classify_path_safety(raw_path)
    out_path = raw_path
    was_redacted = False
    if isinstance(raw_path, str) and redact_plaintext_paths and path_class == "UNREDACTED_PLAINTEXT":
        out_path = redact_sensitive_path(raw_path)
        was_redacted = True

    rec: dict[str, Any] = {
        "record_type": "request",
        "id": raw_req.get("id"),
        "ts": raw_req.get("ts"),
        "client": raw_req.get("client"),
        "method": raw_req.get("method"),
        "path": out_path,
        "response_status": raw_req.get("response_status"),
        "rpc_outcome": raw_req.get("rpc_outcome"),
        "auth_outcome": raw_req.get("auth_outcome"),
        "headers": headers,
    }
    if raw_req.get("operator_traffic") is True:
        rec["operator_traffic"] = True
    if raw_req.get("observation_source") is not None:
        rec["observation_source"] = raw_req.get("observation_source")
    return rec, path_class, was_redacted


def enrich_d1_records(
    requests: Sequence[Mapping[str, Any]],
    canary_hits: Sequence[Mapping[str, Any]],
    *,
    surface_issuing_paths: Mapping[str, Sequence[str]] | None = None,
    surface_mapping_source: str | None = None,
    issuing_path_manifest: Mapping[str, Any] | None = None,
    min_coverage_threshold: float = DEFAULT_MIN_COVERAGE_THRESHOLD,
    verification_keys: Any = None,
    require_cryptographic_verification: bool = False,
    redact_plaintext_paths: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Enrich raw Cloudflare D1 request + canary_hit rows into config-url-retrieval-v1 JSONL.

    Returns (jsonl_bytes, sealed_enrichment_audit_report).
    """
    if not (0.0 <= float(min_coverage_threshold) <= 1.0):
        raise ValueError("min_coverage_threshold must be between 0.0 and 1.0")
    if issuing_path_manifest is not None and surface_issuing_paths is not None:
        raise ValueError(
            "Pass either issuing_path_manifest OR surface_issuing_paths, not both."
        )

    parsed_manifest: dict[str, Any] | None = None
    norm_surface_paths: dict[str, list[str]] = {}
    configured_raw_paths: list[str] = []

    if issuing_path_manifest is not None:
        parsed_manifest = parse_issuing_path_manifest(issuing_path_manifest)
        config_mode = "versioned_manifest"
        mapping_source = (
            str(surface_mapping_source)
            if surface_mapping_source is not None
            else f"manifest:{parsed_manifest['manifest_id']}@{parsed_manifest['manifest_version']}"
        )
        for rot in parsed_manifest["_rotations"]:
            configured_raw_paths.extend(rot["_raw_paths"])
    elif surface_issuing_paths is not None:
        norm_surface_paths = _normalize_surface_paths(surface_issuing_paths)
        config_mode = "legacy_unversioned" if norm_surface_paths else "unmapped"
        mapping_source = (
            str(surface_mapping_source)
            if surface_mapping_source is not None
            else ("operator_supplied" if norm_surface_paths else "none")
        )
        for _s, _plist in surface_issuing_paths.items():
            if isinstance(_plist, Sequence) and not isinstance(_plist, (str, bytes)):
                for _p in _plist:
                    if isinstance(_p, str) and _p.strip():
                        configured_raw_paths.append(_p.strip())
    else:
        config_mode = "unmapped"
        mapping_source = str(surface_mapping_source) if surface_mapping_source is not None else "none"

    key_registry = _normalize_verification_keys(verification_keys)

    # Index and sanitize request rows (read-only copy).
    sanitized_reqs: list[dict[str, Any]] = []
    parsed_reqs: list[dict[str, Any]] = []
    req_by_id: dict[Any, dict[str, Any]] = {}
    reqs_by_client_prefix: dict[str, list[dict[str, Any]]] = {}

    hmac_redacted_req_count = 0
    unredacted_req_count = 0
    safe_public_req_count = 0
    sensitive_paths_suppressed = 0

    for idx, raw_req in enumerate(requests):
        if not isinstance(raw_req, Mapping):
            raise ValueError(f"request row at index {idx} must be a mapping")
        sreq, path_class, was_redacted = _build_sanitized_request(
            raw_req,
            redact_plaintext_paths=redact_plaintext_paths,
        )
        if path_class == "HMAC_REDACTED":
            hmac_redacted_req_count += 1
        elif path_class == "UNREDACTED_PLAINTEXT":
            unredacted_req_count += 1
        else:
            safe_public_req_count += 1
        if was_redacted:
            sensitive_paths_suppressed += 1

        sanitized_reqs.append(sreq)
        req_ts = _parse_ts(sreq.get("ts"))
        client = sreq.get("client")
        raw_path_str = raw_req.get("path") if isinstance(raw_req.get("path"), str) else ""
        meta = {
            "raw": sreq,
            "ts": req_ts,
            "id": sreq.get("id"),
            "client": client.strip().lower() if isinstance(client, str) else "",
            # Use original normalized path internally for candidate matching only;
            # never emit raw sensitive paths in JSONL or audit reports.
            "match_path": _norm_path(raw_path_str) if raw_path_str else "",
            "path_class": path_class,
            "method": sreq["method"].upper() if isinstance(sreq.get("method"), str) else "",
            "status": sreq.get("response_status"),
        }
        parsed_reqs.append(meta)
        if meta["id"] is not None:
            req_by_id[meta["id"]] = meta
        if len(meta["client"]) >= 8:
            reqs_by_client_prefix.setdefault(meta["client"][:8], []).append(meta)

    unredacted_issuing_paths_detected = any(
        classify_path_safety(p) == "UNREDACTED_PLAINTEXT" for p in configured_raw_paths
    )
    if unredacted_req_count > 0 and hmac_redacted_req_count > 0:
        storage_mode = "MIXED"
    elif unredacted_req_count > 0 or unredacted_issuing_paths_detected:
        storage_mode = "PLAINTEXT_UNREDACTED"
    elif hmac_redacted_req_count > 0:
        storage_mode = "HMAC_REDACTED"
    else:
        storage_mode = "SAFE_PUBLIC_ONLY"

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
    assurance_counts: dict[str, int] = {}

    def _record_status(st: str) -> None:
        status_counts[st] = status_counts.get(st, 0) + 1

    def _record_assurance(assur: str) -> None:
        assurance_counts[assur] = assurance_counts.get(assur, 0) + 1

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

        raw_tp = hit.get("token_prefix")
        raw_tk = hit.get("token")
        tp_prefix = raw_tp.strip().split(".", 1)[0] if isinstance(raw_tp, str) and raw_tp.strip() else None
        tk_prefix = raw_tk.strip().split(".", 1)[0] if isinstance(raw_tk, str) and raw_tk.strip() else None
        prefix_conflict = bool(tp_prefix and tk_prefix and tp_prefix.lower() != tk_prefix.lower())
        prefix = extract_token_prefix(hit)
        decoded, decode_err = (None, "token_prefix_mismatch") if prefix_conflict else decode_token_prefix(prefix)

        # Base sanitized canary_hit record (NEVER contains raw Ed25519 signature).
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
            "token_assurance": ASSURANCE_UNVERIFIED,
            "offline_signature_verified": False,
            "verified_key_id": None,
            "assurance_dependency": None,
            "decoded_token": decoded,
            "manifest_epoch_id": None,
            "manifest_hmac_key_id": None,
            "enrichment_status": None,
            "detail": None,
            "candidate_count": 0,
            "candidate_request_ids": [],
            "resolved_issuance_request_id": None,
            "resolved_issued_ts": None,
            "request_id_inverted_vs_ts": None,
            "surface_path_filter_applied": False,
        }

        def _finalize(status: str, assurance: str, detail: str) -> None:
            audit["enrichment_status"] = status
            audit["token_assurance"] = assurance
            audit["detail"] = detail
            _record_status(status)
            _record_assurance(assurance)
            enriched_canaries.append(canary_out)
            event_audits.append(audit)

        # 1. Surface eligibility check.
        if surface not in CONFIG_ISSUANCE_SURFACES:
            _finalize(
                "UNSUPPORTED_SURFACE",
                ASSURANCE_UNVERIFIED,
                f"Surface {surface!r} is not in CONFIG_ISSUANCE_SURFACES; no provenance enrichment applied.",
            )
            continue

        # 2. Token validity & structural decoding checks.
        if not is_valid:
            _finalize(
                "INVALID_TOKEN",
                ASSURANCE_VERIFICATION_FAILED,
                "Canary hit has valid != 1; refusing provenance enrichment.",
            )
            continue

        if decoded is None:
            canary_out["valid"] = False
            _finalize(
                "TOKEN_MISMATCH",
                ASSURANCE_VERIFICATION_FAILED,
                f"Cannot decode verifiable token provenance ({decode_err}); refusing provenance enrichment.",
            )
            continue

        # 2b. Cryptographic trust boundary evaluation (Pillar 2).
        if key_registry:
            sig_check = verify_token_signature(hit, key_registry)
            if sig_check["verified"]:
                event_assurance = ASSURANCE_CRYPTOGRAPHICALLY_VERIFIED
                audit["offline_signature_verified"] = True
                audit["verified_key_id"] = sig_check["verified_key_id"]
                audit["assurance_dependency"] = None
            elif sig_check["reason"] == "missing_signature" and not require_cryptographic_verification:
                event_assurance = ASSURANCE_WORKER_ATTESTED
                audit["offline_signature_verified"] = False
                audit["assurance_dependency"] = (
                    "Relies on Cloudflare Worker/D1 valid=1 attestation; raw token signature "
                    "not present in input row for independent Ed25519 verification."
                )
            else:
                canary_out["valid"] = False
                _finalize(
                    "SIGNATURE_VERIFICATION_FAILED",
                    ASSURANCE_VERIFICATION_FAILED,
                    f"Independent Ed25519 signature verification failed ({sig_check['reason']}); "
                    "refusing to trust Worker valid=1 attestation.",
                )
                continue
        else:
            if require_cryptographic_verification:
                canary_out["valid"] = False
                _finalize(
                    "MISSING_VERIFICATION_KEY",
                    ASSURANCE_VERIFICATION_FAILED,
                    "Strict cryptographic verification required, but no authorized Ed25519 "
                    "verification key was configured.",
                )
                continue
            event_assurance = ASSURANCE_WORKER_ATTESTED
            audit["offline_signature_verified"] = False
            audit["assurance_dependency"] = (
                "Relies on Cloudflare Worker/D1 valid=1 attestation; independent Ed25519 "
                "verification unavailable (no authorized verification key configured)."
            )

        # 3. Surface code verification against token prefix.
        expected_code = SURFACE_CODE_MAP.get(surface)
        if expected_code is not None and decoded["surface_code"] != expected_code:
            canary_out["valid"] = False
            _finalize(
                "TOKEN_MISMATCH",
                ASSURANCE_VERIFICATION_FAILED,
                f"Token surface code {decoded['surface_code']!r} does not match "
                f"expected code {expected_code!r} for surface {surface!r}.",
            )
            continue

        # 4. Client provenance checks.
        if not issued_client or not hit_client or issued_client != hit_client:
            _finalize(
                "CLIENT_MISMATCH",
                event_assurance,
                f"Canary issued_client ({issued_client!r}) and hit_client ({hit_client!r}) do not match.",
            )
            continue

        if decoded["client_prefix"] != hit_client:
            canary_out["valid"] = False
            _finalize(
                "CLIENT_MISMATCH",
                ASSURANCE_VERIFICATION_FAILED,
                f"Token-decoded client prefix ({decoded['client_prefix']!r}) disagrees with "
                f"canary hit_client ({hit_client!r}).",
            )
            continue

        if len(distinct_full_clients) > 1:
            _finalize(
                "CLIENT_MISMATCH",
                event_assurance,
                f"Ambiguous 8-hex client prefix {hit_client!r} matches multiple distinct "
                f"16-hex request clients: {distinct_full_clients}.",
            )
            continue

        if not matched_client_reqs:
            if parsed_reqs:
                _finalize(
                    "CLIENT_MISMATCH",
                    event_assurance,
                    f"No request records match canary client prefix {hit_client!r} "
                    "(supplied requests belong to different client(s)).",
                )
            else:
                _finalize(
                    "MISSING_ISSUANCE",
                    event_assurance,
                    "No request records supplied to resolve issuance provenance.",
                )
            continue

        # 5. Retrieval timestamp and retrieval request verification.
        if hit_ts is None:
            _finalize(
                "MISSING_ISSUANCE",
                event_assurance,
                "Canary hit is missing a valid timezone-aware timestamp.",
            )
            continue

        ret_meta = req_by_id.get(retrieval_req_id) if retrieval_req_id is not None else None
        if retrieval_req_id is not None and ret_meta is not None:
            if not ret_meta["client"].startswith(hit_client):
                _finalize(
                    "CLIENT_MISMATCH",
                    event_assurance,
                    f"Retrieval request_id={retrieval_req_id} belongs to client "
                    f"{ret_meta['client']!r}, not canary hit_client {hit_client!r}.",
                )
                continue
            effective_hit_ts = ret_meta["ts"] if ret_meta["ts"] is not None else hit_ts
        else:
            effective_hit_ts = hit_ts

        issued_epoch_s = decoded["issued_epoch_s"]
        issued_dt = datetime.fromtimestamp(issued_epoch_s, tz=timezone.utc)
        hit_epoch_s = int(effective_hit_ts.timestamp())

        # Check delay_s consistency when integer delay_s is present.
        if isinstance(delay_s, int) and not isinstance(delay_s, bool):
            observed_delay_s = hit_epoch_s - issued_epoch_s
            if abs(observed_delay_s - delay_s) > 1:
                canary_out["valid"] = False
                _finalize(
                    "TOKEN_MISMATCH",
                    ASSURANCE_VERIFICATION_FAILED,
                    f"Token-decoded epoch ({decoded['issued_ts']}) conflicts with recorded "
                    f"delay_s={delay_s} relative to hit_ts ({_iso_z(effective_hit_ts)}).",
                )
                continue

        # Token-level timestamp inversion check (issuance second strictly after hit second).
        if issued_epoch_s > hit_epoch_s:
            _finalize(
                "TIMESTAMP_INVERSION",
                event_assurance,
                f"Token-decoded issuance second ({decoded['issued_ts']}) is strictly after "
                f"retrieval timestamp ({_iso_z(effective_hit_ts)}).",
            )
            continue

        # 6. Versioned manifest rotation lookup (Pillar 1) or legacy/unmapped selection.
        mapped_paths: list[str] = []
        if parsed_manifest is not None:
            epoch, epoch_err = _select_manifest_epoch(parsed_manifest, issued_dt, surface)
            if epoch is None:
                # Unknown or stale mapping MUST trigger abstention, never inferred issuance.
                # Omit both issuance_request_id AND issued_ts so frozen config_url.py abstains.
                if epoch_err == "STALE_MAPPING":
                    _finalize(
                        "STALE_MAPPING",
                        event_assurance,
                        f"No active rotation epoch in manifest {parsed_manifest['manifest_id']!r} "
                        f"covers issued_ts={decoded['issued_ts']}; abstaining without inferred issuance.",
                    )
                else:
                    _finalize(
                        "UNKNOWN_SURFACE_MAPPING",
                        event_assurance,
                        f"Active rotation epoch(s) in manifest {parsed_manifest['manifest_id']!r} "
                        f"for issued_ts={decoded['issued_ts']} do not map surface {surface!r}; "
                        "abstaining without inferred issuance.",
                    )
                continue
            audit["manifest_epoch_id"] = epoch["epoch_id"]
            audit["manifest_hmac_key_id"] = epoch["hmac_key_id"]
            mapped_paths = epoch["surface_issuing_paths"][surface]
            audit["surface_path_filter_applied"] = True
        else:
            mapped_paths = norm_surface_paths.get(surface, [])
            audit["surface_path_filter_applied"] = bool(mapped_paths)

        # 7. Candidate issuing request resolution within the decoded issued_ts second.
        in_second_candidates: list[dict[str, Any]] = []
        for rm in matched_client_reqs:
            if rm["method"] != "GET" or rm["status"] != 200 or rm["ts"] is None:
                continue
            if int(rm["ts"].timestamp()) != issued_epoch_s:
                continue
            if mapped_paths:
                if rm["match_path"] in mapped_paths:
                    in_second_candidates.append(rm)
            else:
                if (
                    rm["match_path"].lower() in CONFIG_ISSUANCE_PATHS
                    or rm["match_path"].startswith("/redacted/")
                ):
                    in_second_candidates.append(rm)

        # Sort candidates strictly by timestamp (never row ID) for deterministic inspection.
        in_second_candidates.sort(key=lambda rm: (rm["ts"], str(rm["id"])))

        preceding = [rm for rm in in_second_candidates if rm["ts"] <= effective_hit_ts]
        inverted = [rm for rm in in_second_candidates if rm["ts"] > effective_hit_ts]

        audit["candidate_count"] = len(preceding)
        audit["candidate_request_ids"] = [rm["id"] for rm in preceding]

        if len(preceding) == 0:
            if inverted:
                audit["candidate_count"] = len(inverted)
                audit["candidate_request_ids"] = [rm["id"] for rm in inverted]
                _finalize(
                    "TIMESTAMP_INVERSION",
                    event_assurance,
                    f"Candidate issuing request(s) {audit['candidate_request_ids']} in "
                    f"issued_ts second ({decoded['issued_ts']}) occur AFTER retrieval "
                    f"timestamp ({_iso_z(effective_hit_ts)}).",
                )
            else:
                _finalize(
                    "MISSING_ISSUANCE",
                    event_assurance,
                    f"No HTTP 200 GET issuing request matched client {hit_client!r} "
                    f"in decoded issued_ts second ({decoded['issued_ts']}).",
                )
            continue

        if len(preceding) > 1:
            # Emit decoded issued_ts (provenance-verified) WITHOUT issuance_request_id so
            # frozen config_url.py independently observes multi-candidate ambiguity and
            # returns ABSTAINED (AMBIGUOUS_OBSERVATION). Because redact_plaintext_paths=True
            # sanitizes unredacted paths to /redacted/local-..., duplicated plaintext
            # candidates also trigger frozen config_url.py abstention natively.
            canary_out["issued_ts"] = decoded["issued_ts"]
            _finalize(
                "AMBIGUOUS_CANDIDATES",
                event_assurance,
                f"Found {len(preceding)} preceding HTTP 200 GET issuing candidates in "
                f"decoded issued_ts second ({decoded['issued_ts']}); refusing arbitrary "
                "selection to preserve safe abstention.",
            )
            continue

        # Exactly 1 preceding candidate -> RESOLVED!
        chosen = preceding[0]
        if chosen["id"] is None:
            _finalize(
                "MISSING_ISSUANCE",
                event_assurance,
                "Unique issuing candidate lacks a request id; refusing to fabricate issuance_request_id.",
            )
            continue

        id_inverted = (
            isinstance(chosen["id"], int)
            and isinstance(retrieval_req_id, int)
            and chosen["id"] > retrieval_req_id
        )
        canary_out["issuance_request_id"] = chosen["id"]
        canary_out["issued_ts"] = decoded["issued_ts"]

        audit["resolved_issuance_request_id"] = chosen["id"]
        audit["resolved_issued_ts"] = decoded["issued_ts"]
        audit["request_id_inverted_vs_ts"] = id_inverted
        _finalize(
            "RESOLVED",
            event_assurance,
            f"Uniquely resolved issuance_request_id={chosen['id']} "
            f"(ts={_iso_z(chosen['ts'])}) for canary hit {hit_id} "
            f"(retrieval_request_id={retrieval_req_id}, id_inverted_vs_ts={id_inverted}).",
        )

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
    coverage_rate = round(resolved_count / total_hits, 6) if total_hits else None

    # Cryptographic verification summary (Pillar 2):
    # offline_signature_verified is True ONLY when resolved_count > 0 and EVERY resolved
    # event was CRYPTOGRAPHICALLY_VERIFIED against an authorized Ed25519 key.
    resolved_events = [e for e in event_audits if e["enrichment_status"] == "RESOLVED"]
    all_resolved_crypto_verified = bool(resolved_events) and all(
        e["token_assurance"] == ASSURANCE_CRYPTOGRAPHICALLY_VERIFIED for e in resolved_events
    )

    # Structured coverage & operational alerts (Pillar 1 + Pillar 3).
    coverage_alerts: list[dict[str, Any]] = []
    if total_hits > 0 and (resolved_count / total_hits) < float(min_coverage_threshold):
        coverage_alerts.append(
            {
                "code": "COVERAGE_BELOW_THRESHOLD",
                "severity": "HIGH",
                "detail": (
                    f"Enrichment coverage {resolved_count}/{total_hits} ({coverage_rate:.4f}) "
                    f"is below configured threshold {float(min_coverage_threshold):.4f}."
                ),
                "metrics": {
                    "resolved": resolved_count,
                    "total_canary_hits": total_hits,
                    "coverage_rate": coverage_rate,
                    "min_coverage_threshold": float(min_coverage_threshold),
                },
            }
        )
    if status_counts.get("STALE_MAPPING", 0) > 0:
        coverage_alerts.append(
            {
                "code": "STALE_MAPPING_DETECTED",
                "severity": "HIGH",
                "detail": (
                    f"{status_counts['STALE_MAPPING']} canary event(s) fell outside active "
                    "manifest rotation windows and were safely abstained."
                ),
                "metrics": {"stale_mapping_count": status_counts["STALE_MAPPING"]},
            }
        )
    if status_counts.get("UNKNOWN_SURFACE_MAPPING", 0) > 0:
        coverage_alerts.append(
            {
                "code": "UNKNOWN_SURFACE_MAPPING_DETECTED",
                "severity": "HIGH",
                "detail": (
                    f"{status_counts['UNKNOWN_SURFACE_MAPPING']} canary event(s) referenced "
                    "a surface not mapped in the active manifest epoch and were safely abstained."
                ),
                "metrics": {"unknown_surface_count": status_counts["UNKNOWN_SURFACE_MAPPING"]},
            }
        )
    missing_or_ambig = status_counts.get("MISSING_ISSUANCE", 0) + status_counts.get("AMBIGUOUS_CANDIDATES", 0)
    if config_mode in ("versioned_manifest", "legacy_unversioned") and total_hits > 0:
        if (resolved_count == 0 and missing_or_ambig > 0) or (
            status_counts.get("MISSING_ISSUANCE", 0) / total_hits >= 0.5
        ):
            coverage_alerts.append(
                {
                    "code": "KEY_ROTATION_MISMATCH_SUSPECTED",
                    "severity": "HIGH",
                    "detail": (
                        f"Configured issuing-path mapping failed to match {missing_or_ambig}/{total_hits} "
                        "canary event(s) (MISSING_ISSUANCE/AMBIGUOUS_CANDIDATES); Worker HMAC key "
                        "rotation may be out of sync with the issuing-path manifest."
                    ),
                    "metrics": {
                        "missing_issuance": status_counts.get("MISSING_ISSUANCE", 0),
                        "ambiguous_candidates": status_counts.get("AMBIGUOUS_CANDIDATES", 0),
                        "resolved": resolved_count,
                        "total_canary_hits": total_hits,
                    },
                }
            )
    if storage_mode in ("PLAINTEXT_UNREDACTED", "MIXED") or unredacted_issuing_paths_detected:
        coverage_alerts.append(
            {
                "code": "PLAINTEXT_PATH_DETECTED",
                "severity": "MEDIUM" if redact_plaintext_paths else "HIGH",
                "detail": (
                    f"Detected unredacted plaintext paths (storage_mode={storage_mode}, "
                    f"unredacted_request_paths={unredacted_req_count}, "
                    f"unredacted_issuing_paths={unredacted_issuing_paths_detected}, "
                    f"redaction_applied={bool(redact_plaintext_paths)})."
                ),
                "metrics": {
                    "storage_mode": storage_mode,
                    "unredacted_request_paths_count": unredacted_req_count,
                    "sensitive_paths_suppressed": sensitive_paths_suppressed,
                    "redaction_applied": bool(redact_plaintext_paths),
                },
            }
        )

    # Build sanitized enrichment_provenance (never leaks raw plaintext issuing paths when redacting).
    manifest_provenance: dict[str, Any] | None = None
    if parsed_manifest is not None:
        manifest_provenance = {
            "schema": parsed_manifest["schema"],
            "manifest_id": parsed_manifest["manifest_id"],
            "manifest_version": parsed_manifest["manifest_version"],
            "source": parsed_manifest["source"],
            "created_at": parsed_manifest["created_at"],
            "manifest_sha256": parsed_manifest["manifest_sha256"],
            "rotation_count": len(parsed_manifest["rotations"]),
            "epochs": [
                {
                    "epoch_id": r["epoch_id"],
                    "hmac_key_id": r["hmac_key_id"],
                    "effective_from": r["effective_from"],
                    "effective_until": r["effective_until"],
                    "surface_issuing_paths": _sanitize_surface_paths_for_report(
                        r["surface_issuing_paths"],
                        redact_plaintext_paths=redact_plaintext_paths,
                    ),
                }
                for r in parsed_manifest["rotations"]
            ],
        }

    sanitized_legacy_paths = _sanitize_surface_paths_for_report(
        norm_surface_paths,
        redact_plaintext_paths=redact_plaintext_paths,
    )

    worker_attested_count = assurance_counts.get(ASSURANCE_WORKER_ATTESTED, 0)
    trust_boundary = {
        "offline_signature_verified": all_resolved_crypto_verified,
        "verification_keys_configured": sorted(key_registry.keys()),
        "require_cryptographic_verification": bool(require_cryptographic_verification),
        "assurance_counts": dict(sorted(assurance_counts.items())),
        "assurance_dependency": (
            "One or more events are WORKER_ATTESTED (relying on Cloudflare Worker/D1 valid=1 "
            "attestation without independent Ed25519 signature verification)."
            if worker_attested_count > 0
            else None
        ),
    }

    plaintext_path_safety = {
        "storage_mode": storage_mode,
        "redact_plaintext_paths": bool(redact_plaintext_paths),
        "unredacted_issuing_paths_detected": bool(unredacted_issuing_paths_detected),
        "hmac_redacted_request_paths_count": hmac_redacted_req_count,
        "safe_public_request_paths_count": safe_public_req_count,
        "unredacted_request_paths_count": unredacted_req_count,
        "sensitive_paths_suppressed": sensitive_paths_suppressed,
    }

    enrichment_report = {
        "schema": ENRICHMENT_SCHEMA_VERSION,
        "enrichment_provenance": {
            "read_only": True,
            "config_mode": config_mode,
            "offline_signature_verified": all_resolved_crypto_verified,
            "surface_mapping_source": mapping_source,
            "surface_issuing_paths": sanitized_legacy_paths,
            "manifest": manifest_provenance,
        },
        "trust_boundary": trust_boundary,
        "plaintext_path_safety": plaintext_path_safety,
        "input_counts": {
            "requests": len(sanitized_reqs),
            "canary_hits": total_hits,
        },
        "coverage_summary": {
            "total_canary_hits": total_hits,
            "resolved": resolved_count,
            "unresolved": unresolved_count,
            "coverage_rate": coverage_rate,
            "min_coverage_threshold": float(min_coverage_threshold),
            "status_counts": dict(sorted(status_counts.items())),
        },
        "coverage_alerts": coverage_alerts,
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
    issuing_path_manifest: Mapping[str, Any] | None = None,
    min_coverage_threshold: float = DEFAULT_MIN_COVERAGE_THRESHOLD,
    verification_keys: Any = None,
    require_cryptographic_verification: bool = False,
    redact_plaintext_paths: bool = True,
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
        issuing_path_manifest=issuing_path_manifest,
        min_coverage_threshold=min_coverage_threshold,
        verification_keys=verification_keys,
        require_cryptographic_verification=require_cryptographic_verification,
        redact_plaintext_paths=redact_plaintext_paths,
    )
    detection_report = analyze_config_url_retrieval(
        jsonl_bytes,
        max_automated_latency_s=max_automated_latency_s,
        operator_clients=operator_clients,
        operator_user_agents=operator_user_agents,
        retrieval_paths=retrieval_paths,
    )

    # Pipeline verdict gate: verify every detector finding is backed by a RESOLVED
    # enrichment event (and CRYPTOGRAPHICALLY_VERIFIED when strict mode is enabled).
    resolved_by_hit_id = {
        ev["canary_hit_id"]: ev
        for ev in enrichment_report["events"]
        if ev["enrichment_status"] == "RESOLVED"
    }
    resolved_by_client_prefix: dict[str, list[dict[str, Any]]] = {}
    for ev in resolved_by_hit_id.values():
        hc = ev.get("hit_client")
        if isinstance(hc, str) and hc:
            resolved_by_client_prefix.setdefault(hc, []).append(ev)

    approved_findings: list[dict[str, Any]] = []
    gated_findings: list[dict[str, Any]] = []

    for finding in detection_report.get("findings", []):
        client_id = str(finding.get("client") or "").lower()
        ev_block = finding.get("evidence") or {}
        canary_id = ev_block.get("canary_hit_id")
        backing_ev = resolved_by_hit_id.get(canary_id) if canary_id is not None else None
        if backing_ev is None and len(client_id) >= 8:
            cands = resolved_by_client_prefix.get(client_id[:8], [])
            if cands:
                backing_ev = cands[0]

        if backing_ev is None:
            gated_findings.append(
                {
                    "finding": finding,
                    "gate_reason": "ENRICHMENT_NOT_RESOLVED",
                }
            )
            continue

        if (
            require_cryptographic_verification
            and backing_ev.get("token_assurance") != ASSURANCE_CRYPTOGRAPHICALLY_VERIFIED
        ):
            gated_findings.append(
                {
                    "finding": finding,
                    "gate_reason": "CRYPTOGRAPHIC_VERIFICATION_REQUIRED",
                }
            )
            continue

        approved_findings.append(
            {
                "client": finding.get("client"),
                "canary_hit_id": backing_ev.get("canary_hit_id"),
                "token_assurance": backing_ev.get("token_assurance"),
                "manifest_epoch_id": backing_ev.get("manifest_epoch_id"),
                "finding": finding,
            }
        )

    pipeline_verdict_gate = {
        "gate_enforced": True,
        "require_cryptographic_verification": bool(require_cryptographic_verification),
        "approved_finding_count": len(approved_findings),
        "gated_finding_count": len(gated_findings),
        "approved_findings": approved_findings,
        "gated_findings": gated_findings,
    }

    return seal(
        {
            "schema": PIPELINE_SCHEMA_VERSION,
            "enrichment": enrichment_report,
            "detection": detection_report,
            "pipeline_verdict_gate": pipeline_verdict_gate,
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


def _parse_pubkey_args(items: Sequence[str]) -> dict[str, str]:
    keys: dict[str, str] = {}
    for idx, item in enumerate(items):
        if "=" in item:
            kid, path = item.split("=", 1)
            kid = kid.strip()
            path = path.strip()
        else:
            kid = f"key-{idx + 1}"
            path = item.strip()
        if not kid or not path:
            raise ValueError(f"Invalid --verify-pubkey-pem {item!r}")
        keys[kid] = Path(path).read_text(encoding="utf-8")
    return keys


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(
        prog="mcp-siu-d1-enrich",
        description="Read-only Cloudflare D1 provenance enrichment for frozen MCP-SIU config-URL detector.",
    )
    ap.add_argument("--requests", required=True, help="Path to raw D1 requests JSON file (read-only)")
    ap.add_argument("--canary-hits", required=True, help="Path to raw D1 canary_hits JSON file (read-only)")
    ap.add_argument(
        "--issuing-path-manifest",
        default=None,
        help="Path to a d1-issuing-path-manifest-v1 JSON file (mutually exclusive with --surface-path)",
    )
    ap.add_argument(
        "--surface-path",
        action="append",
        default=[],
        help="Legacy unversioned surface-to-path mapping as SURFACE=PATH (repeatable)",
    )
    ap.add_argument(
        "--surface-mapping-source",
        default=None,
        help="Provenance label for surface mapping",
    )
    ap.add_argument(
        "--min-coverage-threshold",
        type=float,
        default=DEFAULT_MIN_COVERAGE_THRESHOLD,
        help=f"Minimum enrichment coverage ratio before alerting (default: {DEFAULT_MIN_COVERAGE_THRESHOLD})",
    )
    ap.add_argument(
        "--verify-pubkey-pem",
        action="append",
        default=[],
        help="Authorized Ed25519 public key PEM file as KEY_ID=PATH or PATH (repeatable)",
    )
    ap.add_argument(
        "--require-crypto-verification",
        action="store_true",
        help="Require independent Ed25519 verification; abstain if key or signature is missing",
    )
    ap.add_argument(
        "--no-redact-plaintext-paths",
        action="store_true",
        help="Disable automatic redaction of unredacted plaintext paths (not recommended)",
    )
    ap.add_argument(
        "--write-jsonl",
        default=None,
        help="Optional output path to write sanitized config-url-retrieval-v1 JSONL",
    )
    ap.add_argument(
        "--run-detector",
        action="store_true",
        help="Also run the frozen analyze_config_url_retrieval() detector and emit combined report",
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
    manifest = load_issuing_path_manifest(args.issuing_path_manifest) if args.issuing_path_manifest else None
    surface_paths = _parse_surface_path_args(args.surface_path)
    pubkeys = _parse_pubkey_args(args.verify_pubkey_pem) if args.verify_pubkey_pem else None
    redact = not args.no_redact_plaintext_paths

    if args.run_detector:
        combined = enrich_and_detect(
            reqs,
            hits,
            surface_issuing_paths=surface_paths or None,
            surface_mapping_source=args.surface_mapping_source,
            issuing_path_manifest=manifest,
            min_coverage_threshold=args.min_coverage_threshold,
            verification_keys=pubkeys,
            require_cryptographic_verification=args.require_crypto_verification,
            redact_plaintext_paths=redact,
            max_automated_latency_s=args.max_latency_s,
            operator_clients=args.operator_client,
            operator_user_agents=args.operator_ua,
        )
        if args.write_jsonl:
            jsonl_bytes, _ = enrich_d1_records(
                reqs,
                hits,
                surface_issuing_paths=surface_paths or None,
                surface_mapping_source=args.surface_mapping_source,
                issuing_path_manifest=manifest,
                min_coverage_threshold=args.min_coverage_threshold,
                verification_keys=pubkeys,
                require_cryptographic_verification=args.require_crypto_verification,
                redact_plaintext_paths=redact,
            )
            with open(args.write_jsonl, "wb") as out_f:
                out_f.write(jsonl_bytes)
        print(json.dumps(combined, indent=2, sort_keys=True))
        if combined["detection"]["status"] != "ANALYZED":
            return 30
        return 10 if combined["pipeline_verdict_gate"]["approved_findings"] else 0

    jsonl_bytes, enrichment_report = enrich_d1_records(
        reqs,
        hits,
        surface_issuing_paths=surface_paths or None,
        surface_mapping_source=args.surface_mapping_source,
        issuing_path_manifest=manifest,
        min_coverage_threshold=args.min_coverage_threshold,
        verification_keys=pubkeys,
        require_cryptographic_verification=args.require_crypto_verification,
        redact_plaintext_paths=redact,
    )
    if args.write_jsonl:
        with open(args.write_jsonl, "wb") as out_f:
            out_f.write(jsonl_bytes)

    print(json.dumps(enrichment_report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
