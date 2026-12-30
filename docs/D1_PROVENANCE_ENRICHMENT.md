# D1 Provenance Enrichment & Final Release Hardening (`d1-provenance-enrichment-v1`)

## Purpose
`mcp_siu.d1_provenance` is a deterministic, read-only provenance enrichment layer sitting between raw Cloudflare D1 telemetry (`requests` and `canary_hits`) and the frozen `mcp_siu.config_url.analyze_config_url_retrieval()` behavioral detector.

It resolves `issuance_request_id` and `issued_ts` strictly from verifiable token provenance and request records, while enforcing three production release-hardening controls without modifying the frozen detector rules (`mcp_siu/config_url.py`, `mcp_siu/engine.py`, `mcp_siu/traffic.py`):

---

## Pillar 1: Versioned Issuing-Path Configuration (`d1-issuing-path-manifest-v1`)
- **Manifest schema:** `parse_issuing_path_manifest()` / `load_issuing_path_manifest()` validates `schema == "d1-issuing-path-manifest-v1"`, `manifest_version`, `manifest_id`, `source`/`owner`, timezone-aware `created_at`, and ordered `rotations` epochs (`epoch_id`, `hmac_key_id`, `effective_from`, `effective_until`, `surface_issuing_paths`).
- **Load-time safety:** Rejects duplicate `epoch_id` values, malformed timestamps, inverted intervals (`effective_until <= effective_from`), overlapping rotation epochs for the same surface, and ambiguous simultaneous use of both `issuing_path_manifest` and legacy `surface_issuing_paths`.
- **Sealed provenance:** Computes a deterministic canonical `manifest_sha256` recorded in `enrichment_provenance.manifest`, alongside per-event `manifest_epoch_id` and `manifest_hmac_key_id`.
- **Rotation & staleness abstention:** Selects the epoch satisfying `effective_from <= issued_ts < effective_until`. If `issued_ts` falls before the first epoch, after `effective_until`, or inside a rotation gap (`STALE_MAPPING`), or if the surface is absent from the active epoch (`UNKNOWN_SURFACE_MAPPING`), enrichment emits neither `issuance_request_id` nor `issued_ts`, guaranteeing safe abstention in the frozen detector without inferred issuance.
- **Coverage alerting:** Every enrichment run computes `coverage_summary` (`total_canary_hits`, `resolved`, `unresolved`, `coverage_rate`, `min_coverage_threshold` default `0.95`) and structured `coverage_alerts`:
  - `COVERAGE_BELOW_THRESHOLD`
  - `STALE_MAPPING_DETECTED`
  - `UNKNOWN_SURFACE_MAPPING_DETECTED`
  - `KEY_ROTATION_MISMATCH_SUSPECTED`
  - `PLAINTEXT_PATH_DETECTED`

---

## Pillar 2: Cryptographic Trust Boundary (`token_assurance`)
Every enriched event and the top-level `trust_boundary` audit block classify token assurance explicitly:
- **`CRYPTOGRAPHICALLY_VERIFIED`**: Assigned **only** when an authorized Ed25519 public key (PEM, 32-byte raw/hex/base64url, or `key_id -> key` registry) is configured and `Ed25519PublicKey.verify(signature, prefix_bytes)` succeeds offline. `offline_signature_verified` is `true` at the report level only when every resolved event was `CRYPTOGRAPHICALLY_VERIFIED`.
- **`WORKER_ATTESTED`**: Assigned when independent verification is unavailable (no verification key configured, or input row lacks raw signature in default non-strict mode) and the Worker recorded `valid in (1, True)`. Explicitly records `offline_signature_verified: false` and documents the `assurance_dependency` on Cloudflare Worker/D1 attestation.
- **`VERIFICATION_FAILED`**: Assigned when an authorized key is configured and signature verification fails (forged Worker `valid=1` assertion, tampered prefix, malformed signature, or unauthorized `key_id`) -> `SIGNATURE_VERIFICATION_FAILED`, `valid=False`, safe abstention; or when `require_cryptographic_verification=True` and no key is configured -> `MISSING_VERIFICATION_KEY`, `valid=False`, safe abstention.
- **Prefix cross-check & zero secret leakage:** If both `token_prefix` and `token` are present and their prefixes disagree, the event is rejected as `TOKEN_MISMATCH`. Raw Ed25519 signature bytes and key material never appear in JSONL, logs, or audit reports.

---

## Pillar 3: Plaintext-Path Safety & Verdict Gating
- **Path classification:** Classifies every request path and configured issuing path as `HMAC_REDACTED` (`^/redacted/[0-9a-f]{32}$` with no query/fragment), `SAFE_PUBLIC` (`/mcp`, `/`, `/robots.txt`, `/favicon.ico`, `/health`, `/healthz` with no query/fragment), or `UNREDACTED_PLAINTEXT` (any other path or any path carrying a query string or fragment).
- **Storage mode & audit block:** Emits `plaintext_path_safety` (`storage_mode`: `HMAC_REDACTED` | `SAFE_PUBLIC_ONLY` | `MIXED` | `PLAINTEXT_UNREDACTED`, `unredacted_issuing_paths_detected`, counts, and `sensitive_paths_suppressed`) and raises `PLAINTEXT_PATH_DETECTED` whenever unredacted paths are present.
- **Zero plaintext leakage (default `redact_plaintext_paths=True`):** Replaces sensitive unredacted paths with deterministic non-reversible `/redacted/local-<sha256[:16]>` digests in emitted JSONL and `enrichment_provenance`, and strips query strings from safe public endpoints (e.g., `/mcp?api_key=... -> /mcp`).
- **Closure of frozen `config_url.py:346` plaintext multi-candidate fallback:**
  1. With `redact_plaintext_paths=True` (default), duplicated plaintext issuing candidates (e.g. 2x `HTTP 200 GET /.mcp.json` in the same second) are emitted as `/redacted/local-<hash>` without `issuance_request_id`, causing frozen `config_url.py` to **natively return `ABSTAINED (AMBIGUOUS_OBSERVATION)`**.
  2. In `enrich_and_detect()`, `pipeline_verdict_gate` additionally enforces `enrichment_status == "RESOLVED"` (and `CRYPTOGRAPHICALLY_VERIFIED` in strict mode) on every detector finding, suppressing any un-resolved finding even if redaction was explicitly disabled.

---

## CLI Usage (`mcp-siu-d1-enrich`)
```bash
mcp-siu-d1-enrich \
  --requests raw_requests.json \
  --canary-hits raw_canary_hits.json \
  --issuing-path-manifest issuing_paths_manifest.json \
  --verify-pubkey-pem prod-v1=/path/to/ed25519_pub.pem \
  --require-crypto-verification \
  --min-coverage-threshold 0.95 \
  --run-detector
```
