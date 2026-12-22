# Cloudflare D1 Provenance Enrichment (`d1-provenance-enrichment-v1`)

## Purpose

Raw Cloudflare D1 `canary_hits` rows do not store `issuance_request_id` or `issued_ts`, and `LATID-1.0` telemetry redacts non-allowlisted paths to `/redacted/<32-hex>`. When a client issues a burst of HTTP 200 `/redacted/*` requests within the same second, the frozen `mcp-siu` detector (`mcp_siu/config_url.py`, commit `1d1432df`) intentionally abstains with `AMBIGUOUS_OBSERVATION` (or `MISSING_PROVENANCE` when `issued_ts` is absent).

`mcp_siu/d1_provenance.py` provides a deterministic, read-only provenance enrichment layer between raw Cloudflare D1 exports and the frozen `analyze_config_url_retrieval()` detector.

## Core Guarantees

1. **Read-only:** Never mutates raw D1 files, databases, or historical evidence.
2. **Zero fabrication:** Emits `issuance_request_id` and `issued_ts` **only** when verifiable token provenance and request telemetry uniquely identify a single preceding `HTTP 200 GET` issuing request for the same client.
3. **Safe abstention:** Missing, malformed, invalid, conflicting, inverted, or ambiguous evidence never receives fabricated provenance and preserves safe abstention in the frozen detector.
4. **Frozen detector preservation:** `mcp_siu/config_url.py`, `mcp_siu/engine.py`, and `mcp_siu/traffic.py` are untouched; verdict semantics (`CLEAN`, `SUSPECT`, `COMPROMISED`, `INDETERMINATE`) and `instruction_following = NOT_ESTABLISHED` qualification are preserved unchanged.
5. **No secret leakage:** Raw Ed25519 signature suffixes in `canary_hits.token` are stripped prior to sanitization; only a non-secret SHA-256 digest of the token prefix (`d1-prefix-<16-hex>`) is emitted as `token_id`.
6. **Deterministic:** Requests and canary hits are sorted canonically by `(ts, id)` (never relying on D1 row-ID insertion order) and sealed with `mcp_siu.behavior.seal()`.

## Resolution Rules

For each `canary_hit` row on an eligible surface (`CONFIG_ISSUANCE_SURFACES`):

1. **Token validity & structure:** Require `valid in (1, True)` and a structurally valid non-secret prefix `<surface_code><6-char base36 epoch><8-hex client_prefix>` within plausible UTC bounds (`2020-01-01` to `2100-01-01`). Verify `surface_code` matches `SURFACE_CODE_MAP[surface]` (`k` for `decoy-mcp-json`), and if integer `delay_s` is present verify `|((hit_epoch_s - issued_epoch_s) - delay_s)| <= 1`. Failures -> `INVALID_TOKEN` or `TOKEN_MISMATCH` (sets sanitized `valid=false`).
2. **Client provenance:** Require `issued_client == hit_client == decoded_client_prefix`, unambiguous resolution to a single 16-hex request client, and retrieval `request_id` ownership by the same client. Failures -> `CLIENT_MISMATCH`.
3. **Temporal ordering:** Reject `issued_epoch_s > int(hit_ts)` or candidate issuing requests with `req.ts > hit_ts` as `TIMESTAMP_INVERSION`. Order candidates strictly by parsed UTC timestamp `ts` so concurrent D1 `requests.id` inversions (e.g., hits `2726` and `2731`) still resolve cleanly when `req.ts <= hit_ts`.
4. **Strict uniqueness:** Filter same-client `HTTP 200 GET` requests in `issued_epoch_s` (restricted to operator-supplied `surface_issuing_paths[surface]` or plaintext `CONFIG_ISSUANCE_PATHS` when mapped; otherwise `CONFIG_ISSUANCE_PATHS` plus `/redacted/*`):
   - `0` preceding candidates -> `MISSING_ISSUANCE` (or `TIMESTAMP_INVERSION` if only post-hit candidates exist).
   - `>= 2` preceding candidates -> `AMBIGUOUS_CANDIDATES` (emits verified `issued_ts` without `issuance_request_id` so the frozen detector abstains with `AMBIGUOUS_OBSERVATION`).
   - Exactly `1` preceding candidate -> `RESOLVED` (emits `issuance_request_id` and `issued_ts`).

## Provenance & Limitations

- `enrichment_provenance.offline_signature_verified` is explicitly `false`: `valid=1` reflects the Cloudflare Worker's recorded Ed25519 check and is not re-verified offline.
- `enrichment_provenance.surface_issuing_paths` and `surface_mapping_source` are recorded inside the sealed audit report so every run documents whether an operator-supplied redacted-path mapping was used.
- Without `surface_issuing_paths`, same-second `/redacted/*` bursts safely abstain as `AMBIGUOUS_CANDIDATES` / `AMBIGUOUS_OBSERVATION`.

## CLI Usage

```bash
mcp-siu-d1-enrich \
  --requests raw_d1_client_requests.json \
  --canary-hits raw_d1_canary_hit.json \
  --surface-path decoy-mcp-json=/redacted/75414f17b54e402ce3c03eaeb3fe6930 \
  --surface-mapping-source operator_decoy_manifest_v1 \
  --run-detector
```
