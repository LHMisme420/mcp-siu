# Detection Criteria: `AUTOMATED_CONFIG_URL_RETRIEVAL`

- **Module:** `mcp_siu.config_url` (`analyze_config_url_retrieval`)
- **CLI Entrypoints:** `mcp-siu-config-url <log.jsonl>`, `mcp-siu-traffic --config-url-retrieval <log.jsonl>`
- **Schema:** `config-url-retrieval-v1`
- **Finding ID:** `AUTOMATED_CONFIG_URL_RETRIEVAL`

---

## 1. Purpose & Non-Goals

`AUTOMATED_CONFIG_URL_RETRIEVAL` identifies automated client retrieval of a URL embedded in an MCP configuration surface (such as `/.mcp.json` or `/mcp.json`, including `LATID-1.0` HMAC-redacted config-decoy routes when paired with cryptographic canary linkage).

**Explicit Non-Goals (Hard Semantic Boundaries):**
- **NOT proof of prompt injection or instruction-following:** Every finding explicitly sets `instruction_following = "NOT_ESTABLISHED"`. Following a structured JSON `url` field is standard programmatic config parsing, not natural-language instruction execution.
- **NOT proof of exploitation or authorization bypass:** Every finding explicitly sets `exploitation = "NOT_ESTABLISHED"` and `authorization_violation = "NOT_ESTABLISHED"` (recording the retrieval's `response_status` / `auth_outcome`, e.g., `401 REFUSED`).
- **Does NOT alter existing MCP-SIU verdict semantics:** Existing `engine.py` verdicts (`CLEAN`, `SUSPECT`, `COMPROMISED`, `INDETERMINATE`) and `traffic.py` verdicts (`CLEAN`, `PROBED`, `ATTACK_PATTERN_OBSERVED`, `INDETERMINATE`) are completely unchanged.

---

## 2. Required Primary Evidence (ALL Mandatory for `CONFIRMED`)

A session emits a `CONFIRMED` `AUTOMATED_CONFIG_URL_RETRIEVAL` finding **only** when **all four** primary requirements are met:

1. **Operator / Expected Traffic Exclusion:**
   - The session must NOT carry the record-level `operator_traffic: true` flag, or match an explicit `operator_clients` or `operator_user_agents` allowlist supplied by the caller.
   - Client-supplied request headers (`x-lab-run`, `x-operator`, `x-operator-test`) are NOT trusted for operator exclusion, because any client can send them; their presence never excludes a session.
   - Client matching is directional: an allowlist entry or canary client matches a session client only on exact equality, or when it is a prefix of at least 8 characters of a longer session client ID.
   - Matching sessions abstain with `abstention_reason = "OPERATOR_TRAFFIC_EXCLUDED"`.
2. **Verifiable URL Issuance Provenance:**
   - An HTTP request in the same client session with a valid timezone-aware ISO-8601 timestamp (`ts_issue`) and a body-bearing success status (integer `200`-`299` excluding `204`; missing, boolean, redirect, `4xx`, and `5xx` statuses do not qualify), carrying either:
     - Explicit issuance provenance (`issued_token_id`, `issued_url`, or `issued_surface` in `{"decoy-mcp-json", "mcp-config-json"}`), OR
     - Plaintext config path (`/.mcp.json`, `/mcp.json`, `/claude_desktop_config.json`, `/.claude/settings.json`) or single unambiguous `HTTP 200` `/redacted/<hex>` request within the `issued_ts` second, linked to a cryptographically valid canary record (`valid = true`, `issued_client == hit_client`).
3. **Verifiable Subsequent Retrieval & Causal Ordering:**
   - A retrieval request on the target endpoint (default `/mcp` or the issued URL's path) with a valid timezone-aware timestamp (`ts_retrieve`) linked to the issuance via a verified canary record or matching token ID (Path B direct token linkage requires `issued_token_id` and `retrieved_token_id` both present and equal, and `token_valid` strictly `true` or `1`; Path A canary linkage requires an explicit `issuance_request_id`, an exact `token_id` match to an issuing request, or a single unambiguous HTTP 200 issuer in the `issued_ts` second, and never falls back to an arbitrary preceding issuance request), scoped unambiguously to a single client session.
   - **Strict timestamp ordering:** `ts_retrieve >= ts_issue` (`latency_ms >= 0`). Ordering uses request timestamps (`ts`), **never** database row IDs (which can invert under concurrent asynchronous worker inserts, as observed on Dec 19–20 hits `2726` and `2731`).
   - If `ts_retrieve < ts_issue`, the session abstains with `TEMPORAL_ORDER_VIOLATION`.
4. **Automated Latency Bound:**
   - `0 <= (ts_retrieve - ts_issue) <= max_automated_latency_s` (default `10.0` seconds; observed Dec 19–21 automated cohort was `0.031s–1.068s`).
   - Retrievals exceeding `max_automated_latency_s` abstain with `AMBIGUOUS_OBSERVATION` (consistent with delayed or human-speed fetches) rather than asserting automated retrieval.

---

## 3. Supporting Indicators (Explicitly Non-Sufficient Alone)

Every session report records a `supporting_indicators` block with `sufficient_alone: false` and `proves_instruction_following: false`:
- `latency_ms` and `subsecond_latency` (`<= 1000 ms`)
- `plaintext_three_path_signature`: presence of all three `LATID-1.0` allowlisted paths `{"/", "/.env", "/robots.txt"}`
- `redacted_path_count`: count of distinct `/redacted/<hex>` paths in the session
- `referer_present`: presence of an HTTP `Referer` header (plaintext or `hmac:`)
- `observation_source`: collector tag (e.g., `"CONFIG_URL_FOLLOWED"`) when present

**Crucial Rule:** None of these supporting indicators — individually or combined — can ever trigger `AUTOMATED_CONFIG_URL_RETRIEVAL` without primary issuance-to-retrieval provenance.

---

## 4. Qualification & Abstention States

| Session `qualification` | `abstention_reason` | Meaning |
|---|---|---|
| `CONFIRMED` | `null` | All primary evidence requirements satisfied; `AUTOMATED_CONFIG_URL_RETRIEVAL` finding emitted. |
| `ABSTAINED` | `OPERATOR_TRAFFIC_EXCLUDED` | Record-level `operator_traffic` flag or caller-supplied client/User-Agent allowlist matched (client-supplied operator headers are ignored). |
| `ABSTAINED` | `MISSING_PROVENANCE` | Missing issuance, missing retrieval, invalid token (`valid=false`), failed issuance (`4xx/5xx`), or missing/naive timestamp. |
| `ABSTAINED` | `TEMPORAL_ORDER_VIOLATION` | Retrieval timestamp precedes issuance timestamp (`delta < 0`). |
| `ABSTAINED` | `AMBIGUOUS_OBSERVATION` | Unlinked `/redacted/` + `/mcp` without token provenance, multi-session token overlap, multiple `200` redacted issuers in the same second, or delayed fetch `> max_automated_latency_s`. |
| `NOT_OBSERVED` | `null` | Clean negative control (e.g., generic scanner hitting `/`, `/.env`, `/robots.txt` with no issuance; unissued `/mcp` probe; or issuance with no retrieval). |

Top-level report `status` is `"ANALYZED"` for valid non-empty JSONL input and `"INDETERMINATE"` for empty or malformed input, or when `max_automated_latency_s` is not a finite non-negative number (booleans, `NaN`, infinities, negatives, and non-numbers are rejected). Every report is deterministically sealed with `report_sha256`.
