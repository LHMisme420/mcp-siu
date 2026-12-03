# mcp-siu

A Special Investigations Unit for MCP scan pipelines. It reads a native
[mcp-authscan](https://pypi.org/project/mcp-authscan/) report and returns a
deterministic fraud verdict: `CLEAN` (0), `SUSPECT` (10), `COMPROMISED` (20) or
`INDETERMINATE` (30).

    pip install git+https://github.com/LHMisme420/mcp-siu   # pulls mcp-authscan>=1.1.56
    mcp-siu REPORT.json [--keys KEYS.json]

## Model

Insurance-SIU style: every indicator is a fixed rule that either fires or does not.

- **HARD** flags (integrity breaks) force `COMPROMISED`.
- **SOFT** flags add points. 40 or more points gives `SUSPECT`.
- Anything that cannot be evaluated gives `INDETERMINATE`, never `CLEAN`.

Integrity, authenticity and catalog checks are delegated to
`mcp_authscan.verify` and are not reimplemented. mcp-siu adds checks on fields
that `report_hash` does not cover.

| ID | Kind | Pts | Catches |
|---|---|---|---|
| H01_AUTHSCAN_VERIFY_FAILED | HARD | 100 | hash or signature broken (an unknown signer is S06; an uncheckable format/stamp gives INDETERMINATE) |
| H02_TARGET_SPLICE | HARD | 100 | probe endpoint on a host other than `target` |
| H03_COUNTS_FORGED | HARD | 100 | `counts` / `findings_count` disagree with the probe records (`counts` is outside report_hash) |
| S01_BODY_DIGEST_MISMATCH | SOFT | 40 | an untruncated `body_excerpt` does not hash to `body_sha256` |
| S02_NO_CHAIN_OF_CUSTODY | SOFT | 30 | authorization fields missing (outside report_hash) |
| S03_TIMELINE_ANOMALY | SOFT | 25 | authorization dated after the scan ran |
| S04_EVIDENCE_REUSED | SOFT | 15 | identical response body across different endpoint paths |
| S05_UNSIGNED | SOFT | 10 | report has integrity but no authenticity |
| S06_UNKNOWN_SIGNER | SOFT | 40 | signed by a key not in the trust anchor (pass `--keys`) |

**Determinism:** the same report bytes and the same mcp-authscan version give
the same output. The engine reads no wall clock.

**Tested:** 14 tests mutate real mcp-authscan 1.1.55 reports (probe set 2026.11.30.2), one unsigned and one Ed25519-signed (test key; public anchor in `fixtures/test-keys.json`),
mcp-authscan 1.1.55 report (probe set 2026.11.30.2) from a loopback OAuth
fixture (`fixtures/oauth_fixture_server.py`).

**Known gap (xfail), sig_version <=5 reports only:** `authorization` sits outside both report_hash and the signature, so a plausible swap cannot be detected. mcp-authscan 1.1.56 (sig_version 6) signs the scan record; tampering with a v6 report fails H01.

**Planned:** a false-positive check of S01 and S04 against a corpus of real
scans, and an attack-traffic detector (track A).

## Canary verification (`mcp-siu-canary`)

    mcp-siu-canary TOKEN --pub canary-pub.json [--returned-at 2026-12-03T15:40:04Z]

This checks a public-key-signed MCP canary token without trusting the honeypot operator. A valid token proves that the honeypot holding the matching key issued it, in that MCP response field (`surface`), to that client fingerprint, at that time. With `--returned-at` it also gives the delay before the token came back. Verdicts: `VALID` (0), `INVALID_SIGNATURE`, `MALFORMED`, `VALID_BUT_RETURNED_BEFORE_ISSUE` (20). Token format: `<surface><issued unix seconds in base36><client8>.<base64url Ed25519 signature>` over `mcp-siu-canary-v1|surface|ts36|client8`. **Tested:** a token signed by the honeypot's own JavaScript signing code verifies as VALID here, and changing one character gives INVALID_SIGNATURE.

## Traffic detection (`mcp-siu-traffic`)

    mcp-siu-traffic REQUESTS.jsonl [--allow-origin https://app.example] [--mcp-path /mcp]

This reads an MCP server request log in JSON-lines form, one record per request: `{"method", "path", "headers", "body", "client"?}`. Records are grouped by `client`, and each session gets a verdict: `CLEAN` (0), `PROBED` (10), `ATTACK_PATTERN_OBSERVED` (20) or `INDETERMINATE` (30). A verdict describes request behavior, not intent: authorized researchers and scanners produce the same patterns. The rules look at behavior and ignore User-Agent, which anyone can spoof. There are 11 indicators (T01-T11): password grant, unknown grant types, a code exchange without PKCE, a sweep of management routes, a foreign Origin, an alternate-transport probe, unauthenticated tools/prompts/resources listing, an OPTIONS sweep, repeated discovery, a sweep of sensitive files (T10), and requests for AI-agent config/instruction files such as CLAUDE.md, AGENTS.md or .cursorrules (T11). T10 and T11 were added after the first real traffic: both wild sessions in `fixtures/traffic/wild_*.jsonl` were scored CLEAN by T01-T09.

**Tested:** a real mcp-authscan 1.1.56 scan (37 requests) gives ATTACK_PATTERN_OBSERVED with 9 of 9 indicators, and a normal client session gives CLEAN. **Planned:** traffic from other scanners and real attackers, and log adapters (nginx, Cloudflare).

v0.1 (synthetic bundle format) is kept in `mcp_siu/legacy/`, with its tests skipped.
