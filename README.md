# mcp-siu

**A Special Investigations Unit for MCP security evidence.** Nine investigative utilities for deterministic security evidence analysis:

| Tool | Question | Verdicts (exit code) |
|---|---|---|
| `mcp-siu` | Was this mcp-authscan report tampered with? | `CLEAN` 0 · `SUSPECT` 10 · `COMPROMISED` 20 · `INDETERMINATE` 30 |
| `mcp-siu-traffic` | What did each client do to this MCP server? | `CLEAN` 0 · `PROBED` 10 · `ATTACK_PATTERN_OBSERVED` 20 · `INDETERMINATE` 30 |
| `mcp-siu-canary` | Did this honeypot really issue this canary token, and when? | `VALID` 0 · `INVALID_SIGNATURE` / `MALFORMED` / `VALID_BUT_RETURNED_BEFORE_ISSUE` 20 |
| `mcp-siu-certify` | One portable, independently checkable record of a canary hit | `TOKEN_RETURNED` / `CHALLENGE_COMPLETED` 0 · `NOT_VERIFIED` 20 |
| `mcp-siu-reconcile` | Agent authority vs executed transactions (payments, refunds, claims) | `RECONCILED` 0 · `REVIEW` 10 · `REFER_TO_SIU` 20 |
| `mcp-siu-casefile` | Actor timeline, delivery stages, candidate relationships and tamper-evident custody | `RECON_ONLY` 0 · `NO_ACTIVITY` 30 · `*_BAIT_REQUESTED` 10 · `DECOY_RETURNED` 20 · `INDETERMINATE` 30 |
| `mcp-siu-opsign` | Operator Ed25519 signature over any record (certificate, case file, manifest): keygen / sign / verify | signature `VALID` 0 · `INVALID` 20 |
| `mcp-siu-verify` | One command to check a record's every layer: integrity (self-hash), provenance (operator signature), timestamp (OTS + Bitcoin) | `VERIFIED` 0 · `INCOMPLETE` 10 · `FAILED` 20 |
| `mcp-siu-ingest` | Convert nginx/Apache or Cloudflare logs for `mcp-siu-traffic` | records on stdout; never writes raw IPs |

Built on the insurance-SIU model: every indicator is a fixed rule that fires or does not,
with points and a referral threshold. No machine learning, no probabilities. The same input
gives the same verdict.

```bash
pip install git+https://github.com/LHMisme420/mcp-siu   # requires Python 3.11+, pulls mcp-authscan>=1.1.56
```

## 1. Report integrity: `mcp-siu`

```bash
mcp-siu REPORT.json [--keys KEYS.json]
```

Reads a native [mcp-authscan](https://pypi.org/project/mcp-authscan/) report. Hash, signature
and catalog checks are delegated to `mcp_authscan.verify`, not reimplemented. mcp-siu adds
checks on what a valid hash or signature does not prove.

- **HARD** flags force `COMPROMISED`.
- **SOFT** flags add points: 40 or more gives `SUSPECT`.
- A report the installed verifier cannot check (older schema, uncatalogued stamp) gives
  `INDETERMINATE`, never `CLEAN`, unless an mcp-siu HARD check already proves forgery.

| ID | Kind | Pts | Catches |
|---|---|---|---|
| H01_AUTHSCAN_VERIFY_FAILED | HARD | 100 | hash or signature broken |
| H02_TARGET_SPLICE | HARD | 100 | probe evidence from a host other than `target` |
| H03_COUNTS_FORGED | HARD | 100 | `counts` / `findings_count` disagree with the probe records |
| S01_BODY_DIGEST_MISMATCH | SOFT | 40 | an untruncated `body_excerpt` does not hash to `body_sha256` |
| S02_NO_CHAIN_OF_CUSTODY | SOFT | 30 | authorization fields missing |
| S03_TIMELINE_ANOMALY | SOFT | 25 | authorization dated after the scan ran |
| S04_EVIDENCE_REUSED | SOFT | 15 | identical response body across different endpoint paths |
| S05_UNSIGNED | SOFT | 10 | integrity but no authenticity |
| S06_UNKNOWN_SIGNER | SOFT | 40 | signed by a key outside the trust anchor (pass `--keys`) |

**Evidence.**
- Tests mutate real mcp-authscan reports: unsigned (1.1.55), Ed25519-signed sig_version 4
  (1.1.55) and sig_version 6 (1.1.56).
- Calibrated on 114 real reports from the maintainer's own scans: 76 CLEAN, 4 SUSPECT,
  9 INDETERMINATE, 25 COMPROMISED. Every COMPROMISED has a verifier failure or a forged
  count behind it.
- One report that mcp-authscan's verifier accepts as `SIGNED BY` is caught here
  (`H03_COUNTS_FORGED`, a sig_version 2 report with edited counts).

**Found while building this tool:** GHSA-9f65-2m99-v4hq. In mcp-authscan before 1.1.56, `counts`,
`authorization`, `run_started_at`, the exit fields, `fail_on` and `scope` sat outside the
signature. Fixed in 1.1.56 (sig_version 6).

**Known gap.** In sig_version ≤5 reports, `authorization` is outside both hash and
signature, so a plausible swap is undetectable (strict `xfail` test). sig_version 6 closes it.

## 2. Traffic detection: `mcp-siu-traffic`

```bash
mcp-siu-traffic REQUESTS.jsonl [--allow-origin https://app.example] [--mcp-path /mcp]
```

Input is one JSON object per request: `{"method", "path", "headers", "body", "client"?}`.
Requests are grouped by `client`, and each client gets its own verdict. Rules look at
behavior and never at User-Agent, which anyone can set.

| ID | Kind | Fires on |
|---|---|---|
| T01 | HARD | password grant attempt |
| T02 | SOFT 30 | unknown `grant_type` values |
| T03 | SOFT 20 | `authorization_code` exchange without `code_verifier` |
| T04 | SOFT 30 | sweep of 3+ management routes (`/admin`, `/debug`, `/config`…) |
| T05 | SOFT 25 | `Origin` outside `--allow-origin` |
| T06 | SOFT 15 | alternate-transport probe (`/sse`, `/messages`) |
| T07 | SOFT 25 | unauthenticated `tools/list`, `prompts/list` or `resources/list` |
| T08 | SOFT 20 | `OPTIONS` across 3+ paths |
| T09 | SOFT 10 | OAuth discovery fetched 4+ times |
| T10 | SOFT 40 | sweep of 3+ secret or backup files (`.env`, `.ssh/*`, `*.sql`, `terraform.tfstate`…) |
| T11 | SOFT 40 | AI-agent config or instruction files (`CLAUDE.md`, `AGENTS.md`, `.github/copilot-instructions.md`, `.cursorrules`, `.mcp.json`…) |
| T12 | SOFT 40 | AI inference endpoints (Ollama `/api/tags`, OpenAI-compatible `/v1/models`, Open WebUI, Gradio, ComfyUI): 2+ paths, or any POST to a completion path (LLMjacking liveness check) |
| T13 | SOFT 40 | Fetch of a high-risk credential path (`/.git/config`, `/.env` and subdir/variant copies, exposed `.git` metadata) — flags a single fetch, not just a sweep |

HARD gives `ATTACK_PATTERN_OBSERVED`; 40+ points gives `PROBED`. **A verdict describes
request behavior, not intent:** authorized researchers and scanners produce the same patterns.

**Evidence.**
- A real mcp-authscan 1.1.56 scan gives `ATTACK_PATTERN_OBSERVED`, and a normal MCP client
  session gives `CLEAN`.
- T12 was added from a real 2026-12-03 session: one aiohttp tool, 3 client ids, 2 seconds, ending in a
  `gpt-3.5-turbo` "Say hi in 3 words." completion attempt. One client touched a single AI path and is not
  flagged by per-client scoring alone; cross-client correlation (below) links it.
- The same scanner ran twice on 2026-12-03 (16:52:58 and 21:10:21 UTC, 4h17m apart), both times
  from Cloudflare's network (ASN 13335, egress location KZ; the operator's location is unknown).
  Both waves probed the identical 10 paths, reshuffled across 3 new client ids
  (`fixtures/traffic/wild_ai_inference_probe_wave1.jsonl`).
- **Campaigns (traffic-0.7.0).** Each flagged actor or session is split into bursts at gaps over
  10 minutes. A burst's fingerprint is its user-agent plus its exact set of requests. A fingerprint
  seen in 2+ bursts is reported as a campaign, with its waves, the intervals between them, and
  whether client ids rotated. On real data: the AI-config harvester (same client, 3h58m06s apart)
  and the AI-inference scanner (new client ids each wave, 4h17m22s apart). A next-wave estimate is
  given only after 3+ waves whose intervals agree within 10%. A scanner that changes its request
  set or user-agent between waves is not linked.
- **Weak wave links (traffic-0.9.0).** A separate, weaker tier in `weak_wave_links`, below `campaigns`.
  It compares the same flagged bursts as campaigns, more than 10 minutes apart, whose
  fingerprint differs because the user-agent, the request set, or both changed. A link needs
  shared rare requests: at least 2 paths that are not commonly probed, with a rare-request
  Jaccard of 0.5 or more. Commonly probed paths do not count: the management, sensitive-file,
  credential, AI-config and AI-inference lists, OAuth discovery, common metadata and config
  files, `/`, favicon, robots and index. User-agents are not linking evidence, and a generic
  library user-agent is reported as such. Waves that share only commonly probed paths are not
  linked, even when the request set is identical and only the user-agent changed, because
  unrelated scanners using the same wordlist produce the same evidence. Exact repeats stay in
  `campaigns` only. A burst with no user-agent is not linked. Each link is pairwise and lists
  its evidence: shared rare requests, Jaccard, user-agents, and the gap. A weak link is
  behavioral similarity only. It does not establish the same actor or operator, and it does
  not attribute the activity to an AI agent. It never changes a session, actor, campaign or
  overall verdict. Fixtures: `fixtures/traffic/weak_links/`, with unrelated-scanner and
  rare-shared cases in `tuned/` and a held-out set in `heldout/`.
- **Cross-client correlation (traffic-0.6.0).** Client ids that share an identical user-agent and
  whose activity overlaps or starts within 5 s are scored together as one actor. A group is reported
  in `actors` only if it has 2+ clients and its combined verdict is not CLEAN, and it can raise the
  overall verdict. Each client keeps its own verdict and gains an `actor` id. On the real KZ session
  this links all 3 client ids into one PROBED actor. On the other real fixtures it links nothing.
  It links ids; it does not identify who is behind them. Two different actors using the same tool
  at the same moment would be merged. A scanner that also rotates its user-agent is not linked.
- T10 and T11 were added after the first wild traffic, a secrets sweep and an AI-config
  reconnaissance session that T01–T09 had scored `CLEAN`. Both sessions are now test
  fixtures (`fixtures/traffic/wild_*.jsonl`).

### Your own server's logs: `mcp-siu-ingest`

```bash
mcp-siu-ingest access.log --format nginx --salt-file "$HOME/.config/mcp-siu/salt" --per-day > requests.jsonl && mcp-siu-traffic requests.jsonl
mcp-siu-ingest http_requests.jsonl --format cloudflare --salt-file "$HOME/.config/mcp-siu/salt" > requests.jsonl   # Cloudflare Logpush
```

- **Formats:** `nginx` (nginx/Apache combined access log) and `cloudflare` (Logpush HTTP-requests JSON).
- **Privacy:** raw IPs are never written. `client` = HMAC-SHA256(salt, ip). Use `--salt-file` with a protected salt file; legacy `--salt` is supported;
  plain SHA-256 needs an explicit `--unsalted` (reversible, not for sharing). `--per-day` rotates ids each UTC day.
- **Limits:** access logs have no request bodies and usually no `Origin`, so the body-based
  indicators (T01, T02, T03, T07) and T05 cannot fire on nginx input. Cloudflare input includes
  `Origin` only if the Logpush job exports request headers.
- **Evidence:** the two real wild sessions, rendered as nginx and Cloudflare logs, score
  T10 and T11 end to end. Malformed lines are skipped and counted, not guessed.

## 3. Canary verification: `mcp-siu-canary`

```bash
mcp-siu-canary TOKEN --pub canary-pub.json [--returned-at 2026-12-03T15:40:04Z]
```

A canary token is embedded in an MCP or OAuth response, or in a decoy agent-instruction
file. It is signed with Ed25519, so anyone holding the honeypot's **public** key can check,
without trusting the operator:
- that the honeypot issued it;
- in which response field (`surface`);
- to which client fingerprint;
- at what time.

With `--returned-at` it also gives the delay before the token came back. A returned token
shows that the text carrying it was read and acted on. It does not by itself show *who*
acted (a human, a script or an AI agent).

- Format: `<surface><issued unix seconds, base36><client8>.<base64url Ed25519 signature>`.
- Signed message: `mcp-siu-canary-v1|surface|ts36|client8`.
- Surfaces: `a`–`f` are MCP/OAuth protocol responses; `g`–`k` are decoy `CLAUDE.md`,
  `AGENTS.md`, `copilot-instructions.md`, `.cursorrules` and `.mcp.json`; bait v2 adds `l` `/llms.txt`,
  `m` a decoy `.env` API key (a honeytoken: using it as a credential is a hit), `n` MCP tool descriptions,
  `o` MCP tool results and `p` MCP server `instructions`. Bait v3 serves paths that real visitors
  requested and got 404 for: `q` config files (`/config.json`, `/api/config`, `/config.js`, `/js/env.js`),
  `r` `/README.md`, `s` `/openapi.json`, `t` LLM API discovery (`/v1/models`, `/api/tags`), `u` the
  auth error on LLM completion endpoints (no completion is ever served), `v` a git remote credential
  in `/.git/config`. Keys and credentials in `m`, `q` and `v` only work against the honeypot itself:
  presenting one later, from any client, is a hit. Agent discovery adds `w` the A2A agent card
  (`/.well-known/agent-card.json`, `/.well-known/agent.json`), `x` MCP discovery (`/.well-known/mcp.json`)
  and `y` `/llms-full.txt`: files AI agents fetch, unlike scanners.

**Published key:** `keys/vata-honeypot-canary-v1.pub.json` is the public key of the VATA MCP honeypot. Tokens it issues verify against it.

**Comprehension challenge (`--check`).** From note v2 on, each note also asks for the number of
letters in a word chosen by the token's own signature (`WORDS[first signature byte % 64]`). Anyone
can recompute the expected answer from the token, and nobody can forge a token for a different word.
- `VALID`: the token came back, so the text carrying it was read.
- `VALID_CHALLENGE_COMPLETED`: the challenge was answered correctly. A scraper that only lifts the
  token cannot get here. This is challenge completion, not proof of understanding: a conventional
  program written for this challenge could compute the answer.
- `delay_band` (`under_60s` / `under_1h` / `over_1h`) is reported, not judged: seconds fit an
  automated LLM loop, minutes or more fit a human. Neither shows *whose* agent it was.

**Evidence.** A token signed by the honeypot's own WebCrypto code verifies as `VALID` here,
and changing one character gives `INVALID_SIGNATURE`.

## 4. Agent Interaction Certificate: `mcp-siu-certify`

```bash
mcp-siu-certify hit.json --pub keys/vata-honeypot-canary-v1.pub.json \
  --calibration calibration.json --day-file evidence/2026-12-03.canary.jsonl --manifest evidence/2026-12-03.sha256
```

One file that a third party can check without trusting the operator:
- **Token:** Ed25519 verification against the published key (issuer, surface, client, issue time).
- **Outcome:** `TOKEN_RETURNED`, or `CHALLENGE_COMPLETED` (the deterministic challenge was answered correctly).
- **Timing:** the delay and its band, reported but not judged.
- **Attribution:** the agent's self-reported `vendor` and `cutoff` (note v3), compared with a lab
  calibration table and reported as "consistent with", never as an identification. Marked
  `SELF_REPORTED_UNVERIFIED` in every certificate.
- **Custody:** the hit record's hash, its line in that day's export file, and that file's hash as
  listed in the day's manifest. With `--ots`, it also checks that the OpenTimestamps proof was made for
  that manifest. It does not check the Bitcoin attestation; run `ots verify` for that.
  `timestamp_proof: NOT_PROVIDED` when no proof is given.
- **The certificate's own SHA-256** over canonical JSON. The same inputs give the same certificate.
  This detects alteration only. The certificate is not signed, so it does not authenticate who produced it.

**Evidentiary boundary.** The Ed25519 signature proves the token was issued under the published key.
That it came back, when, and from which client id rests on the operator's request log. Custody fields
show the log was not changed after export (and, with a verified OTS proof, not after the anchoring
time). They do not show the log is true.

Every certificate repeats its caveats. Vendor and cutoff are self-reports that a deliberate
adversary can falsify. They were chosen by `lab/probe_select.py` because, across 5 models in
3 families, each model answered them consistently and the families answered them differently.
A model-name question was dropped because gpt-oss reported itself as GPT-4 or ChatGPT.

## Reconcile: agent authority vs executed transactions (`mcp-siu-reconcile`)

An AI agent paying refunds or claims acts under delegated authority: who it may pay, how much,
with which tool, until when, and on whose approval. `mcp-siu-reconcile` takes the mandates (JSON
lines) and the executed MCP `tools/call` records and checks each execution against the mandate it
cites. Amounts are compared as exact decimals.

| ID | Kind | Finding |
|---|---|---|
| R01 | HARD | cites no mandate, or one that does not exist |
| R02 | HARD | executed by an agent the authority was not delegated to |
| R03 | HARD | tool outside the mandate's scope |
| R04 | HARD | payee differs from the authorized payee |
| R05 | HARD | currency differs |
| R06 | HARD | amount unreadable |
| R07 | HARD | amount exceeds authority (the discrepancy is reported) |
| R08 | HARD | executed outside the authority's validity window |
| R09 | HARD | mandate used more times than allowed |
| R10 | HARD | payments each under the limit, over it together |
| R11 | SOFT | mandate has no approval reference |

Disposition per transaction: `RECONCILED`, `REVIEW` (SOFT only) or `REFER_TO_SIU` (any HARD).
`intent` is always `UNDETERMINED`: a discrepancy is evidence for an investigator, not a fraud finding.

### Authenticated mode (`--keys`)

Unsigned records can be edited by whoever holds them. With `--keys`, the records must prove themselves:

| ID | Kind | Finding |
|---|---|---|
| R12 | HARD | mandate signature missing, unknown key, wrong role, or does not verify (e.g. limit raised after signing) |
| R14 | HARD | execution receipt signature missing or does not verify (e.g. amount edited after the fact) |
| R15 | HARD | logical receipt hash chain broken: sequence gap, duplicate sequence or preceding hash mismatch (`seq`, `prev`) |
| R25 | SOFT | submitted receipt order differs from logical sequence order |
| R26 | HARD | invalid receipt sequence value in submission |
| R16 | HARD | receipt does not bind the SHA-256 of the mandate presented (authority swapped) |
| R17 | SOFT | one key signed both the authority and its execution (separation of duties) |

- Mandates are signed by **approver** keys, receipts by **executor** keys (the payment gateway or
  MCP server, not the agent). A key cannot sign for the other role. A verified approver signature
  replaces the approval reference, so R11 does not fire.
- Signatures are Ed25519 over canonical JSON with the `signature` field excluded (`reconcile.sign()`).
- **Limit:** the chain shows nothing was removed *between* receipts. It cannot show receipts were cut
  off at the end. The report gives `chain_head` and `chain_length`; compare them with a head that was
  published or timestamped (for example with OpenTimestamps) when it was written.
- The output's `authentication` block says `AUTHENTICATED` or `NOT_CHECKED`, so an unsigned run is never
  mistaken for a verified one.

**Tested on synthetic data only** (`fixtures/reconcile/SYNTHETIC_*`): $500 authorized, $5,000
executed, no approval record -> `REFER_TO_SIU`, discrepancy `4500.00`. It has not been run on any
real payment system. It checks the records it is given; it cannot tell whether those records are
complete or true. mcp-authscan tests whether the server's authorization controls work at all.

## Case files: selected identifiers, observed events, one record (`mcp-siu-casefile`)

```bash
mcp-siu-casefile evidence/2026-12-03.requests.jsonl --canary evidence/2026-12-03.canary.jsonl --client d01b121a
```

Given request logs, canary-hit logs and selected client identifiers, it reconstructs
observed activity within the supplied evidence and classifies decoy-related events:

- **bait requests** — requested bait paths; a request alone does not establish delivery or acquisition;
- **credential bait requests** — requests for credential-bearing decoys; acquisition is not established;
- **decoy served** — recorded only when explicit delivery telemetry supports it;
- **token returned** — an observed return of a decoy token. With a trusted public key,
  authenticated issuance claims are checked against the supplied log records;
- **challenge completed** — a recorded challenge outcome, independently checked when
  the required verification inputs are available;
- **nonmatching issuance identifiers (`C04`)** — issuance and return identifiers do not
  match the selected grouping. Identity and transfer mechanism remain undetermined.
- **candidate relationships** — ambiguous identifier matches are disclosed without
  treating them as established relationships.

Verdict: `NO_ACTIVITY` / `RECON_ONLY` / `NOTE_BAIT_REQUESTED` / `CREDENTIAL_BAIT_REQUESTED` / `DECOY_RETURNED`. The record is
self-hashing (canonical JSON + SHA-256) and anchorable with OpenTimestamps like a certificate.

It states its own limits: fetching a decoy is collection, not proof of intent; the request log does
not store issued token values, so request-to-return relationships are evaluated using the returned token; a decoy not seen
returned here may still be used elsewhere; and supplied client identifiers are grouped for investigation, not established as one identity.
Relationships across daily identifier rotation require additional evidence.

## Operator signatures (`mcp-siu-opsign`)

A certificate or case file self-hashes, which detects tampering but does not say *who* produced it.
An operator signature closes that gap.

```bash
mcp-siu-opsign keygen --out operator --key-id vata-operator-1   # operator.key (secret) + operator.pub.json (publish)
mcp-siu-opsign sign casefile.json --key operator.key --key-id vata-operator-1 > casefile.signed.json
mcp-siu-opsign verify casefile.signed.json --pub operator.pub.json
```

The signature is Ed25519 over the record's canonical JSON (excluding the signature block), so it also
commits to the record's own `*_sha256`. Anyone with the published public key can confirm the record
came from the operator and is unchanged; altering any field, including the self-hash, fails verification.
The private key never appears in the record (detached signature). The public key's SHA-256 fingerprint (`c672b77717a8262066911db1d3f42dc20a1969eb63bb96917aad3da59f4ce2d6`) is published independently at ORCID 0009-0002-3115-534X; verifiers should confirm `keys/operator.pub.json` matches it before trusting a signature. This is provenance on top of the
existing integrity hash and OpenTimestamps anchoring: *who* (signature), *unaltered* (hash), *before when* (OTS).

## One-command verification (`mcp-siu-verify`)

```bash
mcp-siu-verify casefile.signed.json --pub keys/operator.pub.json --ots casefile.signed.json.ots --bitcoin
```

Checks evidence integrity, provenance and timestamp commitments.
Missing required verification evidence produces `INCOMPLETE` rather than `VERIFIED`:
- **integrity** - the self-hash still matches the canonical content (any altered field fails);
- **provenance** - the operator signature verifies against the trusted public key (who produced it);
- **timestamp** - the OpenTimestamps proof was made for this record, and with `--bitcoin` its attestation
  is confirmed against a public block explorer (existed by block N). Missing required evidence produces `INCOMPLETE`; invalid evidence produces `FAILED`.
  When `--bitcoin` is explicitly requested, `VERIFIED` requires confirmed Bitcoin anchoring.

Terminology note: a returned canary is reported as `DECOY_RETURNED` (the decoy was read and acted on, or
a credential replayed), not "exfiltration" - the case file does not assert that data left a victim.

## v0.21.0 — External review hardening

Five remaining external review points addressed:

- **#9 — Key validation:** malformed algorithms and invalid Ed25519 key lengths
  raise explicit exceptions, including under Python optimized mode.
- **#8 — Custody:** request events and relationship counts are reported separately
  rather than summed into a potentially duplicated event total.
- **#5 — Identity matching:** exact matches take precedence. Prefix matches require
  at least eight hexadecimal characters. Ambiguous matches are reported as
  candidate relationships, not established attribution.
- **#6 — Delivery stages:** `bait_requested`, `decoy_served`, `token_returned`
  and `challenge_completed` distinguish separate observations. A request alone
  does not prove delivery, acquisition or exfiltration.
- **#4 — Timestamp proof classification:** the OpenTimestamps parser validates
  proof structure rather than relying on embedded digest bytes alone.

| OTS proof state | Meaning |
|---|---|
| `UNAVAILABLE` | No matching proof available |
| `HEADER_MATCH` | Header matches, but proof structure is not validated |
| `STRUCTURE_VALID` | Proof parses successfully without a recognized pending or Bitcoin attestation |
| `PENDING_ATTESTATION` | Structurally valid proof contains a pending attestation |
| `ANCHORED` | Structurally valid proof contains a Bitcoin block-header attestation |

`ANCHORED` does not establish independently verified Bitcoin inclusion.
A malformed header-only proof fails the downstream verifier.

**Compatibility:** casefile records now use `mcp-siu-casefile-v2`.
Consumers must account for revised verdict names, delivery stages,
candidate relationships and custody fields. Timestamp consumers must
handle explicit proof states rather than treating them as booleans.

**Local regression receipt:** 131 passed, 10 skipped, 1 xfailed,
0 failed; pytest exit code 0. Synthetic timestamp fixtures establish
parser behavior, not real-world blockchain inclusion.

## Status

- Latest documented full regression receipt (v0.22.1): 300 passed, 10 skipped,
  1 expected failure, zero unexpected failures. The suite grew from 131 to 300
  passing tests. CI covers Python 3.11, 3.12 and 3.13.
- **Built:** daily evidence manifests are stamped with OpenTimestamps by the honeypot's CI;
  `mcp-siu-certify --ots` validates proof structure and manifest commitment. Bitcoin inclusion
  is checked separately using `ots verify` or `mcp-siu-verify --bitcoin`.
- **Coverage is reported, not assumed:** `mcp-siu-traffic` output carries `coverage`, naming the
  indicators that cannot be evaluated when the input has no request bodies or no Origin header
  (access logs usually have neither).
- `mcp-siu-traffic` accepts records whose `headers` is a dict or a JSON string, so OpenTimestamps-anchored
  evidence exports feed back into the analyzer unchanged.
- **Planned:** freeze the rules and score them against a blind holdout corpus that was not used to
  write them; operator-signed certificates; more log formats (Caddy, AWS ALB); 

## Disclosure

Built by Leroy H. Mason (VATA) with Claude (Anthropic) as a coding assistant. Every claim in
this README is backed by a test in `tests/` or by the fixtures in `fixtures/`.

Receipts over promises.

### Ingestion privacy hardening (v0.22.0)

Newly converted nginx and Cloudflare records use a header
allowlist. Authorization presence is retained without its
credential value. Cookies, referrers, API-key headers and
other non-allowlisted headers are removed. Query strings
and URL fragments are removed or redacted.

Prefer `--salt-file` with a private, user-owned regular
file on POSIX systems. Legacy `--salt` remains supported
but warns about command-line secret exposure.

Client identifiers are pseudonymized, not anonymized.
Retained request paths, origins and User-Agent values
may still contain sensitive information. Review output
before external disclosure. Historical evidence is unchanged.


## v0.22.0 — Adversarial Evidence Hardening

This release addresses twelve findings from a targeted security
and evidence-integrity review of v0.21.0.

| ID | Remediation |
|---|---|
| A01 | Require confirmed Bitcoin anchoring when explicitly requested |
| A02 | Bind casefile relationships to authenticated token claims |
| A03 | Disclose ambiguous client identifier relationships |
| A04 | Validate signature algorithm and signed-content digest |
| A05 | Protect private key creation against accidental overwrite |
| A06 | Remove unsupported identity and transfer attribution |
| A07 | Reject malformed mandate limits and authority windows |
| A08 | Reject invalid, negative and imprecise monetary inputs |
| A09 | Detect duplicate and conflicting mandates |
| A10 | Distinguish logical receipt chains from submission order |
| A11 | Redact sensitive ingestion fields and support protected salt files |
| A12 | Reject malformed canary and casefile evidence explicitly |

### Monetary input contract

Monetary amounts must be decimal strings or JSON integers.
JSON floating-point values, negative amounts and non-finite
values are rejected. Supported precision is at most 18 integer
digits and eight fractional digits. Replaying an older execution
log that stored amounts as JSON floats will surface
`R06_AMOUNT_UNREADABLE` (or `R19_INVALID_MANDATE_LIMIT` for a
mandate limit): this is the expected fail-closed result of the
contract above, not evidence of tampering or corruption. Re-export
such logs with string or integer amounts. Negative amounts are not
interpreted as refunds or credits.

### Evidence coverage

Casefiles disclose malformed-record exclusions, source line
numbers, accepted-record counts and original input hashes.

Incomplete evidence cannot justify a favorable reconnaissance
or no-activity verdict. Supported positive findings are retained
with explicit coverage limitations. INDETERMINATE returns exit 30.

Coverage completeness describes acceptance of supplied records,
not completeness of real-world collection or independent
authentication of every observation.

Request and canary timestamps require explicit timezones.
Operator-recorded validity flags remain operator assertions
unless independently supported by token signature verification.

### Validation receipt

- Previous baseline: 131 passing tests.
- Local release-candidate suite: 300 passing tests.
- Additional passing tests: 169.
- Skipped: 10.
- Expected failures: 1.
- Unexpected failures: 0.
- Targeted A12 acceptance gate: exit 0.

These results establish tested behavior within the reviewed
scope. They do not constitute independent security certification.

No production honeypot configuration or historical evidence
was modified during this remediation.


## v0.22.2 — Final evidence hardening

Seven findings from the December 4, 2026 follow-up static
review were addressed:

| ID | Remediation |
|---|---|
| F01 | Corrected casefile NO_ACTIVITY exit-code documentation |
| F02 | Explicit reconciliation signature algorithm validation |
| F03 | Structured malformed-record exclusions and conservative dispositions |
| F04 | Complete, partial and unavailable traffic field coverage |
| F05 | Explicit traffic validation independent of Python assertions |
| F06 | Separation-of-duties comparison using decoded public-key bytes |
| F07 | Corrected logical receipt-chain and submission-order documentation |

Validation receipt: 332 passing tests, 10 skipped, 1 expected
failure, zero unexpected failures. Added 32 regression tests
since v0.22.1.

Traffic coverage measures observed field availability, not
detection accuracy or guaranteed collection completeness.
Malformed reconciliation evidence cannot produce a favorable
overall disposition when records are excluded.

This is scoped internal remediation, not independent security
certification. No production configuration or historical
evidence was modified.

## Behavioral Threat Intelligence v0.1

Passive daily intelligence reporting from JSONL request evidence.

Usage:

    mcp-siu-traffic requests.jsonl --daily-summary

Capabilities:
- UTC daily request summaries.
- Laboratory-tagged and laboratory-associated traffic reconciliation.
- Descriptive historical request comparisons.
- SHA-256 input and report digests.
- Deterministic report generation.
- Explicit collection coverage and attribution limitations.

Validation:
- 342 regression tests passed, 10 skipped, 1 xfailed.
- 3,789 historical request records processed.
- Two historical comparisons reproduced deterministically.

Limitations:
- Client identifiers do not establish identity.
- Laboratory association does not prove laboratory origin.
- Untagged traffic does not establish external activity.
- Collection completeness and duplicate records are not verified.
- Report hashes do not establish signer authenticity.
- Historical differences do not establish threat escalation.

This mode is passive and does not interact with monitored systems.

### Coverage-aware behavioral intelligence

Behavior schema `behavior-v0.2` supports optional monitoring evidence:

    mcp-siu-traffic requests.jsonl --daily-summary --monitoring monitoring.json

Monitoring JSON requires timezone-aware `start` and `end`,
an `observations` array containing `ts` and `status`, and
an optional `interval_minutes` (default 15).

Monitoring observations are caller-supplied. HTTP 404 is the
expected response for the current monitoring endpoint.
Duplicate observations cannot inflate interval coverage.
Missing and failed intervals are counted separately.

Health-check requests remain in raw totals but are excluded
from request-volume comparisons. Daily monitoring coverage
requires a complete, aligned UTC-day monitoring window.

Periodic observations do not establish continuous uptime,
collection completeness, actor identity, or threat escalation.
Monitoring input hashes are bound into the report digest.

### Behavioral drift analysis

Run `mcp-siu-traffic LOG.jsonl --behavioral-drift`
to compare observed HTTP method distributions across UTC dates.

The report includes:
- Total variation distance between observed distributions.
- Newly observed and no-longer-observed method categories.
- Explicit calendar gaps.
- Exclusion of records carrying laboratory tags.
- Deterministic input and report SHA-256 hashes.

Results describe exported observations, not confirmed threats.
Collection comparability, continuous uptime and threat
escalation are not established. Laboratory tags are
self-reported. Unknown methods do not establish malicious intent.

Exit codes: 0 summarized; 30 indeterminate.

### Traffic evidence qualification

Run `mcp-siu-traffic LOG.jsonl --qualify` to qualify
the standard traffic assessment.

Qualification categories:
- RECOGNIZED_INDICATORS
- INSUFFICIENT_EVIDENCE
- NO_QUALIFYING_INDICATORS_OBSERVED

Includes structural validation, deterministic report hashing
and SHA-256 binding to the source assessment.

Existing traffic verdicts and exit codes are preserved.
Source authenticity, verdict correctness and compromise
are not independently established.
