# Post-Compromise Persistence Assurance

Status: EXPERIMENTAL / SYNTHETIC QUALIFICATION

PCPA evaluates caller-supplied persistence observations.

## Initial investigation domains

- Web shells
- Unauthorized accounts
- Privilege changes
- Scheduled tasks
- Services
- Alternative credentials
- Outbound activity

## Verdicts

| Verdict | Exit |
|---|---:|
| NO_PERSISTENCE_OBSERVED | 0 |
| PERSISTENCE_OBSERVED | 10 |
| INDETERMINATE | 20 |
| INVALID_EVIDENCE | 30 |

Positive observations take precedence over incomplete coverage.
Missing investigation domains cannot produce a negative verdict.

## Limitations

Evidence references are not independently authenticated.
The engine does not collect IIS telemetry, detect web shells,
validate evidence contents, or establish production containment.

NO_PERSISTENCE_OBSERVED is restricted to supplied observations.
It is not proof of absence of persistence.

No production systems are modified.

## Evidence binding

The experimental evidence qualification layer binds supplied
evidence files to a SHA-256 manifest.

Missing files, missing manifest entries and digest mismatches
invalidate the associated observation's evidence qualification.

Matching hashes establish consistency with the supplied manifest,
not independent authenticity or observation correctness.

Negative assertions remain INDETERMINATE until observation
validity and investigation coverage are independently qualified.

Positive assertions remain explicitly caller-asserted.

## Windows event interpretation

The experimental Windows adapter evaluates normalized event
bundles within an explicit asset and UTC observation window.

Supported indicators include scheduled task creation, account
creation, security group membership changes, service installation,
and Defender configuration changes.

Events are deduplicated by computer, channel and record ID.
Conflicting identities, cross-asset records and out-of-window
events are rejected.

Every matching event receives a SHA-256 digest and an
investigation-required disposition.

An event ID alone does not establish malicious activity.
An empty event bundle does not establish absence of persistence.

The adapter does not yet parse native EVTX files, authenticate
event providers, establish log completeness or collect live
Windows telemetry. Qualification uses synthetic fixtures.

## Windows Event XML ingestion

The experimental XML adapter accepts UTF-8 Windows Event XML
and normalizes supported provider/channel combinations.

It binds the original XML bytes and normalized observations
to separate SHA-256 digests.

Declared provider names are checked against an allowlist.
This does not cryptographically authenticate the provider.

Malformed XML, DTD/entity declarations, conflicting event
identities and unexpected provider/channel pairs are rejected.

Task Scheduler Operational event 106 is supported.

Qualification currently uses synthetic Windows-format XML.
Native EVTX parsing, UTF-16 exports, actual Windows collection,
log completeness and production detection accuracy remain
unqualified.

## IIS behavioral indicators

The experimental IIS adapter interprets:

- Security event 4688 process creation.
- Sysmon event 1 process creation.
- IIS worker-process creation of selected interpreters
  and administrative utilities.
- Defender event 5007 exclusion configuration changes.

These are behavioral indicators requiring investigation,
not proof of malicious execution or confirmed web shells.

An exclusion configuration change does not independently
establish that an exclusion was successfully added.

Process names do not establish executable identity.
Legitimate administrative activity can match these rules.

The implementation is not a NemesIIS-specific detector.
Synthetic fixtures qualify rule behavior only.

No production collection, execution or remediation occurs.

## Signed Windows analysis receipts

The mcp-siu-pcpa-events command analyzes Windows Event XML
and optionally signs the resulting assessment using Ed25519.

Verification requires the original XML and trusted public key.
It checks the signature, original source digest and semantic
recomputation of the complete analysis.

A valid signature cannot establish that the original XML
was genuinely produced by Windows or that logs are complete.

Analysis exits 20 because persistence remains indeterminate.
Verification exits 0 only when receipt verification succeeds.
Exit 0 from verification does not establish containment.

Evidence output uses exclusive creation and owner-only
permissions. Existing output files are not overwritten.

The current signing CLI accepts unencrypted PEM private keys.
Protect these keys using appropriate filesystem permissions.

## Assertion qualification hardening

Caller-supplied positive and negative observations cannot
independently establish persistence or its absence.

The public assessment CLI and manifest qualification layer
therefore return INDETERMINATE for unverified assertions.

Submitted classifications remain available for investigation.
The underlying assessment function is an assertion evaluator,
not an independent persistence detector.

Cryptographic integrity, observation validity, authenticity,
investigation coverage and containment are distinct properties.

## Combined incident closure decision policy

The experimental closure policy evaluates PCAA authority
classifications alongside PCPA persistence classifications.

All 16 classification combinations are regression tested.

Reported residual authority or persistence blocks closure.
Invalid controls and invalid evidence block closure.
Incomplete investigation evidence blocks closure.

Even favorable caller-supplied classifications cannot
authorize incident closure.

This is a decision-policy foundation, not integration of
independently verified PCAA and PCPA evidence artifacts.

Actual artifact verification, asset and observation-window
binding, investigation completeness and independent
qualification remain required.

## Combined artifact verification

The integration layer invokes the MCP AuthScan PCAA lifecycle
signature verifier and the PCPA XML receipt verifier.

Classifications are extracted only from verified artifacts.

Individual artifact verification does not establish that
the artifacts concern the same asset, incident or observation
window.

Combined containment remains NOT_ESTABLISHED and closure
authorization remains false.

Integration tests exercise genuine PCPA signatures and
upstream PCAA rejection behavior. Favorable PCAA policy
branches currently use mocked verification.

A genuine paired-artifact laboratory test remains required.

## Paired-artifact laboratory qualification

The paired laboratory exercises the installed MCP AuthScan
lifecycle collector against a controlled loopback HTTP server.

Five authority scenarios are evaluated:

- Enforced revocation.
- Residual fresh-session authority.
- Fresh-session protected-operation refusal.
- Session identifier reuse.
- Independent control failure.

Both authority and persistence artifacts use genuine
Ed25519 signatures with separate signing keys.

Tests cover signature verification, artifact tampering,
key substitution, source modification and rejection of
closure based on unrelated valid artifacts.

The Windows XML remains synthetic. These tests establish
cross-product verification behavior, not real Windows
persistence detection or common incident binding.

## Genuine Windows qualification — December 16, 2026

Status: PASSED

- GitHub Actions run: 49855571216
- Qualified commit: 08d3c643b970627def53515bee5e4e2d3eed253c
- Environment: Microsoft Windows Server 2025
- MCP AuthScan dependency: 1.1.61
- Genuine TaskScheduler Operational event 106 recognized.
- Ed25519 receipt verification passed.
- Modified source rejection passed.
- Cross-platform verification on Linux passed.
- Evidence preservation exit: 0.
- Previous full regression: 593 passed, 10 skipped, 1 xfailed.

Evidence hashes:
evidence/pcpa/windows-lab-49855571216.sha256

Qualification run:
https://github.com/LHMisme420/mcp-siu/actions/runs/49855571216

This establishes genuine scheduled-task telemetry ingestion,
indicator recognition and cross-platform receipt verification.

It does not establish malicious persistence, complete
investigation coverage, independent source authenticity,
IIS compromise detection or incident containment.

## Signed incident linkage

The experimental incident-binding API binds canonical
PCAA and PCPA receipt hashes to an operator-signed UUID4,
declared asset and observation window.

It rejects artifact substitution, invalid signatures,
persistence asset/window mismatches and authority
observations outside the declared window.

VERIFIED_DECLARATION establishes signature integrity
and consistency of the operator's declaration.
It does not establish independent incident identity,
authority asset identity or source authenticity.

Underlying receipt verification remains mandatory.
Incident closure remains unauthorized.

Binding tests include synthetic linkage fixtures,
invalid underlying receipts and a mocked successful
integration branch. Genuine paired binding qualification
remains outstanding.

## v0.27.0 release qualification

Experimental evidence-assurance capability.

Qualified capabilities:
- Controlled live PCAA transport observations.
- Genuine Windows Server 2025 scheduled-task telemetry.
- Cross-platform signed PCPA receipt verification.
- Signed operator-declared incident linkage.
- Artifact substitution rejection.
- Fail-closed incident closure policy.

Not established:
- Independent source authenticity.
- Independent common incident identity.
- Complete persistence investigation coverage.
- IIS-specific compromise detection accuracy.
- Production containment.

No signed declaration or favorable observation alone
authorizes incident closure.
