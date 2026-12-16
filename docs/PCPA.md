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
