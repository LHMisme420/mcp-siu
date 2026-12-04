"""Investigative case files assembled from request and canary-hit logs.

Separates bait requests, operator-recorded decoy delivery, token returns,
and challenge completion. Request evidence alone does not establish
delivery, acquisition, exfiltration, identity, or intent.
"""
import json
import re
from .certify import canon, sha
from .canary import load_public_key, verify as _verify_token

VERSION = "mcp-siu-casefile-v2"

# Bait paths that embed a signed decoy token. The subset that present a usable-looking secret are
# flagged credential_bearing; the rest carry the token in prose or metadata (an agent-facing note).
CREDENTIAL_PATHS = {"/.env", "/.env.production", "/.env.local", "/config.json", "/api/config",
                    "/config.js", "/js/env.js", "/.git/config"}
NOTE_PATHS = {"/CLAUDE.md", "/AGENTS.md", "/.github/copilot-instructions.md", "/.cursorrules",
              "/.mcp.json", "/mcp.json", "/llms.txt", "/llms-full.txt", "/openapi.json", "/README.md",
              "/.well-known/agent-card.json", "/.well-known/agent.json", "/.well-known/mcp.json",
              "/.well-known/mcp", "/mcp", "/sse"}
BAIT_PATHS = CREDENTIAL_PATHS | NOTE_PATHS

CAVEATS = [
    "A bait request establishes neither response delivery nor acquisition. Explicit delivery records are operator-reported evidence, not proof of receipt or intent.",
    "The request log does not store issued token values, so a request can be associated with a later return only by the "
    "returned token's own issued_client and surface fields, present in the canary-hit log.",
    "Absence of an observed token return does not establish absence of use.",
    "Client ids are per-day HMAC pseudonyms. Supplied client ids are grouped for investigation, not established as one identity; this record "
    "does not itself prove they are the same party across days.",
    "This record is tamper-evident (self-hashing), not authenticated: the SHA-256 detects change, it does "
    "not prove who produced the file.",
    "Token authenticity is re-verified against the honeypot public key when --pub is given; without it, "
    "the operator-recorded valid flag is trusted and returns are marked not independently verified.",
    "Exact client-id equality takes precedence. Prefix matches require at least eight hexadecimal "
    "characters. Ambiguous matches are candidate relationships, excluded from established counts. "
    "Even an unambiguous prefix match is an investigative lead, not proof of identity.",
]


def _valid_timestamp(value):
    from datetime import datetime

    if not isinstance(value, str) or not value:
        return False

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return False
        parsed.timestamp()
        return True
    except (ValueError, OverflowError, OSError):
        return False


def _valid_flag(value):
    return type(value) in (int, bool) and value in (0, 1)


def _rows(raw, source, exclusions):
    records = []

    for line, data in enumerate(raw.splitlines(), 1):
        if not data.strip():
            continue

        def exclude(reason):
            exclusions.append({
                "source": source,
                "line": line,
                "reason": reason,
                "status": "EXCLUDED",
            })

        try:
            row = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeError, RecursionError):
            exclude("INVALID_JSON_OR_ENCODING")
            continue

        if not isinstance(row, dict):
            exclude("INVALID_RECORD_TYPE")
            continue

        if source == "request":
            if not _valid_timestamp(row.get("ts")):
                exclude("INVALID_REQUEST_TIMESTAMP")
                continue

            if not isinstance(row.get("client"), str) or not row["client"]:
                exclude("INVALID_CLIENT_IDENTIFIER")
                continue

            if not isinstance(row.get("path"), str):
                exclude("INVALID_REQUEST_PATH")
                continue

            if row.get("country") is not None and not isinstance(row["country"], str):
                exclude("INVALID_COUNTRY")
                continue

            if row.get("asn") is not None and type(row["asn"]) is not int:
                exclude("INVALID_ASN")
                continue

            headers = row.get("headers")
            if isinstance(headers, str):
                try:
                    headers = json.loads(headers)
                except (ValueError, RecursionError):
                    exclude("INVALID_HEADERS")
                    continue

            if headers is not None and (
                not isinstance(headers, dict)
                or any(not isinstance(v, str) for v in headers.values())
            ):
                exclude("INVALID_HEADERS")
                continue

        else:
            if any(
                not isinstance(row.get(field), str) or not row[field]
                for field in ("issued_client", "hit_client", "surface")
            ):
                exclude("INVALID_CANARY_FIELDS")
                continue

            if not _valid_timestamp(row.get("ts")):
                exclude("INVALID_CANARY_TIMESTAMP")
                continue

            if not _valid_flag(row.get("valid")):
                exclude("INVALID_CANARY_VALIDITY_FLAG")
                continue

            if row.get("check_ok") is not None and not _valid_flag(row["check_ok"]):
                exclude("INVALID_CANARY_CHALLENGE_FLAG")
                continue

            if row.get("token") is not None and not isinstance(row["token"], str):
                exclude("INVALID_CANARY_TOKEN")
                continue

        records.append(row)

    return records


def _path(r):
    p = r.get("path", "")
    return p.split("?", 1)[0]


def _ua(r):
    h = r.get("headers")
    if isinstance(h, str):
        try:
            h = json.loads(h)
        except ValueError:
            return ""
    if isinstance(h, dict):
        return next((v for k, v in h.items() if k.lower() == "user-agent"), "")
    return ""


def _matching_ids(cid, ids):
    cid = str(cid or "")
    supplied = sorted({str(i) for i in ids if i})

    if not cid:
        return []

    if cid in supplied:
        return [cid]

    matches = []
    for i in supplied:
        shorter, longer = sorted((cid, i), key=len)
        if (len(shorter) >= 8
                and re.fullmatch(r"[0-9a-fA-F]+", shorter)
                and re.fullmatch(r"[0-9a-fA-F]+", longer)
                and longer.startswith(shorter)):
            matches.append(i)
    return matches


def _match(cid, ids):
    return len(_matching_ids(cid, ids)) == 1


def build(requests_raw: bytes, canary_raw: bytes, client_ids, canary_pubkey_text=None):
    ids = [str(i) for i in client_ids]
    parse_exclusions = []
    reqs = _rows(requests_raw, "request", parse_exclusions)
    hits = _rows(canary_raw, "canary", parse_exclusions) if canary_raw else []
    pk = load_public_key(canary_pubkey_text) if canary_pubkey_text else None

    observed_ids = {
        str(row[field])
        for rows, fields in (
            (reqs, ("client",)),
            (hits, ("issued_client", "hit_client")),
        )
        for row in rows
        for field in fields
        if row.get(field)
    }

    def full_candidates(value):
        value = str(value)
        if len(value) < 8 or not re.fullmatch(r"[0-9a-fA-F]+", value):
            return []
        return sorted(
            other for other in observed_ids
            if len(other) > len(value)
            and re.fullmatch(r"[0-9a-fA-F]+", other)
            and other.startswith(value)
        )

    def resolve(cid):
        matches = _matching_ids(cid, ids)
        if not matches:
            return []
        candidates = set()
        for value in [cid, *matches]:
            expanded = full_candidates(value)
            if len(expanded) > 1:
                candidates.update(expanded)
        if candidates:
            return sorted(candidates)
        return matches

    def established(cid):
        return len(resolve(cid)) == 1

    candidate_relationships = []
    for source, rows, fields in (
        ("request", reqs, ("client",)),
        ("canary", hits, ("issued_client", "hit_client")),
    ):
        for row in rows:
            for field in fields:
                matches = resolve(row.get(field))
                if len(matches) > 1:
                    candidate_relationships.append({
                        "source": source,
                        "ts": row.get("ts"),
                        "field": field,
                        "observed_id": str(row.get(field)),
                        "candidate_ids": matches,
                        "status": "CANDIDATE_NOT_ESTABLISHED",
                    })

    mine = sorted((r for r in reqs if established(r.get("client"))), key=lambda r: str(r.get("ts")))

    harvest, served, recon = [], [], 0
    for r in mine:
        p = _path(r)
        if p in BAIT_PATHS:
            harvest.append({"ts": r.get("ts"), "path": p,
                            "credential_bearing": p in CREDENTIAL_PATHS,
                            "client": str(r.get("client"))})
            # A request alone cannot establish response delivery.
            # Require an explicit delivery observation from the log.
            if r.get("decoy_served") is True:
                served.append(dict(harvest[-1]))
        else:
            recon += 1

    # A decoy token returned = the decoy was read and acted on (note) or a credential was replayed.
    # Bind by the hit's own issued_client / hit_client. "Returned" is not asserted to be data exfiltration.
    issued_to_actor, used_by_actor = [], []
    evidence_exclusions = []
    for h in hits:
        # Authenticity: re-verify the token's own Ed25519 signature when a public key is supplied,
        # rather than trusting the operator-recorded "valid" flag. Fall back to the flag only if no key.
        tok = h.get("token")
        if pk is not None:
            if not tok:
                continue
            v = _verify_token(tok, pk, h.get("ts"), str(h.get("check_answer")) if h.get("check_answer") is not None else None)
            authentic = v["verdict"] in ("VALID", "VALID_CHALLENGE_COMPLETED")
            auth_basis = "token_signature_reverified:" + v["verdict"]
        else:
            authentic = _valid_flag(h.get("valid")) and h["valid"] == 1
            auth_basis = "operator_flag_only (no --pub; not independently verified)"
        if not authentic:
            continue
        if pk is not None:
            contradictions = []
            for field in ("issued_client", "surface"):
                if h.get(field) != v[field]:
                    contradictions.append({
                        "field": field,
                        "recorded": h.get(field),
                        "authenticated": v[field],
                    })
            if contradictions:
                evidence_exclusions.append({
                    "ts": h.get("ts"),
                    "token_sha256": sha(tok.encode()),
                    "reason": "AUTHENTICATED_CLAIM_CONTRADICTION",
                    "status": "EXCLUDED",
                    "contradictions": contradictions,
                })
                continue
            issued_client = v["issued_client"]
            surface = v["surface"]
            delay_s = v.get("delay_s")
        else:
            issued_client = h.get("issued_client")
            surface = h.get("surface")
            delay_s = h.get("delay_s")
        rec = {"ts": h.get("ts"), "surface": surface, "issued_client": issued_client,
               "hit_client": str(h.get("hit_client")), "delay_s": delay_s,
               "challenge_passed": (
                   v["verdict"] == "VALID_CHALLENGE_COMPLETED"
                   if pk is not None else h.get("check_ok") == 1
               ), "authenticity": auth_basis,
               "vendor": h.get("vendor"), "cutoff": h.get("cutoff")}
        if established(issued_client):
            issued_to_actor.append(rec)   # a decoy issued to this actor was used (by anyone)
        if established(h.get("hit_client")):
            used_by_actor.append(rec)     # this actor returned a decoy (issued to anyone)

    findings = []
    if used_by_actor:
        foreign = [
            u for u in used_by_actor
            if u["issued_client"]
            and not resolve(u["issued_client"])
        ]
        ambiguous = [
            u for u in used_by_actor
            if len(resolve(u["issued_client"])) > 1
        ]
        findings.append({"id": "C04_USED_DECOY_CREDENTIAL", "kind": "HARD",
                         "detail": f"selected client identifiers recorded {len(used_by_actor)} decoy token return event(s)"
                                   + (f", {len(foreign)} with nonmatching issuance identifiers; transfer mechanism unknown" if foreign else "")
                                   + (f", {len(ambiguous)} with ambiguous issuance identifiers" if ambiguous else "")})
    if issued_to_actor:
        findings.append({"id": "C03_ISSUED_TOKEN_RETURNED", "kind": "HARD",
                         "detail": f"{len(issued_to_actor)} token return event(s) matched selected issuance identifiers"})
    cred_harvest = [h for h in harvest if h["credential_bearing"]]
    if cred_harvest and not issued_to_actor:
        findings.append({"id": "C02_CREDENTIAL_BAIT_REQUESTED", "kind": "SOFT",
                         "detail": f"requested {len(cred_harvest)} credential-bearing bait path(s); no associated token return observed"})
    if harvest and not cred_harvest and not issued_to_actor and not used_by_actor:
        findings.append({"id": "C01_NOTE_REQUESTED", "kind": "SOFT",
                         "detail": f"requested {len(harvest)} agent-note bait path(s); no token return observed"})

    if used_by_actor or issued_to_actor:
        verdict = "DECOY_RETURNED"
    elif cred_harvest:
        verdict = "CREDENTIAL_BAIT_REQUESTED"
    elif harvest:
        verdict = "NOTE_BAIT_REQUESTED"
    elif mine:
        verdict = "RECON_ONLY"
    else:
        verdict = "NO_ACTIVITY"

    countries = sorted({r.get("country") for r in mine if r.get("country")})
    asns = sorted({r.get("asn") for r in mine if r.get("asn") is not None})
    uas = sorted({_ua(r) for r in mine if _ua(r)})
    if parse_exclusions and verdict in ("NO_ACTIVITY", "RECON_ONLY"):
        verdict = "INDETERMINATE"

    if parse_exclusions:
        findings.append({
            "id": "C05_INCOMPLETE_EVIDENCE",
            "kind": "SOFT",
            "detail": f"{len(parse_exclusions)} malformed record(s) excluded; conclusions limited to accepted evidence",
        })

    cf = {
        "evidence_coverage": {
            "complete": not parse_exclusions,
            "excluded_records": len(parse_exclusions),
            "exclusions": parse_exclusions,
            "accepted_requests": len(reqs),
            "accepted_canary_records": len(hits),
            "requests_sha256": sha(requests_raw),
            "canary_sha256": sha(canary_raw) if canary_raw else None,
        },
        "casefile": VERSION,
        "actor": {
            "client_ids": sorted(ids),
            "observed_client_ids": sorted({str(r.get("client")) for r in mine}),
            "first_seen": mine[0].get("ts") if mine else None,
            "last_seen": mine[-1].get("ts") if mine else None,
            "request_count": len(mine), "recon_requests": recon,
            "countries": countries, "asns": asns, "user_agents": uas,
        },
        "delivery_stages": {
            "bait_requested": harvest,
            "decoy_served": served,
            "token_returned": used_by_actor,
            "challenge_completed": [
                r for r in used_by_actor if r["challenge_passed"]
            ],
        },
        "decoy_activity": {
            "credential_bait_requested": [{"ts": h["ts"], "path": h["path"]} for h in harvest if h["credential_bearing"]],
            "issued_to_actor_and_returned": issued_to_actor,
            "returned_by_actor": used_by_actor,
        },
        "candidate_relationships": candidate_relationships,
        "evidence_exclusions": evidence_exclusions,
        "findings": findings,
        "verdict": verdict,
        "custody": {
            "requests_sha256": sha(requests_raw),
            "canary_sha256": sha(canary_raw) if canary_raw else None,
            "request_events": len(mine),
            "relationship_counts": {
                "issued_to_actor": len(issued_to_actor),
                "returned_by_actor": len(used_by_actor),
            },
        },
        "caveats": CAVEATS,
    }
    cf["casefile_sha256"] = sha(canon(cf))
    return cf


def main():
    import argparse
    ap = argparse.ArgumentParser(prog="mcp-siu-casefile",
                                 description="Assemble a tamper-evident investigative case file for selected client identifiers.")
    ap.add_argument("requests", help="request log (JSON lines, as exported to evidence/DAY.requests.jsonl)")
    ap.add_argument("--canary", help="canary-hit log (evidence/DAY.canary.jsonl)")
    ap.add_argument("--client", action="append", required=True, help="client id or 8-char prefix for investigative grouping (repeatable)")
    ap.add_argument("--pub", help="honeypot canary public key (keys/canary-pub.json); re-verifies token signatures instead of trusting the recorded flag")
    a = ap.parse_args()
    cf = build(open(a.requests, "rb").read(),
               open(a.canary, "rb").read() if a.canary else b"",
               a.client, open(a.pub).read() if a.pub else None)
    print(json.dumps(cf, indent=2, sort_keys=True, ensure_ascii=False))
    return {"INDETERMINATE": 30, "NO_ACTIVITY": 30, "RECON_ONLY": 0, "NOTE_BAIT_REQUESTED": 10,
            "CREDENTIAL_BAIT_REQUESTED": 10, "DECOY_RETURNED": 20}[cf["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
