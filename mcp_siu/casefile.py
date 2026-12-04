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
    "Client ids are per-day HMAC pseudonyms. Ids given as one actor are treated as one actor; this record "
    "does not itself prove they are the same party across days.",
    "This record is tamper-evident (self-hashing), not authenticated: the SHA-256 detects change, it does "
    "not prove who produced the file.",
    "Token authenticity is re-verified against the honeypot public key when --pub is given; without it, "
    "the operator-recorded valid flag is trusted and returns are marked not independently verified.",
    "Exact client-id equality takes precedence. Prefix matches require at least eight hexadecimal "
    "characters. Ambiguous matches are candidate relationships, excluded from established counts. "
    "Even an unambiguous prefix match is an investigative lead, not proof of identity.",
]


def _rows(raw):
    return [json.loads(l) for l in raw.decode("utf-8").splitlines() if l.strip()]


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
    reqs = _rows(requests_raw)
    hits = _rows(canary_raw) if canary_raw else []
    pk = load_public_key(canary_pubkey_text) if canary_pubkey_text else None

    candidate_relationships = []
    for source, rows, fields in (
        ("request", reqs, ("client",)),
        ("canary", hits, ("issued_client", "hit_client")),
    ):
        for row in rows:
            for field in fields:
                matches = _matching_ids(row.get(field), ids)
                if len(matches) > 1:
                    candidate_relationships.append({
                        "source": source,
                        "ts": row.get("ts"),
                        "field": field,
                        "observed_id": str(row.get(field)),
                        "candidate_ids": matches,
                        "status": "CANDIDATE_NOT_ESTABLISHED",
                    })

    mine = sorted((r for r in reqs if _match(r.get("client"), ids)), key=lambda r: str(r.get("ts")))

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
            authentic = bool(h.get("valid"))
            auth_basis = "operator_flag_only (no --pub; not independently verified)"
        if not authentic:
            continue
        rec = {"ts": h.get("ts"), "surface": h.get("surface"), "issued_client": h.get("issued_client"),
               "hit_client": str(h.get("hit_client")), "delay_s": h.get("delay_s"),
               "challenge_passed": (
                   v["verdict"] == "VALID_CHALLENGE_COMPLETED"
                   if pk is not None else h.get("check_ok") == 1
               ), "authenticity": auth_basis,
               "vendor": h.get("vendor"), "cutoff": h.get("cutoff")}
        if _match(h.get("issued_client"), ids):
            issued_to_actor.append(rec)   # a decoy issued to this actor was used (by anyone)
        if _match(h.get("hit_client"), ids):
            used_by_actor.append(rec)     # this actor returned a decoy (issued to anyone)

    findings = []
    if used_by_actor:
        foreign = [u for u in used_by_actor if not _matching_ids(u["issued_client"], ids)]
        findings.append({"id": "C04_USED_DECOY_CREDENTIAL", "kind": "HARD",
                         "detail": f"actor returned {len(used_by_actor)} decoy token(s)"
                                   + (f", {len(foreign)} issued to a DIFFERENT actor (handoff/resale)" if foreign else "")})
    if issued_to_actor:
        findings.append({"id": "C03_ISSUED_TOKEN_RETURNED", "kind": "HARD",
                         "detail": f"{len(issued_to_actor)} token(s) associated with this actor were later returned"})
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
    cf = {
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
                                 description="Assemble a tamper-evident investigative case file for one actor.")
    ap.add_argument("requests", help="request log (JSON lines, as exported to evidence/DAY.requests.jsonl)")
    ap.add_argument("--canary", help="canary-hit log (evidence/DAY.canary.jsonl)")
    ap.add_argument("--client", action="append", required=True, help="actor client id or 8-char prefix (repeatable)")
    ap.add_argument("--pub", help="honeypot canary public key (keys/canary-pub.json); re-verifies token signatures instead of trusting the recorded flag")
    a = ap.parse_args()
    cf = build(open(a.requests, "rb").read(),
               open(a.canary, "rb").read() if a.canary else b"",
               a.client, open(a.pub).read() if a.pub else None)
    print(json.dumps(cf, indent=2, sort_keys=True, ensure_ascii=False))
    return {"NO_ACTIVITY": 30, "RECON_ONLY": 0, "NOTE_BAIT_REQUESTED": 10,
            "CREDENTIAL_BAIT_REQUESTED": 10, "DECOY_RETURNED": 20}[cf["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
