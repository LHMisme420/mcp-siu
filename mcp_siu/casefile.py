"""mcp-siu casefile: an investigative case file for one actor, assembled from honeypot event logs.

Given the request log and the canary-hit log (as exported to evidence/DAY.requests.jsonl and
evidence/DAY.canary.jsonl), and one or more client ids that identify the actor, this gathers every
event for that actor, classifies credential activity as ATTEMPTED (bait taken, never seen used) or
SUCCESSFUL (a decoy token issued to the actor was later returned), and emits a self-hashed record.

What it is:
  - cross-event correlation across the two logs for a named actor;
  - harvest-vs-return classification (a decoy taken vs a decoy token later returned/acted on),
    bound by the returned token's own
    issued_client + surface fields (the request log does not store issued token values);
  - a tamper-evident record (canonical JSON + SHA-256), anchorable with OpenTimestamps like a certificate.

What it is NOT: it does not identify who the actor is, it does not resolve one actor across daily
client-id rotation on its own (pass the ids), and a credential never returned here may still be used
elsewhere. All of this is stated in the case file's own caveats.
"""
import json
from .certify import canon, sha
from .canary import load_public_key, verify as _verify_token

VERSION = "mcp-siu-casefile-v1"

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
    "An actor fetching a bait path took the decoy it carries; that is collection, not proof of intent to use it.",
    "The request log does not store issued token values, so a harvest is bound to a later use only by the "
    "returned token's own issued_client and surface fields, present in the canary-hit log.",
    "A decoy not seen returned here was not used against THIS honeypot; it may be used elsewhere, later.",
    "Client ids are per-day HMAC pseudonyms. Ids given as one actor are treated as one actor; this record "
    "does not itself prove they are the same party across days.",
    "This record is tamper-evident (self-hashing), not authenticated: the SHA-256 detects change, it does "
    "not prove who produced the file.",
    "Token authenticity is re-verified against the honeypot public key when --pub is given; without it, "
    "the operator-recorded valid flag is trusted and returns are marked not independently verified.",
    "Client-id matches use full-id or prefix equality (hit_client ids are 8 hex); an 8-hex-prefix match "
    "is an investigative lead, not proof the two ids are the same party.",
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


def _match(cid, ids):
    """A record's client id matches the actor on full equality, or when one id is a prefix of the other
    (honeypot hit_client ids are truncated to 8 hex). This can still collide on an 8-hex prefix; such a
    match is a lead, not proof of identity (stated in the case file caveats)."""
    cid = str(cid or "")
    return any(cid == i or cid.startswith(i) or i.startswith(cid) for i in ids if i)


def build(requests_raw: bytes, canary_raw: bytes, client_ids, canary_pubkey_text=None):
    ids = [str(i) for i in client_ids]
    reqs = _rows(requests_raw)
    hits = _rows(canary_raw) if canary_raw else []
    pk = load_public_key(canary_pubkey_text) if canary_pubkey_text else None
    mine = sorted((r for r in reqs if _match(r.get("client"), ids)), key=lambda r: str(r.get("ts")))

    harvest, recon = [], 0
    for r in mine:
        p = _path(r)
        if p in BAIT_PATHS:
            harvest.append({"ts": r.get("ts"), "path": p,
                            "credential_bearing": p in CREDENTIAL_PATHS,
                            "client": str(r.get("client"))})
        else:
            recon += 1

    # A decoy token returned = the decoy was read and acted on (note) or a credential was replayed.
    # Bind by the hit's own issued_client / hit_client. "Returned" is not asserted to be data exfiltration.
    issued_to_actor, used_by_actor = [], []
    for h in hits:
        # Authenticity: re-verify the token's own Ed25519 signature when a public key is supplied,
        # rather than trusting the operator-recorded "valid" flag. Fall back to the flag only if no key.
        tok = h.get("token")
        if pk is not None and tok:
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
               "challenge_passed": h.get("check_ok") == 1, "authenticity": auth_basis,
               "vendor": h.get("vendor"), "cutoff": h.get("cutoff")}
        if _match(h.get("issued_client"), ids):
            issued_to_actor.append(rec)   # a decoy issued to this actor was used (by anyone)
        if _match(h.get("hit_client"), ids):
            used_by_actor.append(rec)     # this actor returned a decoy (issued to anyone)

    findings = []
    if used_by_actor:
        foreign = [u for u in used_by_actor if not _match(u["issued_client"], ids)]
        findings.append({"id": "C04_USED_DECOY_CREDENTIAL", "kind": "HARD",
                         "detail": f"actor returned {len(used_by_actor)} decoy token(s)"
                                   + (f", {len(foreign)} issued to a DIFFERENT actor (handoff/resale)" if foreign else "")})
    if issued_to_actor:
        findings.append({"id": "C03_HARVEST_WAS_USED", "kind": "HARD",
                         "detail": f"{len(issued_to_actor)} decoy(s) harvested by this actor were later returned"})
    cred_harvest = [h for h in harvest if h["credential_bearing"]]
    if cred_harvest and not issued_to_actor:
        findings.append({"id": "C02_CREDENTIAL_HARVESTED", "kind": "SOFT",
                         "detail": f"took {len(cred_harvest)} credential-bearing decoy(s); none seen used against this honeypot"})
    if harvest and not cred_harvest and not issued_to_actor and not used_by_actor:
        findings.append({"id": "C01_NOTE_FETCHED", "kind": "SOFT",
                         "detail": f"fetched {len(harvest)} agent-note decoy(s); no token returned"})

    if used_by_actor or issued_to_actor:
        verdict = "DECOY_RETURNED"
    elif cred_harvest:
        verdict = "CREDENTIAL_HARVESTED"
    elif harvest:
        verdict = "NOTE_HARVESTED"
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
        "harvest": harvest,
        "decoy_activity": {
            "credentials_harvested": [{"ts": h["ts"], "path": h["path"]} for h in harvest if h["credential_bearing"]],
            "issued_to_actor_and_returned": issued_to_actor,
            "returned_by_actor": used_by_actor,
        },
        "findings": findings,
        "verdict": verdict,
        "custody": {
            "requests_sha256": sha(requests_raw),
            "canary_sha256": sha(canary_raw) if canary_raw else None,
            "events_in_case": len(mine) + len(issued_to_actor) + len(used_by_actor),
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
    return {"NO_ACTIVITY": 30, "RECON_ONLY": 0, "NOTE_HARVESTED": 10,
            "CREDENTIAL_HARVESTED": 10, "DECOY_RETURNED": 20}[cf["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
