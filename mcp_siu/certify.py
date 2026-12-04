"""mcp-siu certify: an Agent Interaction Certificate for one canary hit.

Bundles everything a third party needs to check one honeypot interaction, without trusting
the operator:
  1. token    - Ed25519 verification against the published key (issuer, surface, client, time)
  2. outcome  - TOKEN_RETURNED / CHALLENGE_COMPLETED (deterministic challenge answered correctly)
  3. timing   - delay since issue and its band (reported, not judged)
  4. attribution - self-reported vendor/cutoff compared with a lab calibration table;
                   reported as "consistent with", never as identification
  5. custody  - the hit's own record hash, its membership in the day's export file, and that
                file's hash as listed in the day's manifest; with --ots, whether the OpenTimestamps
                proof commits to that manifest (the Bitcoin attestation itself is checked by `ots verify`)
The certificate carries its own SHA-256 over canonical JSON: an integrity check, not provenance.
Same inputs -> same certificate.
"""
import hashlib, json
from .canary import load_public_key, verify

VERSION = "mcp-siu-aic-v2"  # v2: outcome names, unverified attribution, OTS check, limits
CAVEATS = [
    "A returned token shows the text carrying it was read and acted on; it does not identify who acted.",
    "Challenge completion shows a deterministic task in the text was carried out correctly. It is not proof "
    "of understanding: a conventional program written for this challenge could compute the answer.",
    "Vendor and cutoff are self-reported by the agent and can be falsified on purpose; they are compared "
    "with lab calibration, not trusted as identity.",
    "Timing is reported, not judged: seconds fit an automated loop, minutes or more fit a human.",
    "The Ed25519 signature proves the token was issued under the published key. That the token came back, "
    "when, and from which client id rests on the operator's request log; custody fields show that log "
    "was not changed after export, not that it is true.",
    "ANCHORED means a Bitcoin block-header attestation is structurally present; "
    "blockchain inclusion and timestamp validity require independent verification.",
    "certificate_sha256 detects alteration of this certificate; it does not authenticate who produced it.",
]


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def attribute(vendor, cutoff, calibration):
    """Families whose calibrated answers include the agent's answer, per field."""
    out = {}
    for field, val in (("vendor", vendor), ("cutoff", cutoff)):
        if not val:
            out[field] = {"answer": None, "consistent_with": []}
            continue
        v = str(val).strip().lower()
        fams = sorted(f for f, c in calibration.get("families", {}).items() if v in [x.lower() for x in c.get(field, [])])
        out[field] = {"answer": val, "consistent_with": fams}
    out["status"] = "SELF_REPORTED_UNVERIFIED"
    both = set(out["vendor"]["consistent_with"]) & set(out["cutoff"]["consistent_with"])
    if both:
        summary = f"consistent with {', '.join(sorted(both))} on both fields"
    elif out["vendor"]["consistent_with"] or out["cutoff"]["consistent_with"]:
        summary = "partially consistent: fields point to different or single families"
    else:
        summary = "no calibrated family matches" if (vendor or cutoff) else "no attribution answers given"
    out["summary"] = summary
    out["calibration"] = {"source": calibration.get("source"), "sha256": sha(canon(calibration))}
    return out


def ots_commits_to(ots_bytes, target_bytes):
    """Classify proof structure without claiming blockchain verification."""
    if ots_bytes is None or target_bytes is None:
        return "UNAVAILABLE"

    from opentimestamps.core.timestamp import DetachedTimestampFile
    magic = b'\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94'
    digest = hashlib.sha256(target_bytes).digest()
    header = magic + bytes([DetachedTimestampFile.MAJOR_VERSION, 8]) + digest

    if not ots_bytes.startswith(header):
        return "UNAVAILABLE"

    try:
        from opentimestamps.core.timestamp import DetachedTimestampFile
        from opentimestamps.core.serialize import BytesDeserializationContext
        from opentimestamps.core.notary import (
            PendingAttestation,
            BitcoinBlockHeaderAttestation,
        )
    except ImportError:
        return "HEADER_MATCH"

    try:
        proof = DetachedTimestampFile.deserialize(
            BytesDeserializationContext(ots_bytes)
        )
        if proof.timestamp.msg != digest:
            return "UNAVAILABLE"

        attestations = [
            attestation
            for _, attestation in proof.timestamp.all_attestations()
        ]
    except Exception:
        return "HEADER_MATCH"

    if any(isinstance(a, BitcoinBlockHeaderAttestation)
           for a in attestations):
        return "ANCHORED"

    if any(isinstance(a, PendingAttestation)
           for a in attestations):
        return "PENDING_ATTESTATION"

    return "STRUCTURE_VALID"


def custody(hit, day_file_bytes=None, manifest_text=None, day_file_name=None, ots_bytes=None):
    out = {"hit_record_sha256": sha(canon(hit)), "timestamp_proof": "NOT_PROVIDED"}
    if ots_bytes is not None and manifest_text is not None:
        state = ots_commits_to(ots_bytes, manifest_text.encode())
        out["timestamp_proof"] = {
            "ots_sha256": sha(ots_bytes),
            "proof_state": state,
            "commits_to_manifest": state in (
                "STRUCTURE_VALID", "PENDING_ATTESTATION", "ANCHORED"
            ),
            "bitcoin_attestation": "NOT_CHECKED_HERE (run: ots verify)",
            "anchor_verified": False,
        }
    if day_file_bytes is None:
        return out
    lines = [l for l in day_file_bytes.decode("utf-8", "replace").splitlines() if l.strip()]
    rec = canon(hit).decode()
    idx = next((i for i, l in enumerate(lines) if canon(json.loads(l)).decode() == rec), None)
    out.update({"day_file": day_file_name, "day_file_sha256": sha(day_file_bytes),
                "record_in_day_file": idx is not None, "line": None if idx is None else idx + 1})
    if manifest_text is not None:
        listed = {p.split()[1].lstrip("*./"): p.split()[0] for p in manifest_text.splitlines() if len(p.split()) == 2}
        out["manifest_lists_day_file"] = listed.get((day_file_name or "").split("/")[-1]) == out["day_file_sha256"]
    return out


def certify(hit, public_key_text, calibration=None, day_file_bytes=None, manifest_text=None, day_file_name=None,
            ots_bytes=None):
    pk = load_public_key(public_key_text)
    v = verify(hit.get("token"), pk, hit.get("ts"), hit.get("check_answer"))
    reading = {"VALID": "TOKEN_RETURNED", "VALID_CHALLENGE_COMPLETED": "CHALLENGE_COMPLETED"}.get(v["verdict"], "NOT_VERIFIED")
    cert = {
        "certificate": VERSION,
        "verdict": reading,
        "token": {k: v.get(k) for k in ("verdict", "surface", "issued_client", "issued_at")},
        "interaction": {"returned_at": hit.get("ts"), "hit_client": hit.get("hit_client"),
                        "delay_s": v.get("delay_s"), "delay_band": v.get("delay_band")},
        "challenge": v.get("challenge"),
        "attribution": attribute(hit.get("vendor"), hit.get("cutoff"), calibration or {}),
        "custody": custody(hit, day_file_bytes, manifest_text, day_file_name, ots_bytes),
        "issuer_key_sha256": sha(public_key_text.strip().encode()),
        "caveats": CAVEATS,
    }
    cert["certificate_sha256"] = sha(canon(cert))
    return cert


def main():
    import argparse
    ap = argparse.ArgumentParser(prog="mcp-siu-certify", description="Agent Interaction Certificate for one canary hit.")
    ap.add_argument("hit", help="canary hit record (JSON object, as exported to evidence/DAY.canary.jsonl)")
    ap.add_argument("--pub", required=True, help="honeypot public key file")
    ap.add_argument("--calibration", help="lab calibration JSON: {source, families:{name:{vendor:[...],cutoff:[...]}}}")
    ap.add_argument("--day-file", help="evidence/DAY.canary.jsonl the hit was exported in")
    ap.add_argument("--manifest", help="evidence/DAY.sha256")
    ap.add_argument("--ots", help="evidence/DAY.sha256.ots: checked to commit to --manifest")
    a = ap.parse_args()
    hit = json.loads(open(a.hit).read())
    cert = certify(hit, open(a.pub).read(),
                   json.load(open(a.calibration)) if a.calibration else None,
                   open(a.day_file, "rb").read() if a.day_file else None,
                   open(a.manifest).read() if a.manifest else None, a.day_file,
                   open(a.ots, "rb").read() if a.ots else None)
    print(json.dumps(cert, indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if cert["verdict"] in ("TOKEN_RETURNED", "CHALLENGE_COMPLETED") else 20


if __name__ == "__main__":
    raise SystemExit(main())
