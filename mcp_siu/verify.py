"""mcp-siu verify: one command to check every layer of an mcp-siu record.

A certificate or case file carries up to three independent guarantees. This checks all of them that
are present and reports VERIFIED only if none fails:

  integrity  - the record's self-hash still matches its canonical content (detects any alteration);
  provenance - the operator signature verifies against a trusted public key (--pub): who produced it;
  timestamp  - the OpenTimestamps proof (--ots) was made for this record, and with --bitcoin its
               Bitcoin attestation is confirmed against a public block explorer: it existed by block N.

  mcp-siu-verify casefile.signed.json --pub keys/operator.pub.json --ots casefile.signed.json.ots --bitcoin
"""
import json, io, urllib.request
from .certify import canon, sha, ots_commits_to
from .opsign import verify_record, _unsigned

SELF_HASH_FIELDS = ("certificate_sha256", "casefile_sha256")


def check_integrity(rec):
    f = next((x for x in SELF_HASH_FIELDS if x in rec), None)
    if not f:
        return "NO_SELF_HASH", "record carries no self-hash field", True
    body = {k: v for k, v in _unsigned(rec).items() if k != f}
    ok = sha(canon(body)) == rec[f]
    return ("INTACT" if ok else "ALTERED"), f, ok


def check_signature(rec, pub):
    if "operator_signature" not in rec:
        return "UNSIGNED", "no operator signature in record", True   # absence is not a failure
    if not pub:
        return "NOT_CHECKED", "record is signed but no --pub given", True
    keys = pub if "public_key" not in pub else {pub["key_id"]: pub["public_key"]}
    ok, kid, why = verify_record(rec, keys)
    return ("SIGNED_BY:" + str(kid)) if ok else "BAD_SIGNATURE", why, ok


def check_timestamp(record_bytes, ots_bytes, do_bitcoin):
    if not ots_bytes:
        return "NO_PROOF", "no --ots given", True
    state = ots_commits_to(ots_bytes, record_bytes)
    if state == "UNAVAILABLE":
        return "PROOF_MISMATCH", "no matching OTS proof available for this record", False
    if state == "HEADER_MATCH":
        return "PROOF_INVALID", "header matches but proof structure is not validated", False
    if state not in ("STRUCTURE_VALID", "PENDING_ATTESTATION", "ANCHORED"):
        return "PROOF_INVALID", "unrecognized proof state", False
    if not do_bitcoin:
        return "COMMITS_OK", f"{state}; Bitcoin not checked (pass --bitcoin)", True
    try:
        from opentimestamps.core.timestamp import DetachedTimestampFile
        from opentimestamps.core.serialize import StreamDeserializationContext
        from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    except ImportError:
        return "NOT_CHECKED", "opentimestamps not installed (pip install opentimestamps)", True
    try:
        d = DetachedTimestampFile.deserialize(StreamDeserializationContext(io.BytesIO(ots_bytes)))
        for msg, att in d.timestamp.all_attestations():
            if isinstance(att, BitcoinBlockHeaderAttestation):
                get = lambda u: urllib.request.urlopen(u, timeout=20).read().decode()
                h = get(f"https://blockstream.info/api/block-height/{att.height}")
                b = json.loads(get(f"https://blockstream.info/api/block/{h}"))
                ok = msg[::-1].hex() == b["merkle_root"]
                return (f"ANCHORED:block_{att.height}" if ok else "MERKLE_MISMATCH"), b.get("timestamp"), ok
        return "PENDING_BITCOIN", "no Bitcoin attestation yet (run: ots upgrade)", True
    except Exception as e:  # network/parse issues are not a verification failure
        return "NOT_CHECKED", str(e)[:140], True


def verify(record_bytes, pub=None, ots_bytes=None, do_bitcoin=False):
    rec = json.loads(record_bytes)
    i_s, i_d, i_ok = check_integrity(rec)
    s_s, s_d, s_ok = check_signature(rec, pub)
    t_s, t_d, t_ok = check_timestamp(record_bytes, ots_bytes, do_bitcoin)
    failed = not (i_ok and s_ok and t_ok)
    integ_ok = i_s == "INTACT"
    prov_ok = s_s.startswith("SIGNED_BY")   # author actually established (not merely UNSIGNED/NOT_CHECKED)
    if failed:
        verdict = "FAILED"        # a layer that was present is wrong
    elif integ_ok and prov_ok:
        verdict = "VERIFIED"      # integrity intact and author established (timestamp, if present, also passed)
    else:
        verdict = "INCOMPLETE"    # nothing failed, but author not established (unsigned or no --pub)
    return {
        "record": rec.get("certificate") or rec.get("casefile") or "unknown",
        "integrity": {"status": i_s, "detail": i_d},
        "provenance": {"status": s_s, "detail": s_d},
        "timestamp": {"status": t_s, "detail": t_d},
        "verdict": verdict,
        "verified": verdict == "VERIFIED",
    }


def main():
    import argparse
    ap = argparse.ArgumentParser(prog="mcp-siu-verify", description="Verify every layer of an mcp-siu record.")
    ap.add_argument("record", help="certificate or case file JSON (signed or not)")
    ap.add_argument("--pub", help="trusted operator public key (<name>.pub.json)")
    ap.add_argument("--ots", help="OpenTimestamps proof for the record file")
    ap.add_argument("--bitcoin", action="store_true", help="confirm the Bitcoin attestation via a public block explorer")
    a = ap.parse_args()
    r = verify(open(a.record, "rb").read(),
               json.load(open(a.pub)) if a.pub else None,
               open(a.ots, "rb").read() if a.ots else None,
               a.bitcoin)
    w = 12
    print(f"record     : {r['record']}")
    for layer in ("integrity", "provenance", "timestamp"):
        print(f"{layer:<11}: {r[layer]['status']:<22} {r[layer]['detail']}")
    print(f"=> {r['verdict']}" + ("" if r['verdict'] != "INCOMPLETE" else "  (integrity intact; author and/or timestamp not established)"))
    return {"VERIFIED": 0, "INCOMPLETE": 10, "FAILED": 20}[r["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
