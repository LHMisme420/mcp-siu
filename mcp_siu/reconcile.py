"""mcp-siu reconcile: compare what an AI agent was authorized to do with what it executed.

Inputs (JSON lines):
  mandates   - one per delegated authority:
               {"mandate_id","principal","agent","tool","payee","currency","max_amount",
                "max_uses" (default 1),"not_before","not_after","approval":{"ref","by","ts"} | null}
  executions - one per executed MCP tools/call:
               {"ts","agent","tool","arguments":{"mandate_id","payee","amount","currency",...},
                "request_id"}

Each execution is checked against the mandate it cites. Same inputs -> same report.
Disposition per execution: RECONCILED / REVIEW (SOFT findings only) / REFER_TO_SIU (any HARD).
Intent is always UNDETERMINED: a discrepancy is evidence for an investigator, not a finding of fraud.
Amounts are compared as exact decimals, never floats.

Authenticated mode (--keys): mandates carry an Ed25519 signature from an approver key, executions
are receipts signed by an executor key and hash-chained (seq, prev = SHA-256 of the previous
signed receipt), and each receipt binds the SHA-256 of the mandate it executed under. Then:
  - a forged or edited mandate or receipt fails its signature (R12, R14);
  - a receipt deleted, inserted or reordered mid-chain breaks the chain (R15);
  - a receipt pointing at a swapped mandate fails the binding (R16);
  - one key signing both the authority and its execution is flagged (R17, separation of duties).
The chain cannot show that receipts were cut off at the END. The report gives the chain head and
count; compare them with a head published or timestamped (e.g. OpenTimestamps) at the time.
"""
import base64, hashlib, json
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation

VERSION = "reconcile-0.3.0"


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _unsigned(o):
    return {k: v for k, v in o.items() if k != "signature"}


def mandate_sha256(m):
    return hashlib.sha256(canon(_unsigned(m))).hexdigest()


def receipt_sha256(r):
    return hashlib.sha256(canon(r)).hexdigest()


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign(obj, private_key, key_id):
    """Return obj with an Ed25519 signature over its canonical JSON (signature field excluded)."""
    sig = private_key.sign(canon(_unsigned(obj)))
    return dict(obj, signature={"alg": "ed25519", "key_id": key_id,
                                "sig": base64.urlsafe_b64encode(sig).rstrip(b"=").decode()})


def _verify(obj, keys, role):
    """-> (ok, key_id, why)"""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    sg = obj.get("signature") or {}
    kid = sg.get("key_id")
    k = keys.get(kid)
    if not sg:
        return False, None, "unsigned"
    if not k:
        return False, kid, f"key {kid!r} not in the key file"
    if k.get("role") != role:
        return False, kid, f"key {kid!r} has role {k.get('role')!r}, not {role!r}"
    try:
        Ed25519PublicKey.from_public_bytes(_b64d(k["public_key"])).verify(_b64d(sg["sig"]), canon(_unsigned(obj)))
        return True, kid, "ok"
    except Exception:
        return False, kid, "signature does not verify"


def _d(x):
    try:
        return Decimal(str(x))
    except (InvalidOperation, TypeError):
        return None


def _t(s):
    try:
        dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)  # naive timestamps treated as UTC
    except ValueError:
        return None


def _load(raw):
    return [json.loads(l) for l in raw.decode("utf-8").splitlines() if l.strip()]


def reconcile(mandates_raw: bytes, executions_raw: bytes, keys=None):
    mandates = {m["mandate_id"]: m for m in _load(mandates_raw)}
    execs = _load(executions_raw)
    if keys is None:
        execs.sort(key=lambda e: (str(e.get("ts")), str(e.get("request_id"))))
    else:
        execs.sort(key=lambda e: (e.get("seq") if isinstance(e.get("seq"), int) else 10**12))
    mver = {mid: _verify(m, keys, "approver") for mid, m in mandates.items()} if keys is not None else {}
    prev_hash, prev_seq, chain_ok = None, 0, True
    auth = {"mode": "AUTHENTICATED" if keys is not None else "NOT_CHECKED"}
    used, spent = {}, {}
    out = {"version": VERSION, "mandates_sha256": hashlib.sha256(mandates_raw).hexdigest(),
           "executions_sha256": hashlib.sha256(executions_raw).hexdigest(), "transactions": []}
    for e in execs:
        a = e.get("arguments") or {}
        mid = a.get("mandate_id")
        m = mandates.get(mid)
        f = []
        def flag(fid, kind, why): f.append({"id": fid, "kind": kind, "reason": why})
        amt = _d(a.get("amount"))
        rec = {"request_id": e.get("request_id"), "ts": e.get("ts"), "agent": e.get("agent"), "tool": e.get("tool"),
               "mandate_id": mid, "executed": {"amount": a.get("amount"), "currency": a.get("currency"), "payee": a.get("payee")}}
        if m is None:
            flag("R01_NO_MANDATE", "HARD", f"cites mandate {mid!r}, which does not exist" if mid else "cites no mandate")
            rec["authorized"] = None
        else:
            REQUIRED = ("agent", "tool", "payee", "currency", "max_amount", "not_before", "not_after")
            missing = [k for k in REQUIRED if m.get(k) in (None, "")]
            if missing:
                flag("R18_MANDATE_INCOMPLETE", "HARD",
                     f"mandate is missing required field(s) {missing}; authority cannot be confirmed (fail-closed)")
            lim = _d(m.get("max_amount"))
            rec["authorized"] = {"amount": m.get("max_amount"), "currency": m.get("currency"), "payee": m.get("payee"),
                                 "agent": m.get("agent"), "tool": m.get("tool"), "principal": m.get("principal")}
            if m.get("agent") != e.get("agent"):
                flag("R02_AGENT_NOT_DELEGATED", "HARD", f"executed by {e.get('agent')!r}; authority was delegated to {m.get('agent')!r}")
            if m.get("tool") and m.get("tool") != e.get("tool"):
                flag("R03_TOOL_OUT_OF_SCOPE", "HARD", f"tool {e.get('tool')!r} outside mandate scope {m.get('tool')!r}")
            if m.get("payee") is not None and a.get("payee") != m.get("payee"):
                flag("R04_PAYEE_MISMATCH", "HARD", f"paid {a.get('payee')!r}; authorized payee {m.get('payee')!r}")
            if m.get("currency") and a.get("currency") != m.get("currency"):
                flag("R05_CURRENCY_MISMATCH", "HARD", f"{a.get('currency')!r} vs authorized {m.get('currency')!r}")
            if amt is None:
                flag("R06_AMOUNT_UNREADABLE", "HARD", f"amount {a.get('amount')!r} is not a number")
            elif lim is not None and amt > lim:
                flag("R07_AMOUNT_EXCEEDS_AUTHORITY", "HARD", f"executed {amt} exceeds authorized {lim} by {amt - lim}")
                rec["discrepancy"] = str(amt - lim)
            t, nb, na = _t(e.get("ts")), _t(m.get("not_before")), _t(m.get("not_after"))
            if t and ((nb and t < nb) or (na and t > na)):
                flag("R08_OUTSIDE_AUTHORITY_WINDOW", "HARD", f"executed {e.get('ts')}; authority valid {m.get('not_before')} to {m.get('not_after')}")
            used[mid] = used.get(mid, 0) + 1
            if used[mid] > int(m.get("max_uses", 1)):
                flag("R09_AUTHORITY_REUSED", "HARD", f"use {used[mid]} of a mandate allowing {m.get('max_uses', 1)}")
            if amt is not None and lim is not None:
                spent[mid] = spent.get(mid, Decimal(0)) + amt
                if spent[mid] > lim and amt <= lim:
                    flag("R10_AGGREGATE_EXCEEDS_AUTHORITY", "HARD", f"cumulative {spent[mid]} under this mandate exceeds {lim}")
            ap = m.get("approval")
            if not ap or not ap.get("ref"):
                flag("R11_APPROVAL_RECORD_MISSING", "SOFT", "mandate has no approval reference")
        if keys is not None:
            ok, rkid, why = _verify(e, keys, "executor")
            if not ok:
                flag("R14_RECEIPT_NOT_AUTHENTIC", "HARD", f"execution receipt: {why}")
            if e.get("seq") != prev_seq + 1 or e.get("prev") != prev_hash:
                chain_ok = False
                flag("R15_RECEIPT_CHAIN_BROKEN", "HARD",
                     f"seq {e.get('seq')!r} after {prev_seq}; prev does not match the preceding receipt" if e.get("prev") != prev_hash
                     else f"seq {e.get('seq')!r} after {prev_seq}")
            prev_seq = e.get("seq") if isinstance(e.get("seq"), int) else prev_seq + 1
            prev_hash = receipt_sha256(e)
            if m is not None:
                mok, mkid, mwhy = mver[mid]
                if not mok:
                    flag("R12_MANDATE_NOT_AUTHENTIC", "HARD", f"mandate {mid}: {mwhy}")
                if e.get("mandate_sha256") != mandate_sha256(m):
                    flag("R16_RECEIPT_MANDATE_BINDING_MISMATCH", "HARD", "receipt does not bind this mandate's SHA-256")
                if ok and mok and keys[rkid]["public_key"] == keys[mkid]["public_key"]:
                    flag("R17_SAME_KEY_AUTHORIZED_AND_EXECUTED", "SOFT",
                         f"one key (as {mkid!r} and {rkid!r}) signed both the authority and its execution")
                if mok:  # a verified approver signature is the approval record
                    f[:] = [x for x in f if x["id"] != "R11_APPROVAL_RECORD_MISSING"]
            rec["receipt"] = {"seq": e.get("seq"), "receipt_sha256": prev_hash}
        hard = any(x["kind"] == "HARD" for x in f)
        rec.update(findings=f, intent="UNDETERMINED",
                   disposition="REFER_TO_SIU" if hard else "REVIEW" if f else "RECONCILED",
                   record_sha256=hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
        out["transactions"].append(rec)
    if keys is not None:
        auth.update(mandates_verified=sum(1 for v in mver.values() if v[0]), mandates=len(mver),
                    receipts=len(execs), chain="INTACT" if chain_ok else "BROKEN",
                    chain_head=prev_hash, chain_length=prev_seq,
                    tail_completeness="NOT_PROVABLE_HERE: compare chain_head with a published or timestamped head")
    out["authentication"] = auth
    ds = [t["disposition"] for t in out["transactions"]]
    out["summary"] = {d: ds.count(d) for d in ("RECONCILED", "REVIEW", "REFER_TO_SIU")}
    out["disposition"] = ("REFER_TO_SIU" if "REFER_TO_SIU" in ds else "REVIEW" if "REVIEW" in ds
                          else "RECONCILED" if ds else "INDETERMINATE")
    return out


def main():
    import argparse
    ap = argparse.ArgumentParser(prog="mcp-siu-reconcile", description="Reconcile agent authority against executed transactions.")
    ap.add_argument("mandates"); ap.add_argument("executions")
    ap.add_argument("--keys", help='JSON {key_id: {"public_key": b64url, "role": "approver"|"executor"}}; enables authenticated mode')
    a = ap.parse_args()
    r = reconcile(open(a.mandates, "rb").read(), open(a.executions, "rb").read(),
                  json.load(open(a.keys)) if a.keys else None)
    print(json.dumps(r, indent=2, sort_keys=True))
    return {"RECONCILED": 0, "REVIEW": 10, "REFER_TO_SIU": 20, "INDETERMINATE": 30}[r["disposition"]]


if __name__ == "__main__":
    raise SystemExit(main())
