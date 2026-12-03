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
"""
import hashlib, json
from datetime import datetime
from decimal import Decimal, InvalidOperation

VERSION = "reconcile-0.1.0"


def _d(x):
    try:
        return Decimal(str(x))
    except (InvalidOperation, TypeError):
        return None


def _t(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def _load(raw):
    return [json.loads(l) for l in raw.decode("utf-8").splitlines() if l.strip()]


def reconcile(mandates_raw: bytes, executions_raw: bytes):
    mandates = {m["mandate_id"]: m for m in _load(mandates_raw)}
    execs = sorted(_load(executions_raw), key=lambda e: (str(e.get("ts")), str(e.get("request_id"))))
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
        hard = any(x["kind"] == "HARD" for x in f)
        rec.update(findings=f, intent="UNDETERMINED",
                   disposition="REFER_TO_SIU" if hard else "REVIEW" if f else "RECONCILED",
                   record_sha256=hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
        out["transactions"].append(rec)
    ds = [t["disposition"] for t in out["transactions"]]
    out["summary"] = {d: ds.count(d) for d in ("RECONCILED", "REVIEW", "REFER_TO_SIU")}
    out["disposition"] = ("REFER_TO_SIU" if "REFER_TO_SIU" in ds else "REVIEW" if "REVIEW" in ds
                          else "RECONCILED" if ds else "INDETERMINATE")
    return out


def main():
    import argparse
    ap = argparse.ArgumentParser(prog="mcp-siu-reconcile", description="Reconcile agent authority against executed transactions.")
    ap.add_argument("mandates"); ap.add_argument("executions")
    a = ap.parse_args()
    r = reconcile(open(a.mandates, "rb").read(), open(a.executions, "rb").read())
    print(json.dumps(r, indent=2, sort_keys=True))
    return {"RECONCILED": 0, "REVIEW": 10, "REFER_TO_SIU": 20, "INDETERMINATE": 30}[r["disposition"]]


if __name__ == "__main__":
    raise SystemExit(main())
