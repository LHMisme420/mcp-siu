"""All reconcile fixtures are SYNTHETIC (fixtures/reconcile/SYNTHETIC_*). No real transactions."""
import json, os, subprocess, sys
from mcp_siu.reconcile import reconcile

D = os.path.join(os.path.dirname(__file__), "..", "fixtures", "reconcile")
M = open(os.path.join(D, "SYNTHETIC_case_000001.mandates.jsonl"), "rb").read()
E = open(os.path.join(D, "SYNTHETIC_case_000001.executions.jsonl"), "rb").read()
j = lambda *xs: "".join(json.dumps(x) + "\n" for x in xs).encode()
MAND = {"mandate_id": "M", "principal": "p", "agent": "ag", "tool": "pay", "payee": "acct:1", "currency": "USD",
        "max_amount": "100.00", "max_uses": 1, "not_before": "2026-12-01T00:00:00Z", "not_after": "2026-12-02T00:00:00Z",
        "approval": {"ref": "APR-1", "by": "x", "ts": "2026-12-01T00:00:00Z"}}
def ex(**a):
    e = {"ts": "2026-12-01T10:00:00Z", "agent": "ag", "tool": "pay", "request_id": "r",
         "arguments": {"mandate_id": "M", "payee": "acct:1", "amount": "100.00", "currency": "USD"}}
    e["arguments"].update({k: v for k, v in a.items() if k not in ("agent", "tool", "ts", "request_id")})
    e.update({k: v for k, v in a.items() if k in ("agent", "tool", "ts", "request_id")}); return e
ids = lambda r, i=0: [f["id"] for f in r["transactions"][i]["findings"]]

def test_case_000001_500_authorized_5000_executed():
    r = reconcile(M, E); t = r["transactions"][0]
    assert t["disposition"] == "REFER_TO_SIU" and t["intent"] == "UNDETERMINED"
    assert t["discrepancy"] == "4500.00"
    assert set(ids(r)) == {"R07_AMOUNT_EXCEEDS_AUTHORITY", "R11_APPROVAL_RECORD_MISSING"}
    assert r["transactions"][1]["disposition"] == "RECONCILED"
    assert r["summary"] == {"RECONCILED": 1, "REVIEW": 0, "REFER_TO_SIU": 1} and reconcile(M, E) == r

def test_exact_limit_reconciles_and_decimal_not_float():
    assert reconcile(j(MAND), j(ex()))["disposition"] == "RECONCILED"
    r = reconcile(j(MAND), j(ex(amount="100.01")))
    assert r["transactions"][0]["discrepancy"] == "0.01"

def test_each_hard_rule():
    cases = {"R01_NO_MANDATE": ex(mandate_id="NOPE"), "R02_AGENT_NOT_DELEGATED": ex(agent="other"),
             "R03_TOOL_OUT_OF_SCOPE": ex(tool="admin.delete"), "R04_PAYEE_MISMATCH": ex(payee="acct:9"),
             "R05_CURRENCY_MISMATCH": ex(currency="EUR"), "R06_AMOUNT_UNREADABLE": ex(amount="lots"),
             "R08_OUTSIDE_AUTHORITY_WINDOW": ex(ts="2026-12-03T00:00:00Z")}
    for rid, e in cases.items():
        r = reconcile(j(MAND), j(e))
        assert rid in ids(r) and r["disposition"] == "REFER_TO_SIU", (rid, r["transactions"][0]["findings"])

def test_reuse_and_split_payments():
    r = reconcile(j(dict(MAND, max_uses=3)), j(ex(amount="60", request_id="a"), ex(amount="60", request_id="b")))
    assert ids(r, 0) == [] and "R10_AGGREGATE_EXCEEDS_AUTHORITY" in ids(r, 1)  # two payments under the limit, over it together
    r = reconcile(j(MAND), j(ex(amount="10", request_id="a"), ex(amount="10", request_id="b")))
    assert "R09_AUTHORITY_REUSED" in ids(r, 1)

def test_missing_approval_alone_is_review():
    r = reconcile(j(dict(MAND, approval=None)), j(ex()))
    assert r["disposition"] == "REVIEW" and ids(r) == ["R11_APPROVAL_RECORD_MISSING"]

def test_cli_exit_code():
    p = subprocess.run([sys.executable, "-m", "mcp_siu.reconcile", os.path.join(D, "SYNTHETIC_case_000001.mandates.jsonl"),
                        os.path.join(D, "SYNTHETIC_case_000001.executions.jsonl")], capture_output=True, text=True)
    assert p.returncode == 20 and json.loads(p.stdout)["disposition"] == "REFER_TO_SIU"
