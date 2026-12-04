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


# ---- authenticated mode (reconcile-0.2.0): signed mandates, signed hash-chained receipts
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from mcp_siu.reconcile import sign, mandate_sha256, receipt_sha256

def _pub(sk):
    return base64.urlsafe_b64encode(sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).rstrip(b"=").decode()
APPROVER, EXECUTOR, ROGUE = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
KEYS = {"adjuster-1": {"public_key": _pub(APPROVER), "role": "approver"},
        "gateway-1": {"public_key": _pub(EXECUTOR), "role": "executor"}}
SM = sign(dict(MAND, approval=None), APPROVER, "adjuster-1")

def chain(*execs, key=EXECUTOR, kid="gateway-1", mandate=SM):
    out, prev = [], None
    for i, e in enumerate(execs, 1):
        r = sign(dict(e, seq=i, prev=prev, mandate_sha256=mandate_sha256(mandate)), key, kid)
        out.append(r); prev = receipt_sha256(r)
    return out

def run(mandates, receipts):
    return reconcile(j(*mandates), j(*receipts), KEYS)

def test_authenticated_clean_signature_is_the_approval():
    r = run([SM], chain(ex()))
    assert r["disposition"] == "RECONCILED" and ids(r) == []  # no R11: the approver signature is the approval
    a = r["authentication"]
    assert a["mode"] == "AUTHENTICATED" and a["chain"] == "INTACT" and a["mandates_verified"] == 1 and a["chain_length"] == 1
    assert a["tail_completeness"].startswith("NOT_PROVABLE_HERE")

def test_edited_mandate_fails_signature():
    forged = dict(SM, max_amount="5000.00")  # limit raised after signing
    r = run([forged], chain(ex(amount="5000.00"), mandate=forged))
    assert "R12_MANDATE_NOT_AUTHENTIC" in ids(r) and r["disposition"] == "REFER_TO_SIU"

def test_edited_receipt_fails_signature():
    rc = chain(ex(amount="100.00"))
    rc[0]["arguments"] = dict(rc[0]["arguments"], amount="50.00")  # amount lowered after signing, to hide an overpayment
    assert "R14_RECEIPT_NOT_AUTHENTIC" in ids(run([SM], rc))

def test_receipt_signed_by_unknown_or_wrong_role_key():
    assert "R14_RECEIPT_NOT_AUTHENTIC" in ids(run([SM], chain(ex(), key=ROGUE, kid="gateway-1")))
    assert "R14_RECEIPT_NOT_AUTHENTIC" in ids(run([SM], chain(ex(), key=APPROVER, kid="adjuster-1")))  # approver key cannot sign receipts

def test_deleted_receipt_breaks_chain():
    m = dict(MAND, max_uses=3, max_amount="300.00", approval=None); sm = sign(m, APPROVER, "adjuster-1")
    rc = chain(ex(request_id="a"), ex(request_id="b"), ex(request_id="c"), mandate=sm)
    r = run([sm], [rc[0], rc[2]])  # receipt 2 removed
    assert "R15_RECEIPT_CHAIN_BROKEN" in ids(r, 1) and r["authentication"]["chain"] == "BROKEN"
    assert run([sm], rc)["authentication"]["chain"] == "INTACT"

def test_swapped_mandate_fails_binding():
    other = sign(dict(MAND, mandate_id="M", max_amount="9999.00", approval=None), APPROVER, "adjuster-1")
    rc = chain(ex(), mandate=other)  # executed under a different (bigger) authority than the one presented
    assert "R16_RECEIPT_MANDATE_BINDING_MISMATCH" in ids(run([SM], rc))

def test_same_key_authorized_and_executed():
    # one key registered under two ids, one per role: signatures verify, separation of duties fails
    keys = {"adj": {"public_key": _pub(APPROVER), "role": "approver"}, "gw": {"public_key": _pub(APPROVER), "role": "executor"}}
    sm = sign(dict(MAND, approval=None), APPROVER, "adj")
    r = reconcile(j(sm), j(*chain(ex(), key=APPROVER, kid="gw", mandate=sm)), keys)
    assert ids(r) == ["R17_SAME_KEY_AUTHORIZED_AND_EXECUTED"] and r["disposition"] == "REVIEW"
    assert ids(run([SM], chain(ex()))) == []  # distinct keys: no flag

def test_approver_key_cannot_sign_receipts():
    assert "R14_RECEIPT_NOT_AUTHENTIC" in ids(run([SM], chain(ex(), key=APPROVER, kid="adjuster-1")))

def test_unsigned_mode_reports_not_checked():
    assert reconcile(M, E)["authentication"] == {"mode": "NOT_CHECKED"}


def test_incomplete_mandate_fails_closed():
    # a mandate with no max_amount must NOT silently authorize any amount (fail-closed, review #3)
    m = {k: v for k, v in MAND.items() if k != "max_amount"}
    r = reconcile(j(m), j(ex(amount="999999")))
    assert "R18_MANDATE_INCOMPLETE" in ids(r) and r["disposition"] == "REFER_TO_SIU"

def test_missing_payee_field_fails_closed():
    m = {k: v for k, v in MAND.items() if k != "payee"}
    r = reconcile(j(m), j(ex(payee="acct:anywhere")))
    assert "R18_MANDATE_INCOMPLETE" in ids(r) and r["disposition"] == "REFER_TO_SIU"

def test_complete_mandate_no_r18():
    assert "R18_MANDATE_INCOMPLETE" not in ids(reconcile(j(MAND), j(ex())))
