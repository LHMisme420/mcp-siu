"""mcp-siu v0.2: deterministic SIU red-flag engine over native mcp-authscan reports.

HARD flags -> COMPROMISED. SOFT flags add points; score >= REFERRAL_THRESHOLD
-> SUSPECT. Anything we cannot evaluate -> INDETERMINATE (never CLEAN).
Integrity/authenticity/catalog checks are delegated to mcp_authscan.verify
(not reimplemented). SIU adds checks on what report_hash does NOT cover.
Deterministic: same report bytes + same mcp-authscan version -> same result
(no wall-clock reads).
"""
import hashlib, json, subprocess, sys
from datetime import datetime
from urllib.parse import urlparse

RULESET_VERSION = "0.3.0"
REFERRAL_THRESHOLD = 40
COUNT_KEYS = ("PASS", "FAIL", "NOT_OBSERVED", "EXCLUDED", "NOT_IMPLEMENTED")
EXCERPT_CAP = 2048  # mcp_authscan._common: body[:2048]


def _authscan_verify(path, keys=None):
    cmd = [sys.executable, "-m", "mcp_authscan.verify", "--json"] + (["--keys", keys] if keys else []) + [path]
    try:
        p = subprocess.run(cmd,
                           capture_output=True, text=True, timeout=60)
        return p.returncode, json.loads(p.stdout)
    except Exception as ex:
        return None, {"error": type(ex).__name__}


def _date(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).date()
    except Exception:
        return None


def _scored(d):  # probes counted in d["counts"]: every row except description rows (DESC-*), as mcp-authscan counts them
    return [p for p in d["probes"] if not str(p.get("probe_id", "")).startswith("DESC-")]


# ---------- indicators: fn(report, verify_result) -> reason or None
def h01_verify(d, v):
    code, res = v
    if code == 1 and (res.get("authenticity") or {}).get("verdict") == "UNKNOWN KEY" \
            and (res.get("integrity") or {}).get("verdict") == "INTACT":
        return None  # signer unknown, not proof of tampering: S06
    if code == 1:
        return "mcp_authscan.verify rejected integrity/authenticity: " + json.dumps(
            {k: res.get(k, {}).get("verdict") for k in ("integrity", "authenticity")}, sort_keys=True)


def h02_target_splice(d, v):
    host = urlparse(d["target"]).hostname
    off = [str(p["probe_id"]) for p in d["probes"]
           if p.get("endpoint") and urlparse(p["endpoint"]).hostname != host]
    return f"probe endpoints off target host {host!r}: {off}" if off else None


def h03_counts(d, v):  # counts is OUTSIDE report_hash (sig_version <=5)
    if not isinstance(d.get("counts"), dict):
        return None  # pre-counts schema: nothing claimed, nothing to contradict
    c, ps = d["counts"], _scored(d)
    real = {k: sum(p.get("status") == k for p in ps) for k in COUNT_KEYS}
    bad = {k: (c.get(k), real[k]) for k in COUNT_KEYS if c.get(k) != real[k]}
    if c.get("in_scope") != len(ps):
        bad["in_scope"] = (c.get("in_scope"), len(ps))
    if d.get("findings_count") != len(d.get("findings") or []):
        bad["findings_count"] = (d.get("findings_count"), len(d.get("findings") or []))
    return f"summary counts disagree with probe records (claimed, actual): {bad}" if bad else None


def s01_body_digest(d, v):
    bad = []
    for p in d["probes"]:
        ex, h = p.get("body_excerpt"), p.get("body_sha256")
        if not ex or not h or "�" in ex or "REDACTED" in ex:
            continue
        raw = ex.encode()
        if len(raw) < EXCERPT_CAP and hashlib.sha256(raw).hexdigest() != h:
            bad.append(str(p["probe_id"]))
    return f"body_excerpt does not hash to body_sha256 (untruncated): {bad}" if bad else None


def s02_custody(d, v):  # authorization is OUTSIDE report_hash
    a = d.get("authorization") or {}
    miss = [k for k in ("authorized_by", "date", "basis", "contact") if not a.get(k)]
    return f"authorization missing {miss}" if miss else None


def s03_timeline(d, v):
    run, auth = _date(d.get("run_started_at")), _date((d.get("authorization") or {}).get("date"))
    if not run:
        return "run_started_at missing or unparseable"
    if auth and auth > run:
        return f"authorization dated {auth} after scan ran {run}"


def s04_evidence_reuse(d, v):
    seen, dup = {}, []
    for p in d["probes"]:
        h, ep = p.get("body_sha256"), p.get("endpoint")
        if not h or not ep:
            continue
        path = urlparse(ep).path
        if h in seen and seen[h][1] != path:
            dup.append(f"{seen[h][0]}~{p['probe_id']}")
        seen.setdefault(h, (p["probe_id"], path))
    return f"identical response body across different endpoints: {dup}" if dup else None


def s06_unknown_signer(d, v):
    if v[0] == 1 and (v[1].get("authenticity") or {}).get("verdict") == "UNKNOWN KEY":
        return "signed by a key not in the trust anchor (pass --keys to check it)"


def s05_unsigned(d, v):
    if v[1].get("authenticity", {}).get("verdict") == "NOT SIGNED":
        return "report is not signed (integrity only, no authenticity)"


INDICATORS = [
    ("H01_AUTHSCAN_VERIFY_FAILED", "HARD", 100, h01_verify),
    ("H02_TARGET_SPLICE", "HARD", 100, h02_target_splice),
    ("H03_COUNTS_FORGED", "HARD", 100, h03_counts),
    ("S01_BODY_DIGEST_MISMATCH", "SOFT", 40, s01_body_digest),
    ("S02_NO_CHAIN_OF_CUSTODY", "SOFT", 30, s02_custody),
    ("S03_TIMELINE_ANOMALY", "SOFT", 25, s03_timeline),
    ("S04_EVIDENCE_REUSED", "SOFT", 15, s04_evidence_reuse),
    ("S05_UNSIGNED", "SOFT", 10, s05_unsigned),
    ("S06_UNKNOWN_SIGNER", "SOFT", 40, s06_unknown_signer),
]


def investigate(path, keys=None):
    raw = open(path, "rb").read()
    out = {"ruleset_version": RULESET_VERSION, "input_sha256": hashlib.sha256(raw).hexdigest(), "flags": []}
    try:
        from importlib.metadata import version
        out["mcp_authscan_version"] = version("mcp-authscan")
    except Exception:
        out.update(verdict="INDETERMINATE", score=None, reason="mcp-authscan not installed")
        return out
    try:
        d = json.loads(raw)
        assert isinstance(d["probes"], list) and d.get("target") and d.get("report_hash")
    except Exception as ex:
        out.update(verdict="INDETERMINATE", score=None, reason=f"not an mcp-authscan report: {type(ex).__name__}")
        return out
    v = _authscan_verify(path, keys)
    if v[0] is None:
        out.update(verdict="INDETERMINATE", score=None, reason=f"authscan verify did not run: {v[1]}")
        return out
    out["authscan_verify"] = {k: (v[1].get(k) or {}).get("verdict") for k in ("catalog", "integrity", "authenticity")}
    score, hard = 0, False
    for fid, kind, pts, fn in INDICATORS:
        try:
            why = fn(d, v)
        except Exception as ex:
            out.update(verdict="INDETERMINATE", score=None, reason=f"{fid} could not evaluate: {type(ex).__name__}")
            return out
        if why:
            out["flags"].append({"id": fid, "kind": kind, "points": pts, "reason": why})
            score += pts
            hard |= kind == "HARD"
    out["score"] = score
    if hard:
        out["verdict"] = "COMPROMISED"  # an SIU check proved forgery, whatever authscan could check
    elif v[0] == 2:
        out["verdict"] = "INDETERMINATE"  # authscan could not check this format/stamp: never CLEAN
        out["reason"] = "mcp_authscan.verify could not check catalog/format (older schema or stamp not in installed catalog)"
    else:
        out["verdict"] = "SUSPECT" if score >= REFERRAL_THRESHOLD else "CLEAN"
    return out
