"""mcp-siu: deterministic red-flag engine for MCP scan-pipeline integrity.

SIU model: each indicator is a pure function of the bundle. HARD flags
(integrity breaks) force COMPROMISED. SOFT flags add points; score >=
REFERRAL_THRESHOLD -> SUSPECT. Unparseable/unknown input -> INDETERMINATE
(fail closed: never CLEAN on what we can't evaluate).
"""
import hashlib, json
from datetime import datetime, timezone

RULESET_VERSION = "0.1.0"
REFERRAL_THRESHOLD = 40
KNOWN_PROBE_SETS = {"1.1.0": 9}  # stamp -> expected probe count
OPS = {
    "equals": lambda a, e: a == e, "not_equals": lambda a, e: a != e,
    "contains": lambda a, e: a is not None and str(e) in str(a),
    "present": lambda a, e: a is not None, "absent": lambda a, e: a is None,
    "in_set": lambda a, e: a in e,
}

def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def sha256(obj):
    return hashlib.sha256(canon(obj)).hexdigest()

def _ts(s):
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return None

# ---- indicators: (id, kind, points, fn) ; fn(bundle) -> reason str or None
def i01_hash(b):
    if sha256(b["payload"]) != b.get("payload_sha256"):
        return "payload_sha256 does not match recomputed hash"

def i02_verdict(b):
    bad = []
    for p in b["payload"]["probes"]:
        r = p.get("verdict_rule")
        if not r or r.get("op") not in OPS:
            bad.append(f"{p['id']}:no-valid-rule"); continue
        hit = OPS[r["op"]](p.get("evidence", {}).get(r["field"]), r.get("expected"))
        derived = "FAIL" if hit else "PASS"
        if derived != p.get("verdict"):
            bad.append(f"{p['id']}:claimed={p.get('verdict')},derived={derived}")
    return "verdict not derivable from evidence: " + ";".join(bad) if bad else None

def i03_stamp(b):
    pl = b["payload"]; st = pl.get("probe_set_version")
    if st not in KNOWN_PROBE_SETS:
        return f"unknown probe_set_version {st!r}"
    if len(pl["probes"]) != KNOWN_PROBE_SETS[st]:
        return f"probe count {len(pl['probes'])} != {KNOWN_PROBE_SETS[st]} for stamp {st}"

def i04_target(b):
    t = b["payload"].get("target_host")
    off = [p["id"] for p in b["payload"]["probes"]
           if p.get("evidence", {}).get("host") not in (None, t)]
    return f"evidence host != target_host {t!r}: {off}" if off else None

def i05_custody(b):
    a = b["payload"].get("authorization") or {}
    miss = [k for k in ("authorized_by", "scope", "granted_at") if not a.get(k)]
    return f"authorization missing {miss}" if miss else None

def i06_duplicate(b):
    seen, dup = {}, []
    for p in b["payload"]["probes"]:
        h = sha256(p.get("evidence", {}))
        if h in seen: dup.append(f"{seen[h]}=={p['id']}")
        else: seen[h] = p["id"]
    return f"identical evidence reused across probes: {dup}" if dup else None

def i07_timeline(b):
    pl = b["payload"]; s, e = _ts(pl.get("started_at", "")), _ts(pl.get("finished_at", ""))
    if not s or not e or e < s: return "scan window missing or inverted"
    now = datetime.now(timezone.utc); bad = []
    for p in pl["probes"]:
        t = _ts(p.get("observed_at", ""))
        if not t or t < s or t > e or t > now: bad.append(p["id"])
    return f"probe timestamps outside scan window: {bad}" if bad else None

def i08_too_clean(b):
    ps = b["payload"]["probes"]
    if ps and all(p.get("verdict") == "PASS" for p in ps) and \
       all(len(p.get("evidence", {})) <= 1 for p in ps):
        return "all PASS with near-empty evidence (undocumented claim)"

INDICATORS = [
    ("I01_HASH_MISMATCH", "HARD", 100, i01_hash),
    ("I02_VERDICT_UNDERIVABLE", "HARD", 100, i02_verdict),
    ("I03_STAMP_INVALID", "HARD", 100, i03_stamp),
    ("I04_TARGET_MISMATCH", "HARD", 100, i04_target),
    ("I05_NO_CHAIN_OF_CUSTODY", "SOFT", 30, i05_custody),
    ("I06_EVIDENCE_REUSED", "SOFT", 30, i06_duplicate),
    ("I07_TIMELINE_ANOMALY", "SOFT", 25, i07_timeline),
    ("I08_TOO_CLEAN", "SOFT", 15, i08_too_clean),
]

def investigate(raw: bytes):
    out = {"ruleset_version": RULESET_VERSION,
           "input_sha256": hashlib.sha256(raw).hexdigest(), "flags": []}
    try:
        b = json.loads(raw); assert isinstance(b["payload"]["probes"], list)
    except Exception as ex:
        out.update(verdict="INDETERMINATE", score=None, reason=f"unparseable bundle: {type(ex).__name__}")
        return out
    score, hard = 0, False
    for fid, kind, pts, fn in INDICATORS:
        try:
            why = fn(b)
        except Exception as ex:
            out.update(verdict="INDETERMINATE", score=None, reason=f"{fid} could not evaluate: {type(ex).__name__}")
            return out
        if why:
            out["flags"].append({"id": fid, "kind": kind, "points": pts, "reason": why})
            score += pts; hard |= kind == "HARD"
    out["score"] = score
    out["verdict"] = "COMPROMISED" if hard else "SUSPECT" if score >= REFERRAL_THRESHOLD else "CLEAN"
    return out
