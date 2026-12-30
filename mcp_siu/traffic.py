"""mcp-siu traffic: deterministic probe/attack detection over an MCP server's request log.

Input: JSON lines, one request each: {"method", "path", "headers", "body", "client"?}.
Requests are grouped by "client" (default: one session). Rules look at behavior,
never at User-Agent (trivially spoofed). Verdict per session:
  ATTACK_PATTERN_OBSERVED - any HARD indicator (credential or grant abuse pattern; says nothing about intent:
                            authorized researchers and scanners produce it too)
  PROBED  - SOFT score >= PROBE_THRESHOLD (reconnaissance / scanner pattern)
  CLEAN   - otherwise
Same log bytes -> same verdict. Rules were derived from labeled mcp-authscan
1.1.56 traffic; coverage of other scanners/attackers is PLANNED, not proven.
"""
import hashlib, json
from datetime import datetime
from collections import defaultdict
from urllib.parse import parse_qs, urlparse

RULESET_VERSION = "traffic-0.9.0"
PROBE_THRESHOLD = 40
MGMT = {"/admin", "/health", "/config", "/debug", "/metrics", "/restart", "/connect", "/stop",
        "/shutdown", "/env", "/status", "/actuator", "/console"}
DISCOVERY = ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration",
             "/.well-known/oauth-protected-resource")
LIST_METHODS = {"tools/list", "prompts/list", "resources/list"}
# Secrets/backup files an exposed host should never serve. Matched on path (case-insensitive).
SENSITIVE = ("/.env", "/.ssh/", "/.git/", "/.svn/", "/.aws/", "/.npmrc", "/.bash_history", "/terraform.tfstate",
             "/secrets.json", "/server.key", "/id_rsa", "/id_ed25519", "/docker-compose.yml", "/.vscode/sftp.json",
             "/actuator/heapdump", "/phpinfo.php", "/storage/logs/laravel.log", "/wp-admin/setup-config.php")
SENSITIVE_EXT = (".sql", ".sql.gz", ".bak", ".tar.gz", ".zip")
# Files that configure or instruct AI coding agents / MCP clients. First seen requested in the wild
# within minutes of the honeypot going live (2026-12-03, fixtures/traffic/wild_ai_config_recon.jsonl).
AI_CONFIG = ("/claude.md", "/agents.md", "/.github/copilot-instructions.md", "/.cursorrules", "/.cursor/rules",
             "/.windsurfrules", "/.clinerules", "/.mcp.json", "/mcp.json", "/claude_desktop_config.json",
             "/.claude/settings.json", "/gemini.md", "/.aider.conf.yml")


def _form(r):
    try:
        return {k: v[0] for k, v in parse_qs(r.get("body") or "").items()}
    except Exception:
        return {}


def _rpc(r):
    try:
        b = json.loads(r.get("body") or "")
        return b.get("method") if isinstance(b, dict) else None
    except Exception:
        return None


def _path(r):
    return urlparse(r.get("path") or "").path


def _token_posts(rs):
    return [(_form(r)) for r in rs if r.get("method") == "POST" and _path(r) == "/token"]


# ---- indicators: fn(requests, ctx) -> reason or None
def t01_password_grant(rs, ctx):
    n = sum(f.get("grant_type") == "password" for f in _token_posts(rs))
    return f"{n} resource-owner password grant attempt(s)" if n else None

def t02_bogus_grant(rs, ctx):
    known = {"authorization_code", "refresh_token", "client_credentials", "password",
             "urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:token-exchange",
             "urn:ietf:params:oauth:grant-type:jwt-bearer"}
    bad = sorted({f.get("grant_type") for f in _token_posts(rs) if f.get("grant_type") not in known})
    return f"unknown grant_type values probed: {bad}" if bad else None

def t03_code_without_pkce(rs, ctx):
    n = sum(f.get("grant_type") == "authorization_code" and not f.get("code_verifier") for f in _token_posts(rs))
    return f"{n} authorization_code exchange(s) without code_verifier" if n else None

def t04_mgmt_sweep(rs, ctx):
    hit = sorted({_path(r) for r in rs} & MGMT)
    return f"management-route sweep: {hit}" if len(hit) >= 3 else None

def t05_foreign_origin(rs, ctx):
    allowed = ctx.get("allowed_origins") or set()
    bad = sorted({r["headers"].get("origin") for r in rs
                  if (r.get("headers") or {}).get("origin") and r["headers"]["origin"] not in allowed})
    return f"cross-origin requests from {bad}" if bad else None

def t06_alt_transport(rs, ctx):
    mcp = ctx.get("mcp_path", "/mcp")
    alt = sorted({_path(r) for r in rs if _path(r) in ("/sse", "/messages", "/mcp/sse") and _path(r) != mcp})
    return f"alternate transport probed: {alt}" if alt else None

def t07_unauth_enum(rs, ctx):
    m = sorted({_rpc(r) for r in rs if _rpc(r) in LIST_METHODS
                and not (r.get("headers") or {}).get("authorization")})
    return f"unauthenticated enumeration: {m}" if m else None

def t08_options_sweep(rs, ctx):
    p = {_path(r) for r in rs if r.get("method") == "OPTIONS"}
    return f"OPTIONS preflight across {len(p)} paths" if len(p) >= 3 else None

def t09_rediscovery(rs, ctx):
    n = sum(_path(r).startswith(DISCOVERY) for r in rs)
    return f"OAuth metadata fetched {n} times" if n >= 4 else None


def t10_sensitive_sweep(rs, ctx):
    hit = sorted({_path(r) for r in rs if _path(r).lower().startswith(SENSITIVE)
                  or _path(r).lower().endswith(SENSITIVE_EXT)})
    return f"sensitive-file sweep ({len(hit)} paths): {hit[:8]}" if len(hit) >= 3 else None

def t11_ai_config_recon(rs, ctx):
    hit = sorted({_path(r) for r in rs if _path(r).lower() in AI_CONFIG or _path(r).lower().startswith(("/.cursor/", "/.claude/"))})
    return f"AI-agent config/instruction files requested: {hit}" if hit else None


# AI inference / model-serving endpoints (Ollama, Open WebUI, OpenAI-compatible servers, Gradio, ComfyUI).
# Observed in the wild 2026-12-03 21:10 UTC: one aiohttp tool, 3 client ids, 2 seconds
# (fixtures/traffic/wild_ai_inference_probe.jsonl).
AI_INFERENCE = ("/api/tags", "/ollama/api/tags", "/v1/models", "/api/models", "/api/chat/completions",
                "/v1/chat/completions", "/v1/completions", "/api/generate", "/api/chat", "/gradio_api/info",
                "/system_stats", "/api/ps", "/api/version", "/v1/embeddings")
COMPLETION_POST = ("/api/chat/completions", "/v1/chat/completions", "/v1/completions", "/api/generate", "/api/chat")


# High-risk credential paths: a fetch is consistent with credential harvesting (EMERALDWHALE-style),
# even a single one. An authorized researcher or the server owner may also request them; PROBED marks
# the probe pattern, not intent. Last path segment match so subdir copies count
# (/deploy/.env, /var/www/.env), plus exposed git metadata.
CRED_SEGMENTS = (".env", ".env.production", ".env.local", ".env.save", ".env.bak", ".env.dev")
def _cred_file(p):
    seg = p.rsplit("/", 1)[-1]
    return seg in CRED_SEGMENTS or p.endswith("/.git/config") or p == "/.git/config" \
        or p.endswith("/.git/HEAD") or p == "/.git/HEAD"


def t13_credential_file_access(rs, ctx):
    hit = sorted({_path(r) for r in rs if _cred_file(_path(r))})
    if hit:
        return f"fetched high-risk credential path(s): {hit}"


def t12_ai_inference_probe(rs, ctx):
    hit = sorted({_path(r) for r in rs if _path(r) in AI_INFERENCE})
    tried = [r for r in rs if r.get("method") == "POST" and _path(r) in COMPLETION_POST]
    if len(hit) >= 2 or tried:
        extra = f"; {len(tried)} completion attempt(s)" if tried else ""
        return f"AI inference endpoints probed: {hit}{extra}"


INDICATORS = [
    ("T01_PASSWORD_GRANT", "HARD", 100, t01_password_grant),
    ("T02_BOGUS_GRANT_TYPE", "SOFT", 30, t02_bogus_grant),
    ("T03_CODE_WITHOUT_PKCE", "SOFT", 20, t03_code_without_pkce),
    ("T04_MGMT_ROUTE_SWEEP", "SOFT", 30, t04_mgmt_sweep),
    ("T05_FOREIGN_ORIGIN", "SOFT", 25, t05_foreign_origin),
    ("T06_ALT_TRANSPORT_PROBE", "SOFT", 15, t06_alt_transport),
    ("T07_UNAUTH_ENUMERATION", "SOFT", 25, t07_unauth_enum),
    ("T08_OPTIONS_SWEEP", "SOFT", 20, t08_options_sweep),
    ("T09_REPEATED_DISCOVERY", "SOFT", 10, t09_rediscovery),
    ("T10_SENSITIVE_FILE_SWEEP", "SOFT", 40, t10_sensitive_sweep),
    ("T11_AI_CONFIG_RECON", "SOFT", 40, t11_ai_config_recon),
    ("T12_AI_INFERENCE_PROBE", "SOFT", 40, t12_ai_inference_probe),
    ("T13_CREDENTIAL_FILE_ACCESS", "SOFT", 40, t13_credential_file_access),
]


CORRELATION_WINDOW_S = 5


def _ts(r):
    try:
        return datetime.fromisoformat(str(r.get("ts", "")).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _ua(r):
    return next((v for k, v in r["headers"].items() if k.lower() == "user-agent"), "")


def correlate(sessions, ctx, window=CORRELATION_WINDOW_S):
    """Group client ids that look like one actor: identical user-agent and activity windows that
    overlap or start within `window` seconds of each other. Each group's combined requests are
    scored with the same indicators. Only groups of 2+ clients whose combined verdict is not CLEAN
    are reported. This links client ids; it does not identify who is behind them."""
    spans = {}
    for sid, rs in sessions.items():
        ts = [t for t in map(_ts, rs) if t is not None]
        uas = {_ua(r) for r in rs}
        if ts and len(uas) == 1 and "" not in uas:
            spans[sid] = (uas.pop(), min(ts), max(ts))
    by_ua = defaultdict(list)
    for sid, (ua, a, b) in spans.items():
        by_ua[ua].append((a, b, sid))
    groups = []
    for ua, items in sorted(by_ua.items()):
        items.sort()
        cur, end = [items[0][2]], items[0][1]
        for a, b, sid in items[1:]:
            if a <= end + window:
                cur.append(sid); end = max(end, b)
            else:
                groups.append((ua, cur)); cur, end = [sid], b
        groups.append((ua, cur))
    actors = []
    for ua, members in groups:
        if len(members) < 2:
            continue
        rs = sorted((r for m in members for r in sessions[m]), key=lambda r: _ts(r) or 0)
        flags, score, hard = [], 0, False
        for fid, kind, pts, fn in INDICATORS:
            why = fn(rs, ctx)
            if why:
                flags.append({"id": fid, "kind": kind, "points": pts, "reason": why}); score += pts; hard |= kind == "HARD"
        v = "ATTACK_PATTERN_OBSERVED" if hard else "PROBED" if score >= PROBE_THRESHOLD else "CLEAN"
        if v == "CLEAN":
            continue
        members = sorted(members)
        actors.append({"actor": "A-" + hashlib.sha256("|".join(members).encode()).hexdigest()[:8],
                       "members": members, "user_agent": ua, "requests": len(rs),
                       "first": min(spans[m][1] for m in members), "last": max(spans[m][2] for m in members),
                       "score": score, "verdict": v, "flags": flags,
                       "basis": f"identical user-agent, activity within {window}s"})
    return actors


WAVE_GAP_S = 600


def campaigns(sessions, out, gap=WAVE_GAP_S):
    """Find recurring activity. Each flagged unit (a correlated actor, or a non-CLEAN session not in
    an actor) is split into bursts at gaps longer than `gap` seconds. A burst's fingerprint is its
    user-agent plus its exact set of (method, path). A fingerprint seen in 2+ bursts is a campaign:
    the same request set came back, under the same or different client ids. Intervals are reported;
    a next-wave estimate is given only after 3+ waves whose intervals agree within 10%."""
    units = [(a["actor"], a["members"]) for a in out["actors"]]
    units += [(sid, [sid]) for sid, v in out["sessions"].items() if "actor" not in v and v["verdict"] != "CLEAN"]
    bursts = defaultdict(list)
    for unit, members in units:
        rs = sorted((r for m in members for r in sessions[m] if _ts(r) is not None), key=_ts)
        cur = []
        for r in rs + [None]:
            if cur and (r is None or _ts(r) - _ts(cur[-1]) > gap):
                uas = sorted({_ua(x) for x in cur})
                reqset = sorted({(x.get("method", "GET"), _path(x)) for x in cur})
                fp = hashlib.sha256(json.dumps([uas, reqset]).encode()).hexdigest()[:12]
                bursts[fp].append({"start": _ts(cur[0]), "end": _ts(cur[-1]), "unit": unit,
                                   "clients": sorted({str(x.get("client")) for x in cur}),
                                   "requests": len(cur), "_ua": uas, "_n": len(reqset)})
                cur = []
            if r is not None:
                cur.append(r)
    found = []
    for fp, waves in sorted(bursts.items()):
        if len(waves) < 2:
            continue
        waves.sort(key=lambda w: w["start"])
        iv = [round(b["start"] - a["start"], 3) for a, b in zip(waves, waves[1:])]
        c = {"campaign": "C-" + fp, "user_agents": waves[0]["_ua"], "distinct_requests": waves[0]["_n"],
             "waves": [{k: v for k, v in w.items() if not k.startswith("_")} for w in waves],
             "intervals_s": iv, "client_ids_rotate": len({tuple(w["clients"]) for w in waves}) > 1}
        if len(iv) >= 2 and max(iv) <= 1.1 * min(iv):
            c["next_wave_estimate"] = waves[-1]["start"] + sum(iv) / len(iv)
        found.append(c)
    return found


# Common requests that carry little information about who sent them.
WEAK_LINK_GENERIC_PATHS = {"/", "/favicon.ico", "/robots.txt", "/index.html"}
# Commonly probed paths: the detector's own probe lists plus common metadata and config files.
# Sharing these says little about who sent the requests, so they are not linking evidence.
WEAK_LINK_COMMON_PATHS = MGMT | set(AI_CONFIG) | set(AI_INFERENCE) | set(COMPLETION_POST) | {
    "/mcp", "/sse", "/messages", "/register", "/token", "/authorize", "/jwks",
    "/openapi.json", "/swagger.json", "/api/config", "/api/v1/version", "/config.js", "/config.json",
    "/js/env.js", "/readme.md", "/config.php", "/config.xml",
}
WEAK_LINK_COMMON_PREFIXES = SENSITIVE + ("/.cursor/", "/.claude/", "/.well-known/")
WEAK_LINK_MIN_SHARED_RARE = 2
WEAK_LINK_MIN_JACCARD_RARE = 0.5
# Library and tool user agents shared by many unrelated clients.
WEAK_LINK_GENERIC_UA_PREFIXES = ("python-requests/", "python-urllib/", "python-httpx/", "python/", "curl/",
                                "go-http-client/", "wget/", "libwww-perl", "axios/", "node-fetch/", "okhttp/",
                                "java/", "apache-httpclient/", "undici", "aiohttp/")
WEAK_LINK_DISCLAIMER = ("Weak behavioral similarity between flagged waves. It does not establish the same "
                        "actor or operator, and it does not attribute the activity to an AI agent.")


def _weak_common(path):
    p = path.lower()
    if p in WEAK_LINK_GENERIC_PATHS or p in WEAK_LINK_COMMON_PATHS or p.startswith(DISCOVERY):
        return True
    if p.startswith(WEAK_LINK_COMMON_PREFIXES) or p.endswith(SENSITIVE_EXT):
        return True
    return _cred_file(p)


def _weak_rare(reqset):
    return {q for q in reqset if not _weak_common(q[1])}


def _weak_generic_ua(uas):
    return any(u.lower().startswith(WEAK_LINK_GENERIC_UA_PREFIXES) or "aiohttp/" in u.lower() for u in uas)


def weak_wave_links(sessions, out, gap=WAVE_GAP_S):
    """Weaker tier below campaigns. Uses the same flagged units and bursts as campaigns(). Links two
    bursts separated by more than `gap` seconds when their exact fingerprint (user-agent set plus
    request set) differs, but only on shared rare requests: paths that are not commonly probed
    (the detector's management, sensitive-file, credential, AI-config and AI-inference lists,
    OAuth discovery, common metadata and config files, /, favicon, robots and index).
    A link needs at least 2 shared rare requests and a rare-request Jaccard of at least 0.5.
    User agents are not linking evidence; a generic library user agent is reported as such.
    Waves that share only commonly probed paths are not linked, even with the same user agent.
    Pairs whose fingerprint already matches are left to campaigns(). A burst with no user-agent
    is not linked. Links are pairwise, reported with their evidence, and never change a verdict."""
    units = [(a["actor"], a["members"]) for a in out["actors"]]
    units += [(sid, [sid]) for sid, v in out["sessions"].items() if "actor" not in v and v["verdict"] != "CLEAN"]
    bursts = []
    for unit, members in units:
        rs = sorted((r for m in members for r in sessions[m] if _ts(r) is not None), key=_ts)
        cur = []
        for r in rs + [None]:
            if cur and (r is None or _ts(r) - _ts(cur[-1]) > gap):
                uas = sorted({_ua(x) for x in cur})
                reqset = sorted({(x.get("method", "GET"), _path(x)) for x in cur})
                bursts.append({"start": _ts(cur[0]), "end": _ts(cur[-1]), "unit": unit,
                               "clients": sorted({str(x.get("client")) for x in cur}),
                               "requests": len(cur), "_ua": uas, "_req": set(reqset)})
                cur = []
            if r is not None:
                cur.append(r)
    bursts.sort(key=lambda b: (b["start"], b["end"], b["unit"]))
    links = []
    for i, a in enumerate(bursts):
        for b in bursts[i + 1:]:
            if b["start"] - a["end"] <= gap:
                continue
            if not a["_ua"] or not b["_ua"] or "" in a["_ua"] or "" in b["_ua"]:
                continue
            ua_changed = a["_ua"] != b["_ua"]
            req_changed = a["_req"] != b["_req"]
            if not ua_changed and not req_changed:
                continue  # exact fingerprint: campaigns() already links these
            da, db = _weak_rare(a["_req"]), _weak_rare(b["_req"])
            shared = da & db
            union = da | db
            jacc = len(shared) / len(union) if union else 0.0
            if not req_changed:
                kind = "user_agent_changed_same_requests"
            elif not ua_changed:
                kind = "same_user_agent_requests_changed"
            else:
                kind = "user_agent_and_requests_changed"
            # Only shared rare requests count. Commonly probed paths and generic library
            # user agents are discounted, so a shared generic UA adds no evidence.
            ok = len(shared) >= WEAK_LINK_MIN_SHARED_RARE and jacc >= WEAK_LINK_MIN_JACCARD_RARE
            if not ok:
                continue
            wave = lambda w: {k: v for k, v in w.items() if not k.startswith("_")}
            lid = hashlib.sha256(json.dumps([[a["unit"], a["start"]], [b["unit"], b["start"]]]).encode()).hexdigest()[:12]
            links.append({"link": "W-" + lid, "tier": "weak", "kind": kind,
                          "waves": [wave(a), wave(b)],
                          "evidence": {"shared_rare_requests": len(shared),
                                       "union_rare_requests": len(union),
                                       "jaccard_rare": round(jacc, 4),
                                       "shared_requests": [f"{m} {p}" for m, p in sorted(shared)],
                                       "user_agents": [a["_ua"], b["_ua"]],
                                       "generic_user_agent": [_weak_generic_ua(a["_ua"]), _weak_generic_ua(b["_ua"])],
                                       "user_agent_changed": ua_changed,
                                       "request_set_changed": req_changed,
                                       "gap_s": round(b["start"] - a["end"], 3)},
                          "disclaimer": WEAK_LINK_DISCLAIMER})
    return links


def analyze(raw: bytes, allowed_origins=(), mcp_path="/mcp"):
    out = {"ruleset_version": RULESET_VERSION, "input_sha256": hashlib.sha256(raw).hexdigest(), "sessions": {}, "actors": [], "campaigns": []}
    sessions = defaultdict(list)
    for n, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            r = json.loads(line.decode("utf-8"))

            if not isinstance(r, dict):
                raise ValueError("record must be an object")

            if not isinstance(r.get("path"), str):
                raise ValueError("path must be a string")

            urlparse(r["path"])

            h = r.get("headers", {})
            if isinstance(h, str):
                h = json.loads(h)

            if not isinstance(h, dict):
                raise ValueError("headers must be an object")

            if any(not isinstance(v, str) for v in h.values()):
                raise ValueError("header values must be strings")

            if "method" in r and not isinstance(r["method"], str):
                raise ValueError("method must be a string")

            if r.get("body") is not None and not isinstance(r["body"], str):
                raise ValueError("body must be a string")

            r["headers"] = {k.lower(): v for k, v in h.items()}

        except (ValueError, TypeError, UnicodeError, RecursionError):
            out.update(
                verdict="INDETERMINATE",
                reason=f"line {n} is not a valid request record",
                coverage={"complete": False},
            )
            return out

        sessions[str(r.get("client", "session"))].append(r)
    ctx = {"allowed_origins": set(allowed_origins), "mcp_path": mcp_path}
    recs = [r for s in sessions.values() for r in s]
    absent = {}
    partial = {}
    availability = {}

    dimensions = [
        (
            "request_bodies",
            ["T01_PASSWORD_GRANT", "T02_BOGUS_GRANT_TYPE",
             "T03_CODE_WITHOUT_PKCE", "T07_UNAUTH_ENUMERATION"],
            lambda r: bool(r.get("body")),
        ),
        (
            "origin_header",
            ["T05_FOREIGN_ORIGIN"],
            lambda r: bool(r["headers"].get("origin")),
        ),
    ]

    for name, indicators, observed in dimensions:
        available = sum(1 for r in recs if observed(r))
        total = len(recs)

        status = (
            "UNAVAILABLE" if available == 0
            else "PARTIAL" if available < total
            else "COMPLETE"
        )

        detail = {
            "status": status,
            "available_records": available,
            "total_records": total,
        }
        availability[name] = detail

        if status == "UNAVAILABLE":
            absent[name] = {
                **detail,
                "indicators_not_evaluable": indicators,
            }
        elif status == "PARTIAL":
            partial[name] = {
                **detail,
                "indicators_with_limited_coverage": indicators,
            }

    out["coverage"] = {
        "complete": bool(recs) and not absent and not partial,
        "absent": absent,
        "partial": partial,
        "availability": availability,
        "basis": "observed field availability, not detection accuracy",
    }
    rank = {"CLEAN": 0, "PROBED": 1, "ATTACK_PATTERN_OBSERVED": 2}
    worst = "CLEAN"
    for sid in sorted(sessions):
        flags, score, hard = [], 0, False
        for fid, kind, pts, fn in INDICATORS:
            why = fn(sessions[sid], ctx)
            if why:
                flags.append({"id": fid, "kind": kind, "points": pts, "reason": why})
                score += pts; hard |= kind == "HARD"
        v = "ATTACK_PATTERN_OBSERVED" if hard else "PROBED" if score >= PROBE_THRESHOLD else "CLEAN"
        out["sessions"][sid] = {"requests": len(sessions[sid]), "score": score, "verdict": v, "flags": flags}
        worst = max(worst, v, key=rank.get)
    actors = correlate(sessions, ctx)
    for act in actors:
        for m in act["members"]:
            out["sessions"][m]["actor"] = act["actor"]
        worst = max(worst, act["verdict"], key=rank.get)
    out["actors"] = actors
    out["campaigns"] = campaigns(sessions, out)
    out["weak_wave_links"] = weak_wave_links(sessions, out)
    out["verdict"] = worst if sessions else "INDETERMINATE"
    return out


def main():
    import argparse, sys
    ap = argparse.ArgumentParser(prog="mcp-siu-traffic")
    ap.add_argument("log", help="JSON-lines request log")
    ap.add_argument("--allow-origin", action="append", default=[])
    ap.add_argument("--mcp-path", default="/mcp")
    ap.add_argument("--daily-summary", action="store_true")
    ap.add_argument("--behavioral-drift", action="store_true")
    ap.add_argument("--config-url-retrieval", action="store_true")
    ap.add_argument("--monitoring", help="Monitoring observations JSON")
    ap.add_argument("--qualify", action="store_true")
    a = ap.parse_args()
    if a.qualify and (a.daily_summary or a.behavioral_drift or a.config_url_retrieval or a.monitoring):
        ap.error("--qualify requires standard traffic analysis")
    if a.config_url_retrieval:
        if a.daily_summary or a.behavioral_drift or a.monitoring or a.allow_origin:
            ap.error("--config-url-retrieval cannot be combined with other analysis options")
        from mcp_siu.config_url import analyze_config_url_retrieval
        with open(a.log, "rb") as f:
            result = analyze_config_url_retrieval(f.read(), retrieval_paths=(a.mcp_path,))
        print(json.dumps(result, indent=2, sort_keys=True))
        if result["status"] != "ANALYZED":
            return 30
        return 10 if result["findings"] else 0
    if a.behavioral_drift:
        if a.daily_summary or a.monitoring or a.allow_origin or a.mcp_path != "/mcp":
            ap.error("--behavioral-drift cannot be combined with other analysis options")
        from mcp_siu.drift import summarize_drift
        with open(a.log, "rb") as f:
            result = summarize_drift(f.read())
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["status"] == "SUMMARIZED" else 30
    if a.monitoring and not a.daily_summary:
        ap.error("--monitoring requires --daily-summary")
    if a.daily_summary:
        from mcp_siu.behavior import summarize
        with open(a.log, "rb") as f:
            result = summarize(f.read())
        if a.monitoring:
            from mcp_siu.coverage import qualify_coverage
            from mcp_siu.behavior import seal
            from datetime import datetime
            try:
                with open(a.monitoring, "rb") as f:
                    raw = f.read()
                m = json.loads(raw)
                coverage = qualify_coverage(
                    datetime.fromisoformat(m["start"]),
                    datetime.fromisoformat(m["end"]),
                    [(datetime.fromisoformat(o["ts"]), o["status"])
                     for o in m["observations"]],
                    m.get("interval_minutes", 15),
                )
                from datetime import timedelta, timezone

                start = datetime.fromisoformat(m["start"]).astimezone(timezone.utc)
                end = datetime.fromisoformat(m["end"]).astimezone(timezone.utc)
                observations = [
                    (datetime.fromisoformat(o["ts"]), o["status"])
                    for o in m["observations"]
                ]
                interval = m.get("interval_minutes", 15)

                for day in result["days"]:
                    day_start = datetime.fromisoformat(
                        day["date_utc"]
                    ).replace(tzinfo=timezone.utc)
                    day_end = day_start + timedelta(days=1)

                    if (start <= day_start and end >= day_end
                            and (day_start - start) % timedelta(minutes=interval)
                            == timedelta(0)
                            and timedelta(days=1) % timedelta(minutes=interval)
                            == timedelta(0)):
                        day["monitoring"] = qualify_coverage(
                            day_start, day_end, observations, interval
                        )

                result["monitoring"] = coverage
                result["monitoring_input_sha256"] = hashlib.sha256(raw).hexdigest()
                result["schema"] = "behavior-v0.2"
                result = seal(result)
            except (OSError, ValueError, TypeError, KeyError,
                    AttributeError, OverflowError):
                ap.error("Invalid monitoring input")
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["status"] == "SUMMARIZED" else 30
    r = analyze(open(a.log, "rb").read(), a.allow_origin, a.mcp_path)
    if a.qualify:
        from mcp_siu.anomaly import qualify_assessment
        r["qualification"] = qualify_assessment(r)
    print(json.dumps(r, indent=2, sort_keys=True))
    return {"CLEAN": 0, "PROBED": 10, "ATTACK_PATTERN_OBSERVED": 20, "INDETERMINATE": 30}[r["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
