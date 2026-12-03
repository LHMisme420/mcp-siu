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
from collections import defaultdict
from urllib.parse import parse_qs, urlparse

RULESET_VERSION = "traffic-0.5.0"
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
]


def analyze(raw: bytes, allowed_origins=(), mcp_path="/mcp"):
    out = {"ruleset_version": RULESET_VERSION, "input_sha256": hashlib.sha256(raw).hexdigest(), "sessions": {}}
    sessions = defaultdict(list)
    for n, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            r = json.loads(line); assert isinstance(r, dict) and "path" in r
        except Exception:
            out.update(verdict="INDETERMINATE", reason=f"line {n} is not a request record")
            return out
        r.setdefault("headers", {})
        sessions[str(r.get("client", "session"))].append(r)
    ctx = {"allowed_origins": set(allowed_origins), "mcp_path": mcp_path}
    recs = [r for s in sessions.values() for r in s]
    missing = []
    if recs and not any(r.get("body") for r in recs):
        missing.append(("request_bodies", ["T01_PASSWORD_GRANT", "T02_BOGUS_GRANT_TYPE", "T03_CODE_WITHOUT_PKCE", "T07_UNAUTH_ENUMERATION"]))
    if recs and not any("origin" in {k.lower() for k in r["headers"]} for r in recs):
        missing.append(("origin_header", ["T05_FOREIGN_ORIGIN"]))
    out["coverage"] = {"complete": not missing,
                       "absent": {name: {"indicators_not_evaluable": ids} for name, ids in missing}}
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
    out["verdict"] = worst if sessions else "INDETERMINATE"
    return out


def main():
    import argparse, sys
    ap = argparse.ArgumentParser(prog="mcp-siu-traffic")
    ap.add_argument("log", help="JSON-lines request log")
    ap.add_argument("--allow-origin", action="append", default=[])
    ap.add_argument("--mcp-path", default="/mcp")
    a = ap.parse_args()
    r = analyze(open(a.log, "rb").read(), a.allow_origin, a.mcp_path)
    print(json.dumps(r, indent=2, sort_keys=True))
    return {"CLEAN": 0, "PROBED": 10, "ATTACK_PATTERN_OBSERVED": 20, "INDETERMINATE": 30}[r["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
