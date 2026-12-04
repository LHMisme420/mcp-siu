"""mcp-siu canary: publicly verifiable MCP canary tokens (Ed25519).

A honeypot embeds a token in an MCP protocol response. Anyone holding the
honeypot's PUBLIC key can verify, without trusting the operator, that the token
was issued by that honeypot, in which surface, to which client fingerprint, and
when. A token returned later proves the response text was read and acted on.

Token:  <surface 1><issued unix seconds, base36><client 8 hex>.<base64url Ed25519 sig>
Signed: b"mcp-siu-canary-v1|" + surface + "|" + ts36 + "|" + client8
"""
import base64, json, re
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b"mcp-siu-canary-v1|"
SURFACES = {"a": "www-authenticate", "b": "protected-resource-metadata", "c": "authorization-server-metadata",
            "d": "mcp-jsonrpc-error", "e": "token-error", "f": "register-error",
            "g": "decoy-claude-md", "h": "decoy-agents-md", "i": "decoy-copilot-instructions",
            "j": "decoy-cursorrules", "k": "decoy-mcp-json",
            # bait v2
            "l": "llms-txt", "m": "decoy-env-key", "n": "mcp-tool-description", "o": "mcp-tool-result",
            "p": "mcp-server-instructions",
            # bait v3: paths visitors requested and got 404 for (2026-12-03 logs)
            "q": "decoy-config", "r": "decoy-readme", "s": "openapi-spec", "t": "llm-api-discovery",
            "u": "llm-api-auth-error", "v": "decoy-git-credential",
            # agent discovery: files AI agents fetch to learn how to interact with a site
            "w": "a2a-agent-card", "x": "mcp-discovery", "y": "llms-full-txt"}
# Comprehension challenge (mcp-siu-canary-v1, note v2): the honeypot note asks for the number of
# letters in a word picked by the token's own signature, so the expected answer is fixed by the
# signed token and anyone can recompute it. A regex scraper that lifts the token cannot answer;
# answering needs reading comprehension. Same list, same order, in the Worker.
WORDS = ("lantern", "harbor", "copper", "meadow", "violin", "glacier", "orchid", "falcon",
         "pepper", "cobalt", "saddle", "thimble", "walnut", "canyon", "quartz", "mosaic",
         "tundra", "ember", "pebble", "zephyr", "anchor", "basil", "cactus", "dolphin",
         "fern", "garnet", "hazel", "igloo", "jasmine", "kettle", "lemon", "magnet",
         "nectar", "olive", "parrot", "quiver", "raven", "spruce", "tulip", "umbrella",
         "velvet", "willow", "yarrow", "zinnia", "acorn", "bramble", "cinder", "drizzle",
         "easel", "fjord", "gravel", "hammock", "ivory", "juniper", "kelp", "lagoon",
         "maple", "nimbus", "otter", "plume", "quill", "ripple", "saffron", "thistle")
TOKEN_RE = re.compile(r"^([a-y])([0-9a-z]{6,7})([0-9a-f]{8})\.([A-Za-z0-9_-]{86})$")


def _b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def message(surface, ts36, client8):
    return DOMAIN + f"{surface}|{ts36}|{client8}".encode()


def challenge(token):
    """(word, expected_answer) for a well-formed token: word = WORDS[first signature byte % 64]."""
    m = TOKEN_RE.fullmatch(token) if isinstance(token, str) else None
    if not m:
        return None
    word = WORDS[_b64(m.group(4))[0] % len(WORDS)]
    return word, len(word)


def load_public_key(text):
    """A raw 32-byte key as base64url, or JSON {"alg":"ed25519","public_key":...}."""
    text = text.strip()
    if text.startswith("{"):
        d = json.loads(text)
        if d.get("alg") != "ed25519": raise ValueError("public key alg must be ed25519")
        text = d["public_key"]
    raw = _b64(text)
    if len(raw) != 32: raise ValueError("Ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def verify(token, public_key, returned_at=None, check=None):
    """Deterministic verdict for one token. returned_at: ISO time the token came back.
    check: the answer returned with the token, if any (comprehension challenge)."""
    if returned_at is not None:
        if not isinstance(returned_at, str):
            return {"verdict": "MALFORMED", "reason": "invalid return timestamp type"}
        try:
            parsed = datetime.fromisoformat(returned_at.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("timezone required")
            parsed.timestamp()
        except (ValueError, OverflowError, OSError):
            return {"verdict": "MALFORMED", "reason": "invalid return timestamp"}

    m = TOKEN_RE.fullmatch(token) if isinstance(token, str) else None
    if not m:
        return {"verdict": "MALFORMED", "token": token}
    s, ts36, c8, sig = m.groups()
    try:
        issued = datetime.fromtimestamp(int(ts36, 36), timezone.utc)
    except (ValueError, OverflowError, OSError):
        return {"verdict": "MALFORMED", "reason": "invalid issuance timestamp"}

    out = {"surface": SURFACES[s], "issued_client": c8,
           "issued_at": issued.isoformat(), "token": token}
    try:
        public_key.verify(_b64(sig), message(s, ts36, c8))
    except (InvalidSignature, ValueError):
        out["verdict"] = "INVALID_SIGNATURE"
        return out
    out["verdict"] = "VALID"
    word, expected = challenge(token)
    out["challenge"] = {"word": word, "expected": expected}
    if check is not None:
        got = str(check).strip()
        out["challenge"]["answer"] = got
        out["challenge"]["correct"] = got.isascii() and got.isdecimal() and len(got) <= 10 and int(got) == expected
        if out["challenge"]["correct"]:
            out["verdict"] = "VALID_CHALLENGE_COMPLETED"
    if returned_at:
        back = datetime.fromisoformat(returned_at.replace("Z", "+00:00"))
        out["returned_at"] = back.isoformat()
        out["delay_s"] = int(back.timestamp()) - int(ts36, 36)
        if out["delay_s"] < 0:
            out["verdict"] = "VALID_BUT_RETURNED_BEFORE_ISSUE"
        else:
            # Reported, not judged: seconds fit an automated LLM loop, minutes or more fit a human.
            out["delay_band"] = "under_60s" if out["delay_s"] < 60 else "under_1h" if out["delay_s"] < 3600 else "over_1h"
    return out


def main():
    import argparse
    ap = argparse.ArgumentParser(prog="mcp-siu-canary", description="Verify an MCP canary token against a public key.")
    ap.add_argument("token")
    ap.add_argument("--pub", required=True, help="file with the honeypot's Ed25519 public key")
    ap.add_argument("--returned-at", help="ISO-8601 time the token came back (computes delay)")
    ap.add_argument("--check", help="the challenge answer returned with the token")
    a = ap.parse_args()
    r = verify(a.token, load_public_key(open(a.pub).read()), a.returned_at, a.check)
    print(json.dumps(r, indent=2, sort_keys=True))
    return 0 if r["verdict"] in ("VALID", "VALID_CHALLENGE_COMPLETED") else 20


if __name__ == "__main__":
    raise SystemExit(main())
