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
            "j": "decoy-cursorrules", "k": "decoy-mcp-json"}
TOKEN_RE = re.compile(r"^([a-k])([0-9a-z]{6,7})([0-9a-f]{8})\.([A-Za-z0-9_-]{86})$")


def _b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def message(surface, ts36, client8):
    return DOMAIN + f"{surface}|{ts36}|{client8}".encode()


def load_public_key(text):
    """A raw 32-byte key as base64url, or JSON {"alg":"ed25519","public_key":...}."""
    text = text.strip()
    if text.startswith("{"):
        d = json.loads(text)
        assert d.get("alg") == "ed25519", "public key alg must be ed25519"
        text = d["public_key"]
    raw = _b64(text)
    assert len(raw) == 32, "Ed25519 public key must be 32 bytes"
    return Ed25519PublicKey.from_public_bytes(raw)


def verify(token, public_key, returned_at=None):
    """Deterministic verdict for one token. returned_at: ISO time the token came back."""
    m = TOKEN_RE.match(token or "")
    if not m:
        return {"verdict": "MALFORMED", "token": token}
    s, ts36, c8, sig = m.groups()
    out = {"surface": SURFACES[s], "issued_client": c8,
           "issued_at": datetime.fromtimestamp(int(ts36, 36), timezone.utc).isoformat(), "token": token}
    try:
        public_key.verify(_b64(sig), message(s, ts36, c8))
    except (InvalidSignature, ValueError):
        out["verdict"] = "INVALID_SIGNATURE"
        return out
    out["verdict"] = "VALID"
    if returned_at:
        back = datetime.fromisoformat(returned_at.replace("Z", "+00:00"))
        out["returned_at"] = back.isoformat()
        out["delay_s"] = int(back.timestamp()) - int(ts36, 36)
        if out["delay_s"] < 0:
            out["verdict"] = "VALID_BUT_RETURNED_BEFORE_ISSUE"
    return out


def main():
    import argparse
    ap = argparse.ArgumentParser(prog="mcp-siu-canary", description="Verify an MCP canary token against a public key.")
    ap.add_argument("token")
    ap.add_argument("--pub", required=True, help="file with the honeypot's Ed25519 public key")
    ap.add_argument("--returned-at", help="ISO-8601 time the token came back (computes delay)")
    a = ap.parse_args()
    r = verify(a.token, load_public_key(open(a.pub).read()), a.returned_at)
    print(json.dumps(r, indent=2, sort_keys=True))
    return 0 if r["verdict"] == "VALID" else 20


if __name__ == "__main__":
    raise SystemExit(main())
