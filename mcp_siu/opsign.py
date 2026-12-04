"""mcp-siu opsign: operator signatures over any mcp-siu record (certificate, case file, manifest).

A certificate or case file already self-hashes (`*_sha256`), which detects tampering but does not say
WHO produced it. An operator signature closes that: the operator signs the record's canonical JSON with
an Ed25519 key, and anyone holding the operator's published public key can confirm the record came from
that operator and has not changed since.

  mcp-siu-opsign keygen --out operator           # -> operator.key (private), operator.pub.json (publish this)
  mcp-siu-opsign sign cert.json --key operator.key --key-id vata-operator-1 > cert.signed.json
  mcp-siu-opsign verify cert.signed.json --pub operator.pub.json

The signature covers canon(record without its "operator_signature" field), so it also commits to the
record's own `*_sha256`. Signing is detached from content: the private key never appears in the record.
"""
import base64, json
from .certify import canon, sha

ALG = "ed25519"


def _b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _unsigned(record):
    return {k: v for k, v in record.items() if k != "operator_signature"}


def gen_keypair():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    sk = Ed25519PrivateKey.generate()
    priv = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                            serialization.NoEncryption())
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return _b64e(priv), _b64e(pub)


def _load_private(b64):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(_b64d(b64.strip()))


def sign_record(record, private_key_b64, key_id):
    """Return record with an operator_signature block over canon(record without that block)."""
    sk = _load_private(private_key_b64)
    body = canon(_unsigned(record))
    from cryptography.hazmat.primitives import serialization
    pub = _b64e(sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    out = dict(record)
    out["operator_signature"] = {
        "alg": ALG, "key_id": key_id, "public_key": pub,
        "sig": _b64e(sk.sign(body)), "signed_sha256": sha(body),
    }
    return out


def verify_record(record, trusted_keys):
    """trusted_keys: {key_id: public_key_b64}. -> (ok: bool, key_id, reason)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    sg = record.get("operator_signature")
    if not sg:
        return False, None, "record is not signed (no operator_signature)"
    kid = sg.get("key_id")
    trusted = trusted_keys.get(kid)
    if not trusted:
        return False, kid, f"key_id {kid!r} is not in the trusted key set"
    if sg.get("public_key") != trusted:
        return False, kid, "inline public_key does not match the trusted key for this key_id"
    body = canon(_unsigned(record))
    if sg.get("alg") != ALG:
        return False, kid, "missing or unsupported signature algorithm"
    if sg.get("signed_sha256") != sha(body):
        return False, kid, "signature does not verify: signed_sha256 does not match canonical record content"
    try:
        Ed25519PublicKey.from_public_bytes(_b64d(trusted)).verify(_b64d(sg["sig"]), body)
    except Exception:
        return False, kid, "signature does not verify (record altered or wrong key)"
    return True, kid, "ok"


def main():
    import argparse, sys
    ap = argparse.ArgumentParser(prog="mcp-siu-opsign", description="Operator Ed25519 signatures over mcp-siu records.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("keygen", help="generate an operator keypair")
    g.add_argument("--out", default="operator", help="basename: writes <out>.key (private) and <out>.pub.json (public)")
    g.add_argument("--key-id", default="operator-1")
    s = sub.add_parser("sign", help="attach an operator signature to a record")
    s.add_argument("record"); s.add_argument("--key", required=True); s.add_argument("--key-id", required=True)
    v = sub.add_parser("verify", help="verify a record's operator signature")
    v.add_argument("record"); v.add_argument("--pub", required=True, help="<name>.pub.json, or any {key_id, public_key} JSON")
    a = ap.parse_args()

    if a.cmd == "keygen":
        import os
        priv, pub = gen_keypair()
        private_path = a.out + ".key"
        public_path = a.out + ".pub.json"
        created = []

        def write_exclusive(path, content, mode):
            fd = os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                mode,
            )
            created.append(path)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())

        try:
            write_exclusive(private_path, priv + "\n", 0o600)
            write_exclusive(
                public_path,
                json.dumps({
                    "key_id": a.key_id,
                    "alg": ALG,
                    "public_key": pub,
                }, indent=2) + "\n",
                0o644,
            )
        except OSError as exc:
            for path in reversed(created):
                try:
                    os.unlink(path)
                except OSError as cleanup_error:
                    print(f"keygen cleanup failed: {cleanup_error}", file=sys.stderr)
            print(f"keygen refused: {exc}", file=sys.stderr)
            return 20
        print(f"wrote {a.out}.key (private, keep secret) and {a.out}.pub.json (publish); key_id={a.key_id}")
        return 0
    if a.cmd == "sign":
        rec = json.load(open(a.record))
        print(json.dumps(sign_record(rec, open(a.key).read(), a.key_id), indent=2, sort_keys=True, ensure_ascii=False))
        return 0
    if a.cmd == "verify":
        rec = json.load(open(a.record))
        pub = json.load(open(a.pub))
        keys = pub if "public_key" not in pub else {pub["key_id"]: pub["public_key"]}
        ok, kid, why = verify_record(rec, keys)
        print(f"{'VALID' if ok else 'INVALID'} signature (key_id={kid}): {why}", file=sys.stderr)
        return 0 if ok else 20


if __name__ == "__main__":
    raise SystemExit(main())
