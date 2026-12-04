"""mcp-siu ingest: convert web-server logs into the request records mcp-siu-traffic reads.

Formats:
  nginx       nginx/Apache "combined" access log (also matches Apache's default combined format)
  cloudflare  Cloudflare Logpush HTTP-requests dataset, JSON lines

Output: one JSON object per request: {"ts","client","method","path","headers","body"}.

Privacy: raw client IPs are never written. client = first 16 hex chars of
HMAC-SHA256(salt, ip). --salt is required; plain SHA-256(ip) needs an explicit --unsalted,
because an unsalted hash of an IPv4 address can be brute-forced. With --per-day the day is mixed in, so
the same IP gets a new client id each UTC day.

Limits (stated, not hidden): access logs carry no request bodies and usually no Origin
header, so body-based indicators (T01 password grant, T02, T03, T07) and T05 cannot fire
on nginx input. Cloudflare input includes Origin only when the Logpush job exports
request headers.
"""
import argparse, hashlib, hmac, json, re, sys
from datetime import datetime, timezone

COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) \S+(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?')


def _client(ip, ts, salt, per_day):
    key = (ts[:10] + "|" if per_day else "") + ip
    if salt:
        return hmac.new(salt.encode(), key.encode(), hashlib.sha256).hexdigest()[:16]
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def parse_nginx(line):
    m = COMBINED.match(line)
    if not m:
        return None
    ts = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    h = {}
    if m["ua"] not in (None, "-"):
        h["user-agent"] = m["ua"]
    if m["referer"] not in (None, "-"):
        h["referer"] = m["referer"]
    return m["ip"], {"ts": ts, "method": m["method"], "path": m["path"], "headers": h, "body": "", "status": int(m["status"])}


def parse_cloudflare(line):
    d = json.loads(line)
    ip, method, uri = d.get("ClientIP"), d.get("ClientRequestMethod"), d.get("ClientRequestURI") or d.get("ClientRequestPath")
    if not (ip and method and uri):
        return None
    t = d.get("EdgeStartTimestamp")
    if isinstance(t, (int, float)):
        t = datetime.fromtimestamp(t / (1e9 if t > 1e12 else 1), timezone.utc).isoformat().replace("+00:00", "Z")
    h = {k.lower(): str(v) for k, v in (d.get("RequestHeaders") or {}).items()}
    if d.get("ClientRequestUserAgent"):
        h["user-agent"] = d["ClientRequestUserAgent"]
    if d.get("ClientRequestReferer"):
        h["referer"] = d["ClientRequestReferer"]
    rec = {"ts": t or "", "method": method, "path": uri, "headers": h, "body": "", "status": d.get("EdgeResponseStatus")}
    if d.get("ClientCountry"):
        rec["country"] = d["ClientCountry"].upper()
    return ip, rec


PARSERS = {"nginx": parse_nginx, "cloudflare": parse_cloudflare}


def _sanitize_record(rec):
    """Minimize sensitive values while preserving detection metadata."""
    from urllib.parse import urlsplit

    headers = {}
    for key, value in (rec.get("headers") or {}).items():
        name = key.lower()
        if name == "authorization":
            if value:
                headers[name] = "[REDACTED]"
        elif name == "user-agent" and isinstance(value, str):
            headers[name] = value
        elif name == "origin" and isinstance(value, str):
            try:
                origin = urlsplit(value)
                if value == "null":
                    headers[name] = value
                elif (
                    origin.scheme in ("http", "https")
                    and origin.hostname
                    and origin.username is None
                    and origin.password is None
                    and not origin.path
                    and not origin.query
                    and not origin.fragment
                ):
                    headers[name] = value
                else:
                    headers[name] = "[INVALID_ORIGIN]"
            except ValueError:
                headers[name] = "[INVALID_ORIGIN]"

    rec["headers"] = headers

    path = rec.get("path")
    if isinstance(path, str):
        path = path.split("#", 1)[0]
        if "?" in path:
            path = path.split("?", 1)[0] + "?[REDACTED]"
        rec["path"] = path

    return rec


def convert(lines, fmt, salt=None, per_day=False):
    """Yield request records; return (records, skipped_line_numbers). Deterministic for fixed salt."""
    parse, out, skipped = PARSERS[fmt], [], []
    for n, line in enumerate(lines, 1):
        line = line.rstrip("\n")
        if not line.strip():
            continue
        try:
            r = parse(line)
        except (ValueError, json.JSONDecodeError):
            r = None
        if not r:
            skipped.append(n)
            continue
        ip, rec = r
        rec["client"] = _client(ip, rec["ts"], salt, per_day)
        out.append(_sanitize_record(rec))
    return out, skipped


def _read_salt_file(path):
    """Read a private salt file without following symbolic links."""
    import os
    import stat

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("salt file must be a regular file")
        if info.st_uid != os.getuid():
            raise ValueError("salt file must be owned by the current user")
        if info.st_mode & 0o077:
            raise ValueError("salt file permissions must be private")

        raw = bytearray()
        while len(raw) < 4097:
            chunk = os.read(fd, 4097 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)

        if len(raw) > 4096:
            raise ValueError("salt file exceeds maximum size")

        salt = raw.decode("utf-8").rstrip("\r\n")
        if not salt.strip():
            raise ValueError("salt file must not be empty")
        return salt
    finally:
        os.close(fd)



def main():
    ap = argparse.ArgumentParser(prog="mcp-siu-ingest", description="Convert web-server logs to mcp-siu-traffic input (no raw IPs).")
    ap.add_argument("log", help="log file, or - for stdin")
    ap.add_argument("--format", required=True, choices=sorted(PARSERS))
    secrets = ap.add_mutually_exclusive_group()
    secrets.add_argument("--salt", help="legacy command-line secret; prefer --salt-file")
    secrets.add_argument("--salt-file", help="private file containing the HMAC secret")
    ap.add_argument("--unsalted", action="store_true", help="allow plain SHA-256(ip) ids (reversible; not for sharing)")
    ap.add_argument("--per-day", action="store_true", help="rotate client ids per UTC day")
    a = ap.parse_args()
    if a.unsalted and (a.salt is not None or a.salt_file is not None):
        ap.error("--unsalted cannot be combined with a salt")
    if a.salt_file is not None:
        try:
            a.salt = _read_salt_file(a.salt_file)
        except (OSError, ValueError) as exc:
            ap.error(f"cannot read salt file: {exc}")
    elif a.salt:
        print("mcp-siu-ingest: prefer --salt-file; command-line secrets may be exposed", file=sys.stderr)
    if not a.salt and not a.unsalted:
        ap.error("--salt is required (or pass --unsalted to accept reversible SHA-256 client ids)")
    if not a.salt:
        print("mcp-siu-ingest: no --salt; client ids are unsalted SHA-256 of the IP and can be reversed by brute force", file=sys.stderr)
    src = sys.stdin if a.log == "-" else open(a.log, encoding="utf-8", errors="replace")
    recs, skipped = convert(src, a.format, a.salt, a.per_day)
    for r in recs:
        print(json.dumps(r, sort_keys=True))
    print(f"mcp-siu-ingest: {len(recs)} records, {len(skipped)} lines skipped"
          + (f" (first: {skipped[:5]})" if skipped else ""), file=sys.stderr)
    return 0 if recs else 30


if __name__ == "__main__":
    raise SystemExit(main())
