"""Read-only PCPA Windows evidence CLI."""

import argparse
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from mcp_siu.pcpa import unique_keys, reject_constant
from mcp_siu.pcpa_xml import analyze_xml, MAX_BYTES
from mcp_siu.pcpa_receipt import seal, verify


def read_limited(path, limit):
    with Path(path).open("rb") as stream:
        raw = stream.read(limit + 1)

    if not raw or len(raw) > limit:
        raise ValueError("Invalid input size")

    return raw


def write_exclusive(path, result):
    raw = json.dumps(
        result, indent=2, sort_keys=True, allow_nan=False
    ).encode("utf-8")

    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )

    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        os.unlink(path)
        raise


def main():
    parser = argparse.ArgumentParser(
        description="VATA Windows persistence evidence analysis"
    )

    commands = parser.add_subparsers(
        dest="command", required=True
    )

    analyze = commands.add_parser("analyze")
    analyze.add_argument("xml", type=Path)
    analyze.add_argument("--asset", required=True)
    analyze.add_argument("--start", required=True)
    analyze.add_argument("--end", required=True)
    analyze.add_argument("--sign-key", type=Path)
    analyze.add_argument("--output", type=Path, required=True)

    check = commands.add_parser("verify")
    check.add_argument("receipt", type=Path)
    check.add_argument("--xml", type=Path, required=True)
    check.add_argument("--public-key", type=Path, required=True)

    args = parser.parse_args()

    try:
        raw = read_limited(args.xml, MAX_BYTES)

        if args.command == "verify":
            envelope = json.loads(
                read_limited(args.receipt, MAX_BYTES),
                object_pairs_hook=unique_keys,
                parse_constant=reject_constant,
            )

            key = serialization.load_pem_public_key(
                read_limited(args.public_key, 65536)
            )

            status = verify(envelope, raw, key)

            print(json.dumps({
                "verification": status,
                "source_authenticity": "NOT_VERIFIED",
                "containment": "NOT_ESTABLISHED",
            }))

            return 0 if status == "VERIFIED" else 50

        if args.sign_key:
            key = serialization.load_pem_private_key(
                read_limited(args.sign_key, 65536),
                password=None,
            )

            result = seal(
                raw, args.asset, args.start, args.end, key
            )

            analysis = result["analysis"]

        else:
            result = analyze_xml(
                raw, args.asset, args.start, args.end
            )

            analysis = result

        write_exclusive(args.output, result)

        print(json.dumps({
            "investigation_status": analysis[
                "investigation_status"
            ],
            "persistence_verdict": analysis[
                "persistence_verdict"
            ],
            "indicator_count": analysis["indicator_count"],
            "output": str(args.output),
        }))

        return 20

    except (
        OSError, ValueError, TypeError,
        UnicodeError, OverflowError, RecursionError
    ) as exc:
        print(json.dumps({
            "verdict": "INVALID_EVIDENCE",
            "error_type": type(exc).__name__,
        }))

        return 30


if __name__ == "__main__":
    raise SystemExit(main())
