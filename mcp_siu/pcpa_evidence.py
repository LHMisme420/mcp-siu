"""PCPA evidence integrity and coverage qualification."""

import hashlib
import re
from pathlib import Path

from mcp_siu.pcpa import assess

MAX_EVIDENCE_BYTES = 32 * 1024 * 1024

DIGEST = re.compile(r"^[a-f0-9]{64}$")


def evidence_digest(path):
    digest = hashlib.sha256()
    total = 0

    with Path(path).open("rb") as stream:
        while chunk := stream.read(65536):
            total += len(chunk)
            if total > MAX_EVIDENCE_BYTES:
                raise ValueError("Evidence exceeds size limit")
            digest.update(chunk)

    if total == 0:
        raise ValueError("Empty evidence")

    return digest.hexdigest()


def qualify(record, manifest, evidence_root):
    assessment = assess(record)

    if not isinstance(manifest, dict):
        raise ValueError("Invalid manifest")

    root = Path(evidence_root).resolve(strict=True)

    if not root.is_dir():
        raise ValueError("Invalid evidence root")

    verified = {}
    unavailable = {}

    for ref, expected in manifest.items():
        if not isinstance(ref, str) or not ref:
            raise ValueError("Invalid evidence reference")

        if not isinstance(expected, str) or not DIGEST.fullmatch(expected):
            raise ValueError("Invalid evidence digest")

        relative = Path(ref)

        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Unsafe evidence path")

        path = root / relative

        try:
            resolved = path.resolve(strict=True)

            if not resolved.is_relative_to(root):
                raise ValueError("Evidence outside root")

            if not resolved.is_file():
                unavailable[ref] = "NOT_REGULAR_FILE"
                continue

            actual = evidence_digest(resolved)

        except OSError:
            unavailable[ref] = "UNAVAILABLE"
            continue

        if actual != expected:
            unavailable[ref] = "DIGEST_MISMATCH"
        else:
            verified[ref] = actual

    qualified_rows = []
    unqualified = []

    for row in record["observations"]:
        refs = row["evidence_refs"]
        qualified = dict(row)

        if row["status"] in {"OBSERVED", "NOT_OBSERVED"}:
            if not all(ref in verified for ref in refs):
                qualified["status"] = "INCONCLUSIVE"
                unqualified.append(row["domain"])

        qualified_rows.append(qualified)

    result = assess({
        **record,
        "observations": qualified_rows,
    })

    result["submitted_verdict"] = assessment["verdict"]
    result["verified_evidence"] = verified
    result["unavailable_evidence"] = unavailable
    result["unqualified_domains"] = unqualified
    result["evidence_integrity"] = (
        "MISMATCH"
        if "DIGEST_MISMATCH" in unavailable.values()
        else "INCOMPLETE"
        if unavailable or unqualified
        else "MATCHED_MANIFEST"
        if verified
        else "NOT_ESTABLISHED"
    )

    result["evidence_authenticity"] = "NOT_VERIFIED"
    result["observation_validity"] = "CALLER_ASSERTED"

    if result["verdict"] in {
        "NO_PERSISTENCE_OBSERVED",
        "PERSISTENCE_OBSERVED",
    }:
        result["manifest_qualified_assertion"] = result["verdict"]
        result["verdict"] = "INDETERMINATE"
        result["limitation"] = (
            "Matching evidence hashes do not establish "
            "observation validity"
        )

    return result
