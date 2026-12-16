import hashlib

import pytest

from mcp_siu.pcpa import DOMAINS, SCHEMA
from mcp_siu.pcpa_evidence import qualify


def fixture(root):
    rows = []
    manifest = {}

    for domain in DOMAINS:
        ref = domain + ".txt"
        data = ("Synthetic evidence: " + domain).encode()
        (root / ref).write_bytes(data)
        manifest[ref] = hashlib.sha256(data).hexdigest()

        rows.append({
            "domain": domain,
            "status": "NOT_OBSERVED",
            "evidence_refs": [ref],
        })

    return {
        "schema": SCHEMA,
        "asset": "synthetic-iis-lab",
        "observations": rows,
    }, manifest


def test_hashes_are_not_proof_of_absence(tmp_path):
    record, manifest = fixture(tmp_path)
    result = qualify(record, manifest, tmp_path)

    assert result["verdict"] == "INDETERMINATE"
    assert result["evidence_integrity"] == "MATCHED_MANIFEST"
    assert result["evidence_authenticity"] == "NOT_VERIFIED"
    assert len(result["verified_evidence"]) == len(DOMAINS)


def test_modified_evidence(tmp_path):
    record, manifest = fixture(tmp_path)
    ref = record["observations"][0]["evidence_refs"][0]
    (tmp_path / ref).write_text("altered")

    result = qualify(record, manifest, tmp_path)

    assert result["verdict"] == "INDETERMINATE"
    assert result["unavailable_evidence"][ref] == "DIGEST_MISMATCH"


def test_missing_evidence(tmp_path):
    record, manifest = fixture(tmp_path)
    ref = record["observations"][0]["evidence_refs"][0]
    (tmp_path / ref).unlink()

    result = qualify(record, manifest, tmp_path)

    assert result["verdict"] == "INDETERMINATE"
    assert result["unavailable_evidence"][ref] == "UNAVAILABLE"


def test_missing_manifest_entry(tmp_path):
    record, manifest = fixture(tmp_path)
    ref = record["observations"][0]["evidence_refs"][0]
    del manifest[ref]

    result = qualify(record, manifest, tmp_path)

    assert result["verdict"] == "INDETERMINATE"
    assert DOMAINS[0] in result["unqualified_domains"]


def test_positive_assertion_preserved(tmp_path):
    record, manifest = fixture(tmp_path)
    record["observations"][0]["status"] = "OBSERVED"

    result = qualify(record, manifest, tmp_path)

    assert result["verdict"] == "INDETERMINATE"
    assert result["manifest_qualified_assertion"] == "PERSISTENCE_OBSERVED"
    assert result["observation_validity"] == "CALLER_ASSERTED"


def test_unsupported_positive(tmp_path):
    record, manifest = fixture(tmp_path)
    record["observations"][0]["status"] = "OBSERVED"
    ref = record["observations"][0]["evidence_refs"][0]
    del manifest[ref]

    result = qualify(record, manifest, tmp_path)

    assert result["verdict"] == "INDETERMINATE"


@pytest.mark.parametrize("ref", [
    "../outside.txt",
    "/etc/passwd",
])
def test_unsafe_paths(tmp_path, ref):
    record, manifest = fixture(tmp_path)
    manifest[ref] = "a" * 64

    with pytest.raises(ValueError):
        qualify(record, manifest, tmp_path)


def test_invalid_digest(tmp_path):
    record, manifest = fixture(tmp_path)
    manifest[next(iter(manifest))] = "invalid"

    with pytest.raises(ValueError):
        qualify(record, manifest, tmp_path)


def test_empty_manifest(tmp_path):
    record, _ = fixture(tmp_path)
    result = qualify(record, {}, tmp_path)

    assert result["verdict"] == "INDETERMINATE"
    assert not result["verified_evidence"]


def test_symlink_escape(tmp_path):
    root = tmp_path / "evidence"
    root.mkdir()

    record, manifest = fixture(root)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside")

    (root / "escape.txt").symlink_to(outside)
    manifest["escape.txt"] = hashlib.sha256(
        outside.read_bytes()
    ).hexdigest()

    with pytest.raises(ValueError):
        qualify(record, manifest, root)
