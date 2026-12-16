import base64
import copy
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_siu.pcpa_receipt import seal, verify, canonical

RAW = b'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Security-Auditing"/>
<EventID>4698</EventID>
<EventRecordID>100</EventRecordID>
<TimeCreated SystemTime="2026-12-16T12:30:00Z"/>
<Channel>Security</Channel>
<Computer>IIS-LAB</Computer>
</System>
<EventData>
<Data Name="TaskName">SyntheticTask</Data>
</EventData>
</Event>'''

ASSET = "IIS-LAB"
START = "2026-12-16T12:00:00Z"
END = "2026-12-16T13:00:00Z"


def fixture():
    key = Ed25519PrivateKey.generate()
    return key, seal(RAW, ASSET, START, END, key)


def test_signature_roundtrip():
    key, record = fixture()
    assert verify(record, RAW, key.public_key()) == "VERIFIED"
    assert record["analysis"]["persistence_verdict"] == "INDETERMINATE"


def test_wrong_key():
    _, record = fixture()
    other = Ed25519PrivateKey.generate()
    assert verify(record, RAW, other.public_key()) == "UNKNOWN_KEY"


def test_source_mismatch():
    key, record = fixture()
    assert verify(
        record, RAW + b"\n", key.public_key()
    ) == "SOURCE_MISMATCH"


@pytest.mark.parametrize("field,value", [
    ("indicator_count", 0),
    ("persistence_verdict", "NO_PERSISTENCE_OBSERVED"),
    ("coverage", "COMPLETE"),
    ("evidence_authenticity", "VERIFIED"),
])
def test_tampering(field, value):
    key, record = fixture()
    record["analysis"][field] = value

    assert verify(
        record, RAW, key.public_key()
    ) == "SIGNATURE_INVALID"


def test_resigned_false_analysis():
    key, record = fixture()
    record["analysis"]["indicator_count"] = 0

    body = {
        "schema": record["schema"],
        "analysis": record["analysis"],
    }

    record["signature"]["value"] = base64.b64encode(
        key.sign(canonical(body))
    ).decode("ascii")

    assert verify(
        record, RAW, key.public_key()
    ) == "ANALYSIS_MISMATCH"


def test_malformed_signature():
    key, record = fixture()
    record["signature"]["value"] = "invalid!"

    assert verify(
        record, RAW, key.public_key()
    ) == "INVALID_EVIDENCE"


def test_deterministic():
    key, record = fixture()
    assert record == seal(RAW, ASSET, START, END, key)


def test_installed_cli(tmp_path):
    key = Ed25519PrivateKey.generate()

    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"
    xml = tmp_path / "events.xml"
    receipt = tmp_path / "receipt.json"

    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))

    private.chmod(0o600)

    public.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))

    xml.write_bytes(RAW)

    executable = Path(sys.executable).parent / "mcp-siu-pcpa-events"

    command = [
        str(executable), "analyze", str(xml),
        "--asset", ASSET,
        "--start", START,
        "--end", END,
        "--sign-key", str(private),
        "--output", str(receipt),
    ]

    run = subprocess.run(
        command, capture_output=True, text=True, timeout=10
    )

    assert run.returncode == 20, run.stderr
    assert stat.S_IMODE(receipt.stat().st_mode) == 0o600

    original = receipt.read_bytes()

    verification = [
        str(executable), "verify", str(receipt),
        "--xml", str(xml),
        "--public-key", str(public),
    ]

    run = subprocess.run(
        verification, capture_output=True,
        text=True, timeout=10
    )

    assert run.returncode == 0
    assert json.loads(run.stdout)["verification"] == "VERIFIED"

    run = subprocess.run(
        command, capture_output=True, text=True, timeout=10
    )

    assert run.returncode == 30
    assert receipt.read_bytes() == original

    xml.write_bytes(RAW + b"\n")

    run = subprocess.run(
        verification, capture_output=True,
        text=True, timeout=10
    )

    assert run.returncode == 50
    assert json.loads(run.stdout)["verification"] == "SOURCE_MISMATCH"


def test_equivalent_utc_window_representations():
    key = Ed25519PrivateKey.generate()

    first = seal(RAW, ASSET, START, END, key)

    second = seal(
        RAW,
        ASSET,
        START.replace("Z", "+00:00"),
        END.replace("Z", "+00:00"),
        key,
    )

    assert first == second
    assert verify(first, RAW, key.public_key()) == "VERIFIED"
    assert verify(second, RAW, key.public_key()) == "VERIFIED"
