import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_authscan.pcaa_lifecycle_signing import (
    seal as seal_authority,
)
from mcp_siu.pcpa_receipt import seal as seal_persistence
from mcp_siu.pcpa_binding import (
    seal as seal_binding,
    verify as verify_binding,
    assess_bound_artifacts,
)
from mcp_siu.pcpa_windows import timestamp

import json
import threading
from datetime import timedelta
from http.server import ThreadingHTTPServer

from mcp_authscan.pcaa_lifecycle import collect
from test_pcpa_paired_lab import LaboratoryHandler, TOKEN, CONTROL
from test_pcpa_receipt import RAW, ASSET
import pytest
import xml.etree.ElementTree as ET


@pytest.mark.parametrize("mode", [
    "enforced",
    "fresh_residual",
    "fresh_refused",
    "reuse",
    "control_failure",
])
def test_live_bound_artifacts(mode):
    import inspect

    # Reuse the qualified live laboratory fixture rather
    # than reconstructing its transport behavior.
    from test_pcpa_paired_lab import LaboratoryHandler

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), LaboratoryHandler
    )

    try:
        # Use the existing laboratory's initialization
        # contract as established by its test module.
        server.mode = mode
        server.remediated = False
        server.events = []
        server.sessions = {}
        server.original_target = None

        thread = threading.Thread(
            target=server.serve_forever, daemon=True
        )
        thread.start()

        endpoint = (
            f"http://127.0.0.1:{server.server_port}/mcp"
        )

        def remediate():
            server.remediated = True
            return True

        record = collect(
            endpoint, TOKEN, CONTROL, remediate
        )
    finally:
        server.shutdown()
        server.server_close()

    observed = [
        timestamp(r["observed_at"])
        for r in record["receipts"]
    ]

    start = min(observed) - timedelta(seconds=1)
    end = max(observed) + timedelta(seconds=1)

    root = ET.fromstring(RAW)

    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] == "TimeCreated":
            element.set(
                "SystemTime",
                min(observed).isoformat()
            )

    raw = ET.tostring(root, encoding="utf-8")

    ak = Ed25519PrivateKey.generate()
    pk = Ed25519PrivateKey.generate()
    bk = Ed25519PrivateKey.generate()

    authority = seal_authority(record, ak)

    persistence = seal_persistence(
        raw, ASSET, start.isoformat(),
        end.isoformat(), pk
    )

    binding = seal_binding(
        str(uuid.uuid4()), ASSET,
        start.isoformat(), end.isoformat(),
        authority, persistence, bk
    )

    result = assess_bound_artifacts(
        authority, ak.public_key(),
        persistence, raw, pk.public_key(),
        binding, bk.public_key(),
    )

    assert result["authority_verification"] == "VERIFIED"
    assert result["persistence_verification"] == "VERIFIED"
    assert result["binding_verification"] == "VERIFIED_DECLARATION"
    assert result["artifact_binding"] == "SIGNED_OPERATOR_DECLARATION"
    assert result["closure_authorized"] is False
    assert result["containment"] == "NOT_ESTABLISHED"

    assert verify_binding(
        binding, authority, persistence, bk.public_key()
    ) == "VERIFIED_DECLARATION"

    replacement = seal_authority(
        record, Ed25519PrivateKey.generate()
    )

    assert verify_binding(
        binding, replacement, persistence, bk.public_key()
    ) == "ARTIFACT_MISMATCH"
