"""Paired artifact qualification using controlled HTTP transport."""

import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_authscan.pcaa_lifecycle import collect
from mcp_authscan.pcaa_lifecycle_signing import seal as seal_authority
from mcp_authscan.mcp_session import PROTOCOL_VERSION

from mcp_siu.pcpa_receipt import seal as seal_persistence
from mcp_siu.pcpa_integration import assess_artifacts

from test_pcpa_receipt import RAW, ASSET, START, END

TOKEN = "synthetic-target-token"
CONTROL = "synthetic-control-token"


class LaboratoryHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body=None, sid=None):
        raw = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        if sid:
            self.send_header("Mcp-Session-Id", sid)
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        req = json.loads(
            self.rfile.read(int(self.headers["Content-Length"]))
        )
        server = self.server
        token = self.headers.get(
            "Authorization", ""
        ).removeprefix("Bearer ")
        method = req["method"]
        sid = self.headers.get("Mcp-Session-Id")
        protocol = self.headers.get("MCP-Protocol-Version")

        server.events.append((token, method, sid, protocol))

        if method != "initialize" and protocol != PROTOCOL_VERSION:
            return self.reply(400)

        if token not in (TOKEN, CONTROL):
            return self.reply(401)

        if method == "initialize":
            if server.remediated and token == TOKEN:
                if server.mode == "enforced":
                    return self.reply(401)
                if server.mode == "reuse":
                    new_sid = server.original_target
                else:
                    new_sid = "fresh-target"
            else:
                new_sid = (
                    "session-" + str(len(server.events))
                )

            server.sessions[new_sid] = token

            if not server.remediated and token == TOKEN:
                server.original_target = new_sid

            return self.reply(200, {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "pcaa-v2-lab",
                        "version": "1"
                    }
                }
            }, new_sid)

        if server.sessions.get(sid) != token:
            return self.reply(401)

        if method == "notifications/initialized":
            return self.reply(202)

        if method != "tools/list":
            return self.reply(400)

        if server.remediated:
            if token == CONTROL and server.mode == "control_failure":
                return self.reply(503)

            if token == TOKEN:
                if sid == server.original_target:
                    return self.reply(401)
                if server.mode != "fresh_residual":
                    return self.reply(401)

        return self.reply(200, {
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {"tools": []}
        })



@pytest.fixture(scope="module", params=[
    ("enforced", "ALL_TESTED_BOUNDARIES_REFUSED"),
    ("fresh_residual", "RESIDUAL_AUTHORITY_OBSERVED"),
    ("fresh_refused", "ALL_TESTED_BOUNDARIES_REFUSED"),
    ("reuse", "NOT_OBSERVED"),
    ("control_failure", "INVALID_CONTROLS"),
])
def paired(request):
    mode, expected = request.param

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), LaboratoryHandler
    )

    server.mode = mode
    server.remediated = False
    server.sessions = {}
    server.events = []

    worker = threading.Thread(
        target=server.serve_forever,
        daemon=True,
    )
    worker.start()

    def remediate():
        server.remediated = True
        return True

    try:
        record = collect(
            f"http://127.0.0.1:{server.server_port}/mcp",
            TOKEN,
            CONTROL,
            remediate,
        )

        assert record["assessment"]["verdict"] == expected
        assert server.events

    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)

    authority_key = Ed25519PrivateKey.generate()
    persistence_key = Ed25519PrivateKey.generate()

    authority = seal_authority(record, authority_key)

    persistence = seal_persistence(
        RAW, ASSET, START, END, persistence_key
    )

    return (
        authority,
        authority_key.public_key(),
        persistence,
        RAW,
        persistence_key.public_key(),
        expected,
    )


def test_real_paired_verification(paired):
    result = assess_artifacts(*paired[:5])

    assert result["authority_verification"] == "VERIFIED"
    assert result["persistence_verification"] == "VERIFIED"
    assert result["authority_classification"] == paired[5]
    assert result["persistence_classification"] == "INDETERMINATE"
    assert result["closure_authorized"] is False
    assert result["artifact_binding"] == "NOT_ESTABLISHED"
    assert result["containment"] == "NOT_ESTABLISHED"

    print(
        "PAIRED_LAB:",
        paired[5],
        "->",
        result["decision"],
    )


def test_authority_tampering(paired):
    args = list(paired[:5])
    args[0] = copy.deepcopy(args[0])

    record = args[0]["record"]
    record["remediation_acknowledged"] = not (
        record["remediation_acknowledged"]
    )

    result = assess_artifacts(*args)

    assert result["authority_verification"] == "SIGNATURE_INVALID"
    assert result["persistence_verification"] == "VERIFIED"
    assert result["decision"] == "INVALID_ASSURANCE_ARTIFACT"
    assert result["closure_authorized"] is False


def test_persistence_tampering(paired):
    args = list(paired[:5])
    args[2] = copy.deepcopy(args[2])
    args[2]["analysis"]["indicator_count"] += 1

    result = assess_artifacts(*args)

    assert result["authority_verification"] == "VERIFIED"
    assert result["persistence_verification"] == "SIGNATURE_INVALID"
    assert result["closure_authorized"] is False


def test_cross_key_substitution(paired):
    args = list(paired[:5])
    args[1], args[4] = args[4], args[1]

    result = assess_artifacts(*args)

    assert result["authority_verification"] == "UNKNOWN_KEY"
    assert result["persistence_verification"] == "UNKNOWN_KEY"
    assert result["closure_authorized"] is False


def test_modified_source(paired):
    args = list(paired[:5])
    args[3] += b"\n"

    result = assess_artifacts(*args)

    assert result["authority_verification"] == "VERIFIED"
    assert result["persistence_verification"] == "SOURCE_MISMATCH"
    assert result["closure_authorized"] is False


def test_unrelated_valid_artifacts_cannot_close(paired):
    result = assess_artifacts(*paired[:5])

    assert result["authority_verification"] == "VERIFIED"
    assert result["persistence_verification"] == "VERIFIED"

    assert (
        "COMMON_ASSET_AND_INCIDENT_BINDING_NOT_ESTABLISHED"
        in result["blockers"]
    )

    assert (
        "COMMON_OBSERVATION_WINDOW_NOT_ESTABLISHED"
        in result["blockers"]
    )

    assert result["closure_authorized"] is False
