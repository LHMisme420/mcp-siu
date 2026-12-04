"""A02: Authenticated token claims must bind casefile evidence."""

import base64
import json
import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives import serialization
from mcp_siu.canary import message, SURFACES, verify
from mcp_siu.casefile import build


def base36(n):
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
    result = ""
    while n:
        n, r = divmod(n, 36)
        result = alphabet[r] + result
    return result or "0"


@pytest.fixture
def signed_hit():
    sk = Ed25519PrivateKey.generate()
    pub = base64.urlsafe_b64encode(
        sk.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    ).decode()

    surface = next(iter(SURFACES))
    issued = 1796378400
    ts36 = base36(issued)
    client = "abcd1234"

    sig = base64.urlsafe_b64encode(
        sk.sign(message(surface, ts36, client))
    ).decode().rstrip("=")

    token = f"{surface}{ts36}{client}.{sig}"

    from datetime import datetime, timezone
    returned = datetime.fromtimestamp(
        issued + 60, timezone.utc
    ).isoformat()

    authenticated = verify(token, sk.public_key(), returned)
    assert authenticated["verdict"] == "VALID"

    row = {
        "ts": returned,
        "surface": authenticated["surface"],
        "issued_client": client,
        "hit_client": client,
        "delay_s": 60,
        "valid": 1,
        "token": token,
        "check_answer": None,
        "check_ok": 0,
        "vendor": None,
        "cutoff": None,
    }
    return row, pub


def casefile(row, pub, client="abcd1234"):
    return build(
        b"",
        json.dumps(row).encode(),
        [client],
        pub,
    )


def test_consistent_authenticated_claims(signed_hit):
    row, pub = signed_hit
    cf = casefile(row, pub)
    assert cf["verdict"] == "DECOY_RETURNED"
    assert len(cf["delivery_stages"]["token_returned"]) == 1


def test_contradictory_issued_client(signed_hit):
    row, pub = signed_hit
    row["issued_client"] = "deadbeef"
    cf = casefile(row, pub, "deadbeef")
    assert cf["verdict"] != "DECOY_RETURNED"
    assert not any(f["id"] == "C03_ISSUED_TOKEN_RETURNED" for f in cf["findings"])


def test_contradictory_surface(signed_hit):
    row, pub = signed_hit
    row["surface"] = "contradictory_surface"
    cf = casefile(row, pub)
    assert cf["delivery_stages"]["token_returned"] == []


def test_delay_uses_authenticated_issuance(signed_hit):
    row, pub = signed_hit
    row["delay_s"] = 999999
    cf = casefile(row, pub)
    returned = cf["decoy_activity"]["returned_by_actor"]
    assert len(returned) == 1
    assert returned[0]["delay_s"] == 60


def test_contradictions_preserved_as_excluded_evidence(signed_hit):
    row, pub = signed_hit
    row["issued_client"] = "deadbeef"
    row["surface"] = "contradictory_surface"

    cf = casefile(row, pub)
    excluded = cf["evidence_exclusions"]

    assert len(excluded) == 1
    assert excluded[0]["status"] == "EXCLUDED"
    assert excluded[0]["reason"] == "AUTHENTICATED_CLAIM_CONTRADICTION"
    assert len(excluded[0]["token_sha256"]) == 64
    assert {c["field"] for c in excluded[0]["contradictions"]} == {
        "issued_client", "surface"
    }
    assert cf["delivery_stages"]["token_returned"] == []
    assert cf["decoy_activity"]["issued_to_actor_and_returned"] == []
    # The exclusion is covered by the self-hash, so a dropped contradiction cannot go untraced.
    from mcp_siu.casefile import canon
    from mcp_siu.certify import sha
    body = {k: v for k, v in cf.items() if k != "casefile_sha256"}
    assert cf["casefile_sha256"] == sha(canon(body))
    assert body["evidence_exclusions"] == excluded
