"""A04: Signature metadata must agree with verified content."""

import copy
import pytest

from mcp_siu.opsign import (
    gen_keypair,
    sign_record,
    verify_record,
)


@pytest.fixture
def signed_record():
    private, public = gen_keypair()
    record = sign_record(
        {"casefile": "mcp-siu-casefile-v2"},
        private,
        "test",
    )
    return record, {"test": public}


def test_valid_signature_metadata(signed_record):
    record, keys = signed_record
    ok, _, _ = verify_record(record, keys)
    assert ok is True


@pytest.mark.parametrize("field,value", [
    ("alg", "unsupported-algorithm"),
    ("signed_sha256", "0" * 64),
    ("sig", "A" * 86),
])
def test_modified_signature_metadata_rejected(
    signed_record, field, value
):
    record, keys = signed_record
    altered = copy.deepcopy(record)
    altered["operator_signature"][field] = value

    ok, _, _ = verify_record(altered, keys)
    assert ok is False


@pytest.mark.parametrize("field", [
    "alg",
    "signed_sha256",
])
def test_missing_signature_metadata_rejected(
    signed_record, field
):
    record, keys = signed_record
    altered = copy.deepcopy(record)
    del altered["operator_signature"][field]

    ok, _, _ = verify_record(altered, keys)
    assert ok is False
