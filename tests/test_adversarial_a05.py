"""A05: Secure key creation and overwrite protection."""

import os
import stat
import sys
import pytest

from mcp_siu import opsign


def keygen(monkeypatch, base):
    monkeypatch.setattr(sys, "argv", [
        "mcp-siu-opsign", "keygen",
        "--out", str(base),
        "--key-id", "disposable-test",
    ])
    try:
        return opsign.main()
    except SystemExit as exc:
        return exc.code


def test_private_permissions_at_creation(tmp_path, monkeypatch):
    base = tmp_path / "operator"
    observed = []
    original_chmod = os.chmod

    def inspect_chmod(path, mode, *args, **kwargs):
        if str(path) == str(base) + ".key":
            observed.append(stat.S_IMODE(os.stat(path).st_mode))
        return original_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "chmod", inspect_chmod)

    previous = os.umask(0)
    try:
        assert keygen(monkeypatch, base) == 0
    finally:
        os.umask(previous)

    assert stat.S_IMODE(
        (tmp_path / "operator.key").stat().st_mode
    ) == 0o600
    assert all(mode == 0o600 for mode in observed)


def test_existing_private_key_preserved(tmp_path, monkeypatch):
    base = tmp_path / "operator"
    private = tmp_path / "operator.key"
    private.write_text("existing-private-key")

    rc = keygen(monkeypatch, base)

    assert private.read_text() == "existing-private-key"
    assert not (tmp_path / "operator.pub.json").exists()
    assert rc != 0


def test_existing_public_key_preserved(tmp_path, monkeypatch):
    base = tmp_path / "operator"
    public = tmp_path / "operator.pub.json"
    public.write_text("existing-public-key")

    rc = keygen(monkeypatch, base)

    assert public.read_text() == "existing-public-key"
    assert not (tmp_path / "operator.key").exists()
    assert rc != 0


def test_normal_key_generation(tmp_path, monkeypatch):
    base = tmp_path / "operator"

    assert keygen(monkeypatch, base) == 0
    assert (tmp_path / "operator.key").is_file()
    assert (tmp_path / "operator.pub.json").is_file()


@pytest.mark.parametrize("suffix", [".key", ".pub.json"])
def test_symlink_target_preserved(tmp_path, monkeypatch, suffix):
    base = tmp_path / "operator"
    target = tmp_path / "protected"
    target.write_text("must-not-change")

    link = tmp_path / ("operator" + suffix)
    link.symlink_to(target)

    assert keygen(monkeypatch, base) != 0
    assert target.read_text() == "must-not-change"
    assert link.is_symlink()

    other = ".pub.json" if suffix == ".key" else ".key"
    assert not (tmp_path / ("operator" + other)).exists()


@pytest.mark.parametrize("fail_at", [1, 2])
def test_write_failure_cleanup(tmp_path, monkeypatch, fail_at):
    base = tmp_path / "operator"
    original_fsync = os.fsync
    calls = []

    def failing_fsync(fd):
        calls.append(fd)
        if len(calls) == fail_at:
            raise OSError("simulated filesystem failure")
        return original_fsync(fd)

    monkeypatch.setattr(os, "fsync", failing_fsync)

    assert keygen(monkeypatch, base) != 0
    assert not (tmp_path / "operator.key").exists()
    assert not (tmp_path / "operator.pub.json").exists()


def test_generated_keypair_can_sign_and_verify(tmp_path, monkeypatch):
    import json

    base = tmp_path / "operator"
    assert keygen(monkeypatch, base) == 0

    private = (tmp_path / "operator.key").read_text()
    public = json.loads(
        (tmp_path / "operator.pub.json").read_text()
    )

    record = opsign.sign_record(
        {"test": "keypair-integrity"},
        private,
        public["key_id"],
    )

    ok, _, _ = opsign.verify_record(
        record,
        {public["key_id"]: public["public_key"]},
    )
    assert ok is True
