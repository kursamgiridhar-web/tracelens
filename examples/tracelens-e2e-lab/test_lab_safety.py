"""Offline safety checks for the local E2E Lab helper."""
from __future__ import annotations

import importlib.util
import stat
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

MODULE_PATH = Path(__file__).with_name("lab.py")
SPEC = importlib.util.spec_from_file_location("tracelens_lab_helper", MODULE_PATH)
lab = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(lab)


def test_api_target_requires_loopback_and_expected_port():
    assert lab.validate_api_target("http://127.0.0.1:18002") == "http://127.0.0.1:18002"
    assert lab.validate_api_target("http://localhost:18002/") == "http://localhost:18002"
    for target in ("https://example.com:18002", "http://10.0.0.1:18002", "http://127.0.0.1:8000",
                   "http://user:pass@127.0.0.1:18002", "http://127.0.0.1:18002/path"):
        with pytest.raises(ValueError):
            lab.validate_api_target(target)


def test_database_target_rejects_non_lab_and_nonlocal_targets():
    assert lab.validate_database_target("postgresql://lab:secret@postgres:5432/lab")
    assert lab.validate_database_target("postgresql://lab:secret@127.0.0.1:55433/lab")
    for target in ("postgresql://user:secret@127.0.0.1:55434/tracelens_merge_test",
                   "postgresql://user:secret@db.example:5432/lab",
                   "postgresql://user:secret@postgres:5432/tracelens"):
        with pytest.raises(ValueError):
            lab.validate_database_target(target)


def test_trace_lens_api_database_is_fixed_to_private_lab_service():
    assert lab.validate_application_database_target(
        "postgresql+psycopg://lab:secret@api-postgres:5432/tracelens_lab",
    )
    with pytest.raises(ValueError):
        lab.validate_application_database_target(
            "postgresql+psycopg://user:secret@127.0.0.1:55434/tracelens_merge_test",
        )


def test_generated_credential_files_are_owner_only(monkeypatch):
    with TemporaryDirectory() as temp:
        local_dir = Path(temp) / ".local"
        monkeypatch.setattr(lab, "LOCAL", local_dir)
        target = local_dir / "credentials.env"
        lab.write_private(target, "TOKEN=synthetic-test\n")
        assert stat.S_IMODE(local_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_private_credential_writer_rejects_symlink(monkeypatch):
    with TemporaryDirectory() as temp:
        root = Path(temp)
        local_dir = root / ".local"
        local_dir.mkdir(mode=0o700)
        protected = root / "protected.env"
        protected.write_text("KEEP=this\n", encoding="utf-8")
        target = local_dir / "credentials.env"
        target.symlink_to(protected)
        monkeypatch.setattr(lab, "LOCAL", local_dir)
        with pytest.raises(ValueError):
            lab.write_private(target, "TOKEN=synthetic-test\n")
        assert protected.read_text(encoding="utf-8") == "KEEP=this\n"
