"""Unit tests for VaultManager: init, lock/unlock, key wipe, encryption at rest, and auto-lock."""

from __future__ import annotations

from pathlib import Path

import pytest

from vaultlock.crypto import KdfParams
from vaultlock.vault import (
    META_FILENAME,
    VaultAlreadyInitializedError,
    VaultAuthError,
    VaultLockedError,
    VaultManager,
)

FAST_KDF = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_init_does_not_store_password_and_prevents_reinit(tmp_path: Path) -> None:
    vault = VaultManager(tmp_path / "vault", kdf_params=FAST_KDF)
    password = "MyUltraSecretPassword!2026"

    assert vault.is_initialized() is False
    vault.initialize(password)
    assert vault.is_initialized() is True
    assert vault.status()["unlocked"] is True

    meta_text = (tmp_path / "vault" / META_FILENAME).read_text(encoding="utf-8")
    assert password not in meta_text
    assert "argon2id" in meta_text

    with pytest.raises(VaultAlreadyInitializedError):
        vault.initialize("AnotherPassword!2026")


def test_lock_wipes_key_and_blocks_all_operations(tmp_path: Path) -> None:
    vault = VaultManager(tmp_path / "vault", kdf_params=FAST_KDF)
    vault.initialize("StrongPassword!123")

    # Grab reference to the active key bytearray to verify in-place zeroing
    key_ref = vault._key
    assert key_ref is not None
    assert any(b != 0 for b in key_ref)

    vault.upload_file("notes.txt", b"Super confidential content")
    # Verify disk file is encrypted and does not contain plaintext
    disk_file = tmp_path / "vault" / "notes.txt.vlock"
    assert disk_file.is_file()
    raw_disk = disk_file.read_bytes()
    assert b"Super confidential content" not in raw_disk

    # Lock vault -> key must be zeroed and cleared
    assert vault.lock() is True
    assert vault._key is None
    assert all(b == 0 for b in key_ref)
    assert vault.status()["unlocked"] is False

    with pytest.raises(VaultLockedError):
        vault.list_dir("")
    with pytest.raises(VaultLockedError):
        vault.upload_file("b.txt", b"data")
    with pytest.raises(VaultLockedError):
        vault.download_file("notes.txt")
    with pytest.raises(VaultLockedError):
        vault.delete_entry("notes.txt")
    with pytest.raises(VaultLockedError):
        vault.create_folder("sub")

    # Wrong password keeps vault locked
    with pytest.raises(VaultAuthError):
        vault.unlock("WrongPassword!123")
    assert vault.status()["unlocked"] is False

    # Correct password unlocks and decrypts
    vault.unlock("StrongPassword!123")
    name, data = vault.download_file("notes.txt")
    assert name == "notes.txt"
    assert data == b"Super confidential content"


def test_auto_lock_after_inactivity_timeout(tmp_path: Path) -> None:
    clock = FakeClock()
    auto_lock_events: list[str] = []
    vault = VaultManager(
        tmp_path / "vault",
        lock_timeout_seconds=60,
        kdf_params=FAST_KDF,
        clock=clock,
        on_auto_lock=lambda: auto_lock_events.append("locked"),
    )

    vault.initialize("TimeoutTestPass!1")
    key_ref = vault._key
    assert key_ref is not None

    # Activity at t+50s resets the inactivity timer
    clock.advance(50)
    assert vault.list_dir("") == []
    assert vault.status()["unlocked"] is True

    # 50 more seconds (100s total, 50s since last activity) -> still unlocked
    clock.advance(50)
    assert vault.status()["unlocked"] is True

    # 11 more seconds (61s since last activity) -> auto-locked!
    clock.advance(11)
    assert vault.status()["unlocked"] is False
    assert all(b == 0 for b in key_ref)
    assert auto_lock_events == ["locked"]

    with pytest.raises(VaultLockedError):
        vault.list_dir("")
