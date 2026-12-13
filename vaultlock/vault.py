"""Vault state machine: initialization, unlock/lock, auto-lock, and encrypted file I/O."""

from __future__ import annotations

import base64
import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from vaultlock.crypto import (
    FILE_MAGIC,
    NONCE_SIZE,
    TAG_SIZE,
    CryptoError,
    KdfParams,
    create_canary,
    decrypt_bytes,
    derive_key,
    encrypt_bytes,
    generate_salt,
    verify_canary,
    wipe_bytes,
)
from vaultlock.sandbox import RESERVED_FILENAMES, RESERVED_PREFIXES, SandboxError, VaultSandbox

META_FILENAME = ".vault_meta.json"
ENCRYPTED_EXT = ".vlock"


class VaultError(Exception):
    """Base exception for vault operations."""


class VaultNotInitializedError(VaultError):
    """Vault has not been initialized with a master password yet."""


class VaultAlreadyInitializedError(VaultError):
    """Vault has already been initialized."""


class VaultLockedError(VaultError):
    """Vault is currently locked; key is not in memory."""


class VaultAuthError(VaultError):
    """Invalid master password."""


class VaultNotFoundError(VaultError):
    """Requested file or directory does not exist."""


class VaultConflictError(VaultError):
    """Target file or directory already exists or conflicts with another entry."""


class VaultManager:
    """Manages the encrypted vault lifecycle and sandboxed file operations."""

    def __init__(
        self,
        vault_dir: Path | str,
        *,
        lock_timeout_seconds: int = 900,
        kdf_params: KdfParams | None = None,
        clock: Callable[[], float] = time.monotonic,
        on_auto_lock: Callable[[], None] | None = None,
    ) -> None:
        self.sandbox = VaultSandbox(vault_dir)
        self._lock_timeout = lock_timeout_seconds
        self._kdf_params = kdf_params or KdfParams()
        self._clock = clock
        self._on_auto_lock = on_auto_lock

        self._mu = threading.RLock()
        self._key: bytearray | None = None
        self._last_activity: float | None = None

    @property
    def meta_path(self) -> Path:
        return self.sandbox.root / META_FILENAME

    def is_initialized(self) -> bool:
        return self.meta_path.is_file()

    def _wipe_locked(self) -> bool:
        was_unlocked = self._key is not None
        if self._key is not None:
            wipe_bytes(self._key)
            self._key = None
        self._last_activity = None
        return was_unlocked

    def check_auto_lock(self) -> bool:
        """Lock the vault and wipe key if inactivity timeout has elapsed.

        Returns True if an auto-lock occurred.
        """
        auto_locked = False
        with self._mu:
            if self._key is not None and self._last_activity is not None:
                elapsed = self._clock() - self._last_activity
                if elapsed >= self._lock_timeout:
                    self._wipe_locked()
                    auto_locked = True
        if auto_locked and self._on_auto_lock is not None:
            self._on_auto_lock()
        return auto_locked

    def _require_key(self) -> bytearray:
        """Return the active key buffer or raise VaultLockedError."""
        self.check_auto_lock()
        with self._mu:
            if not self.is_initialized():
                raise VaultNotInitializedError("Vault is not initialized")
            if self._key is None:
                raise VaultLockedError("Vault is locked")
            self._last_activity = self._clock()
            return self._key

    def status(self) -> dict[str, Any]:
        """Return current vault initialization, lock state, and auto-lock countdown."""
        self.check_auto_lock()
        with self._mu:
            unlocked = self._key is not None
            seconds_until_lock: int | None = None
            if unlocked and self._last_activity is not None:
                remaining = self._lock_timeout - (self._clock() - self._last_activity)
                seconds_until_lock = max(0, int(remaining))
            return {
                "initialized": self.is_initialized(),
                "unlocked": unlocked,
                "lock_timeout_seconds": self._lock_timeout,
                "seconds_until_lock": seconds_until_lock,
            }

    def initialize(self, master_password: str) -> None:
        """Initialize a new vault with a master password and unlock it."""
        if len(master_password) < 8:
            raise VaultAuthError("Master password must be at least 8 characters long")

        with self._mu:
            if self.is_initialized():
                raise VaultAlreadyInitializedError("Vault is already initialized")

            salt = generate_salt()
            key = derive_key(master_password, salt, self._kdf_params)
            canary = create_canary(key)

            meta = {
                "version": 1,
                "kdf": "argon2id",
                "salt": base64.b64encode(salt).decode("ascii"),
                "time_cost": self._kdf_params.time_cost,
                "memory_cost": self._kdf_params.memory_cost,
                "parallelism": self._kdf_params.parallelism,
                "canary": canary,
            }
            self._atomic_write(self.meta_path, json.dumps(meta, indent=2).encode("utf-8"))
            self._wipe_locked()
            self._key = key
            self._last_activity = self._clock()

    def unlock(self, master_password: str) -> None:
        """Derive key via Argon2id, verify against canary, and unlock the vault."""
        with self._mu:
            if not self.is_initialized():
                raise VaultNotInitializedError("Vault is not initialized")

            try:
                meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
                salt = base64.b64decode(meta["salt"].encode("ascii"))
                params = KdfParams(
                    time_cost=int(meta["time_cost"]),
                    memory_cost=int(meta["memory_cost"]),
                    parallelism=int(meta["parallelism"]),
                )
                canary = str(meta["canary"])
            except Exception as exc:
                raise VaultError("Vault metadata is corrupted") from exc

            try:
                candidate_key = derive_key(master_password, salt, params)
            except CryptoError as exc:
                raise VaultAuthError("Invalid master password") from exc

            if not verify_canary(canary, candidate_key):
                wipe_bytes(candidate_key)
                raise VaultAuthError("Invalid master password")

            self._wipe_locked()
            self._key = candidate_key
            self._last_activity = self._clock()

    def lock(self) -> bool:
        """Immediately wipe the encryption key from memory and lock the vault."""
        with self._mu:
            return self._wipe_locked()

    def _atomic_write(self, target: Path, data: bytes) -> None:
        """Write bytes atomically via a temporary file in the same directory."""
        tmp_name = f".vault_tmp_{secrets.token_hex(8)}"
        tmp_path = target.parent / tmp_name
        try:
            with open(tmp_path, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            if os.name != "nt":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, target)
        except Exception:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise

    def list_dir(self, rel_path: str = "") -> list[dict[str, Any]]:
        """List files and subdirectories inside a sandboxed vault directory."""
        self._require_key()
        target_dir = self.sandbox.resolve(rel_path, allow_root=True)
        if not target_dir.exists() or not target_dir.is_dir():
            raise VaultNotFoundError("Directory not found")

        entries: list[dict[str, Any]] = []
        overhead = len(FILE_MAGIC) + NONCE_SIZE + TAG_SIZE

        for item in target_dir.iterdir():
            name = item.name
            if name in RESERVED_FILENAMES or any(name.startswith(p) for p in RESERVED_PREFIXES):
                continue
            if not self.sandbox.check_existing_safe(item):
                continue

            stat = item.stat()
            modified = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()

            if item.is_dir():
                entries.append(
                    {
                        "name": name,
                        "path": self.sandbox.relative_posix(item),
                        "type": "directory",
                        "size": 0,
                        "modified": modified,
                    }
                )
            elif item.is_file() and name.endswith(ENCRYPTED_EXT):
                logical_name = name[: -len(ENCRYPTED_EXT)]
                logical_rel = self.sandbox.relative_posix(item.with_name(logical_name))
                plaintext_size = max(0, stat.st_size - overhead)
                entries.append(
                    {
                        "name": logical_name,
                        "path": logical_rel,
                        "type": "file",
                        "size": plaintext_size,
                        "modified": modified,
                    }
                )

        entries.sort(key=lambda e: (0 if e["type"] == "directory" else 1, e["name"].lower()))
        return entries

    def create_folder(self, rel_path: str) -> str:
        """Create a new subfolder inside the sandboxed vault."""
        self._require_key()
        target = self.sandbox.resolve(rel_path, allow_root=False)
        if not target.parent.exists() or not target.parent.is_dir():
            raise VaultNotFoundError("Parent directory does not exist")
        if target.exists() or target.with_name(target.name + ENCRYPTED_EXT).exists():
            raise VaultConflictError("A file or folder with that name already exists")
        target.mkdir(exist_ok=False)
        return self.sandbox.relative_posix(target)

    def upload_file(self, rel_path: str, data: bytes) -> dict[str, Any]:
        """Encrypt plaintext bytes with AES-256-GCM and store in the sandboxed vault."""
        with self._mu:
            key = self._require_key()
            # Validate logical path first
            logical_path = self.sandbox.resolve(rel_path, allow_root=False)
            if logical_path.exists() and logical_path.is_dir():
                raise VaultConflictError("A directory with that name already exists")
            if not logical_path.parent.exists() or not logical_path.parent.is_dir():
                raise VaultNotFoundError("Target directory does not exist")

            disk_rel = f"{self.sandbox.relative_posix(logical_path)}{ENCRYPTED_EXT}"
            disk_path = self.sandbox.resolve(disk_rel, allow_root=False)
            encrypted = encrypt_bytes(data, key)
            self._atomic_write(disk_path, encrypted)

            stat = disk_path.stat()
            return {
                "name": logical_path.name,
                "path": self.sandbox.relative_posix(logical_path),
                "size": len(data),
                "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            }

    def download_file(self, rel_path: str) -> tuple[str, bytes]:
        """Decrypt an encrypted vault file in memory and return (filename, plaintext)."""
        with self._mu:
            key = self._require_key()
            logical_path = self.sandbox.resolve(rel_path, allow_root=False)
            disk_rel = f"{self.sandbox.relative_posix(logical_path)}{ENCRYPTED_EXT}"
            disk_path = self.sandbox.resolve(disk_rel, allow_root=False)

            if not disk_path.exists() or not disk_path.is_file():
                raise VaultNotFoundError("File not found")

            blob = disk_path.read_bytes()
            plaintext = decrypt_bytes(blob, key)
            return logical_path.name, plaintext

    def _safe_rmtree(self, directory: Path) -> None:
        """Recursively delete a directory inside the sandbox while refusing symlinks."""
        for entry in list(directory.iterdir()):
            if not self.sandbox.check_existing_safe(entry):
                raise SandboxError("Unsafe symlink encountered during deletion")
            if entry.is_dir():
                self._safe_rmtree(entry)
            else:
                entry.unlink()
        directory.rmdir()

    def delete_entry(self, rel_path: str) -> str:
        """Delete an encrypted file or a directory from the sandboxed vault."""
        with self._mu:
            self._require_key()
            logical_path = self.sandbox.resolve(rel_path, allow_root=False)
            disk_rel = f"{self.sandbox.relative_posix(logical_path)}{ENCRYPTED_EXT}"
            disk_path = self.sandbox.resolve(disk_rel, allow_root=False)

            if disk_path.exists() and disk_path.is_file():
                disk_path.unlink()
                return self.sandbox.relative_posix(logical_path)

            if logical_path.exists() and logical_path.is_dir():
                self._safe_rmtree(logical_path)
                return self.sandbox.relative_posix(logical_path)

            raise VaultNotFoundError("File or folder not found")
