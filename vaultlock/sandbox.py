"""Strict filesystem sandboxing to prevent path traversal and symlink escapes."""

from __future__ import annotations

import os
from pathlib import Path

RESERVED_FILENAMES = frozenset({".vault_meta.json"})
RESERVED_PREFIXES = (".vault_tmp_",)
WINDOWS_RESERVED_DEVICES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


class SandboxError(ValueError):
    """Raised when a path escapes or violates the vault sandbox."""


class VaultSandbox:
    """Restricts all filesystem operations to a single canonical root directory."""

    def __init__(self, root_dir: Path | str) -> None:
        raw_root = Path(root_dir).expanduser()
        raw_root.mkdir(parents=True, exist_ok=True)
        self._root = Path(os.path.realpath(raw_root))

    @property
    def root(self) -> Path:
        return self._root

    def _is_within_root(self, candidate: Path, *, allow_root: bool) -> bool:
        real_root = str(self._root)
        real_candidate = os.path.realpath(candidate)
        try:
            common = os.path.commonpath([real_root, real_candidate])
        except ValueError:
            # Different drives on Windows
            return False
        if common != real_root:
            return False
        if not allow_root and real_candidate == real_root:
            return False
        return True

    def validate_relative_parts(self, rel_path: str, *, allow_root: bool = False) -> list[str]:
        """Validate and split a user-supplied relative path into safe path segments."""
        if "\x00" in rel_path:
            raise SandboxError("Null bytes are not allowed in paths")
        if "\\" in rel_path:
            raise SandboxError("Backslashes are not allowed in paths")

        cleaned = rel_path.strip()
        if cleaned in {"", "/"}:
            if allow_root:
                return []
            raise SandboxError("Path must not be empty or root")

        if cleaned.startswith("/"):
            raise SandboxError("Absolute paths are not allowed")

        # Strip a single trailing slash for directory paths
        if cleaned.endswith("/"):
            cleaned = cleaned[:-1]

        parts = cleaned.split("/")
        validated: list[str] = []
        for part in parts:
            if not part or part in {".", ".."}:
                raise SandboxError(f"Invalid path segment: {part!r}")
            if ":" in part:
                raise SandboxError(f"Colon is not allowed in path segment: {part!r}")
            if any(ord(ch) < 32 for ch in part):
                raise SandboxError("Control characters are not allowed in paths")
            if part in RESERVED_FILENAMES or any(part.startswith(p) for p in RESERVED_PREFIXES):
                raise SandboxError(f"Access to reserved vault file is forbidden: {part!r}")
            stem = part.split(".", 1)[0].upper()
            if stem in WINDOWS_RESERVED_DEVICES:
                raise SandboxError(f"Reserved device name is not allowed: {part!r}")
            validated.append(part)

        return validated

    def resolve(self, rel_path: str, *, allow_root: bool = False) -> Path:
        """Resolve a user-supplied relative path inside the sandbox.

        Rejects any path traversal, absolute paths, reserved internal files,
        and symlinks anywhere along the path.
        """
        parts = self.validate_relative_parts(rel_path, allow_root=allow_root)
        if not parts:
            return self._root

        current = self._root
        for part in parts:
            current = current / part
            # Check symlink even if the symlink is broken (is_symlink works on dangling links)
            if current.is_symlink():
                raise SandboxError("Symlinks are not permitted inside the vault")
            if not self._is_within_root(current, allow_root=False):
                raise SandboxError("Path escapes the configured vault root")

        return current

    def check_existing_safe(self, path: Path) -> bool:
        """Return True iff an existing filesystem entry is not a symlink and stays inside root."""
        if path.is_symlink():
            return False
        return self._is_within_root(path, allow_root=False)

    def relative_posix(self, path: Path) -> str:
        """Return the normalized POSIX relative path from vault root."""
        rel = path.relative_to(self._root)
        return rel.as_posix()
