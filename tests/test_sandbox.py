"""Unit tests for strict filesystem sandboxing and path-traversal prevention."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from vaultlock.sandbox import SandboxError, VaultSandbox


def test_valid_paths_resolve_inside_root(tmp_path: Path) -> None:
    sandbox = VaultSandbox(tmp_path / "vault")

    assert sandbox.resolve("", allow_root=True) == sandbox.root
    assert sandbox.resolve("/", allow_root=True) == sandbox.root

    nested = sandbox.resolve("docs/2026/tax.pdf")
    assert nested == sandbox.root / "docs" / "2026" / "tax.pdf"
    assert sandbox.relative_posix(nested) == "docs/2026/tax.pdf"


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "/",
        "..",
        "../secret.txt",
        "docs/../../outside.txt",
        "/etc/passwd",
        "C:/Windows/System32",
        "a\\b\\c",
        "..\\..\\secret.txt",
        "file\x00.txt",
        "docs/.vault_meta.json",
        ".vault_meta.json",
        ".vault_tmp_abcdef12",
        "docs/CON.txt",
        "NUL",
        "docs/./file.txt",
        "docs//file.txt",
        "bad\nname.txt",
    ],
)
def test_traversal_and_unsafe_paths_rejected(tmp_path: Path, bad_path: str) -> None:
    sandbox = VaultSandbox(tmp_path / "vault")
    with pytest.raises(SandboxError):
        sandbox.resolve(bad_path, allow_root=False)


def test_symlink_escaping_root_is_blocked(tmp_path: Path) -> None:
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.txt"
    outside_file.write_text("top secret", encoding="utf-8")

    sandbox = VaultSandbox(tmp_path / "vault")
    link_path = sandbox.root / "escape_link"

    try:
        os.symlink(outside_dir, link_path, target_is_directory=True)
    except OSError:
        pytest.skip("OS does not permit creating symlinks without elevated privileges")

    assert sandbox.check_existing_safe(link_path) is False
    with pytest.raises(SandboxError, match="Symlinks"):
        sandbox.resolve("escape_link/secret.txt")
    with pytest.raises(SandboxError, match="Symlinks"):
        sandbox.resolve("escape_link")


def test_symlink_escape_logic_without_os_privileges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify symlink rejection and realpath-escape checks even when OS denies symlink creation."""
    sandbox = VaultSandbox(tmp_path / "vault")
    fake_link = sandbox.root / "sneaky"
    fake_link.mkdir()

    # Case 1: Path.is_symlink returns True
    orig_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == fake_link:
            return True
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
    assert sandbox.check_existing_safe(fake_link) is False
    with pytest.raises(SandboxError, match="Symlinks"):
        sandbox.resolve("sneaky/file.txt")

    # Case 2: os.path.realpath resolves outside vault root
    monkeypatch.setattr(Path, "is_symlink", orig_is_symlink)
    outside = str(tmp_path / "outside")
    orig_realpath = os.path.realpath

    def fake_realpath(p):
        if Path(p) == fake_link:
            return outside
        return orig_realpath(p)

    monkeypatch.setattr(os.path, "realpath", fake_realpath)
    assert sandbox.check_existing_safe(fake_link) is False
    with pytest.raises(SandboxError, match="escapes"):
        sandbox.resolve("sneaky/file.txt")

