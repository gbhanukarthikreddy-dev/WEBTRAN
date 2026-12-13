"""Cryptographic primitives: Argon2id KDF, AES-256-GCM encryption, and memory wiping."""

from __future__ import annotations

import base64
import hmac
import os
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FILE_MAGIC = b"VLK1"
NONCE_SIZE = 12  # 96-bit nonce for AES-GCM
TAG_SIZE = 16  # 128-bit GCM authentication tag
KEY_SIZE = 32  # 256-bit AES key
SALT_SIZE = 16  # 128-bit Argon2id salt
CANARY_PLAINTEXT = b"VAULTLOCK_VERIFY_V1"
CANARY_AAD = b"VLK1_CANARY"


class CryptoError(Exception):
    """Raised when encryption, decryption, or authentication fails."""


@dataclass(frozen=True)
class KdfParams:
    """Parameters for Argon2id key derivation."""

    time_cost: int = 3
    memory_cost: int = 65536  # KiB (64 MiB)
    parallelism: int = 2
    hash_len: int = KEY_SIZE


def generate_salt() -> bytes:
    """Generate a cryptographically secure random salt."""
    return os.urandom(SALT_SIZE)


def derive_key(password: str, salt: bytes, params: KdfParams) -> bytearray:
    """Derive a 32-byte encryption key from a master password using Argon2id.

    Returns a mutable bytearray so callers can zero-fill it on vault lock.
    """
    if not password:
        raise CryptoError("Master password must not be empty")
    if len(salt) < SALT_SIZE:
        raise CryptoError(f"Salt must be at least {SALT_SIZE} bytes")

    raw = hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost,
        parallelism=params.parallelism,
        hash_len=params.hash_len,
        type=Type.ID,
    )
    return bytearray(raw)


def wipe_bytes(buf: bytearray | None) -> None:
    """Overwrite a mutable bytearray in place with zeros."""
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def encrypt_bytes(
    plaintext: bytes,
    key: bytes | bytearray,
    aad: bytes = FILE_MAGIC,
) -> bytes:
    """Encrypt bytes with AES-256-GCM using a unique random 96-bit nonce.

    Output format: FILE_MAGIC (4B) || NONCE (12B) || CIPHERTEXT || GCM_TAG (16B)
    """
    if len(key) != KEY_SIZE:
        raise CryptoError(f"Key must be exactly {KEY_SIZE} bytes")

    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(bytes(key))
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return FILE_MAGIC + nonce + ciphertext


def decrypt_bytes(
    blob: bytes,
    key: bytes | bytearray,
    aad: bytes = FILE_MAGIC,
) -> bytes:
    """Decrypt a VaultLock AES-256-GCM blob and verify its authentication tag."""
    if len(key) != KEY_SIZE:
        raise CryptoError(f"Key must be exactly {KEY_SIZE} bytes")

    min_len = len(FILE_MAGIC) + NONCE_SIZE + TAG_SIZE
    if len(blob) < min_len:
        raise CryptoError("Encrypted data is truncated or malformed")

    if not hmac.compare_digest(blob[: len(FILE_MAGIC)], FILE_MAGIC):
        raise CryptoError("Unrecognized encrypted file format")

    nonce_start = len(FILE_MAGIC)
    nonce_end = nonce_start + NONCE_SIZE
    nonce = blob[nonce_start:nonce_end]
    ciphertext = blob[nonce_end:]

    aesgcm = AESGCM(bytes(key))
    try:
        return aesgcm.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoError("Decryption failed: invalid key or tampered file") from exc


def create_canary(key: bytes | bytearray) -> str:
    """Create a base64-encoded encrypted verification token for password checking."""
    blob = encrypt_bytes(CANARY_PLAINTEXT, key, aad=CANARY_AAD)
    return base64.b64encode(blob).decode("ascii")


def verify_canary(canary_b64: str, key: bytes | bytearray) -> bool:
    """Verify a derived key against the stored encrypted canary."""
    try:
        blob = base64.b64decode(canary_b64.encode("ascii"), validate=True)
        plaintext = decrypt_bytes(blob, key, aad=CANARY_AAD)
    except (ValueError, CryptoError):
        return False
    return hmac.compare_digest(plaintext, CANARY_PLAINTEXT)
