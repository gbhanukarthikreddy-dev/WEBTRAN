"""Unit tests for Argon2id KDF, AES-256-GCM encryption, and memory wiping."""

from __future__ import annotations

import pytest

from vaultlock.crypto import (
    FILE_MAGIC,
    KEY_SIZE,
    NONCE_SIZE,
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

FAST_KDF = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)


def test_argon2id_derivation_deterministic_and_salt_sensitive() -> None:
    salt1 = generate_salt()
    salt2 = generate_salt()
    assert salt1 != salt2

    k1a = derive_key("correct horse battery staple", salt1, FAST_KDF)
    k1b = derive_key("correct horse battery staple", salt1, FAST_KDF)
    k2 = derive_key("correct horse battery staple", salt2, FAST_KDF)
    k3 = derive_key("different password", salt1, FAST_KDF)

    assert isinstance(k1a, bytearray)
    assert len(k1a) == KEY_SIZE
    assert k1a == k1b
    assert k1a != k2
    assert k1a != k3


def test_aes_gcm_roundtrip_and_unique_nonces() -> None:
    key = derive_key("super-secret-master-key", generate_salt(), FAST_KDF)
    samples = [b"", b"hello world", bytes(range(256)) * 64]

    for plaintext in samples:
        blob1 = encrypt_bytes(plaintext, key)
        blob2 = encrypt_bytes(plaintext, key)

        assert blob1.startswith(FILE_MAGIC)
        assert blob2.startswith(FILE_MAGIC)
        nonce1 = blob1[len(FILE_MAGIC) : len(FILE_MAGIC) + NONCE_SIZE]
        nonce2 = blob2[len(FILE_MAGIC) : len(FILE_MAGIC) + NONCE_SIZE]
        assert nonce1 != nonce2
        assert blob1 != blob2

        assert decrypt_bytes(blob1, key) == plaintext
        assert decrypt_bytes(blob2, key) == plaintext


def test_tamper_detection_and_wrong_key() -> None:
    salt = generate_salt()
    key = derive_key("password-one", salt, FAST_KDF)
    wrong_key = derive_key("password-two", salt, FAST_KDF)

    blob = bytearray(encrypt_bytes(b"confidential payload", key))

    # Wrong key must fail
    with pytest.raises(CryptoError):
        decrypt_bytes(bytes(blob), wrong_key)

    # Flip a byte in ciphertext/tag
    tampered = bytearray(blob)
    tampered[-1] ^= 0xFF
    with pytest.raises(CryptoError):
        decrypt_bytes(bytes(tampered), key)

    # Corrupt magic header
    bad_magic = bytearray(blob)
    bad_magic[0] ^= 0x01
    with pytest.raises(CryptoError):
        decrypt_bytes(bytes(bad_magic), key)

    # Truncated blob
    with pytest.raises(CryptoError):
        decrypt_bytes(bytes(blob[:10]), key)


def test_wipe_bytes_zeroes_in_place() -> None:
    key = derive_key("wipe-me-please", generate_salt(), FAST_KDF)
    assert any(b != 0 for b in key)
    wipe_bytes(key)
    assert all(b == 0 for b in key)


def test_canary_verification() -> None:
    salt = generate_salt()
    good_key = derive_key("master-pass-123", salt, FAST_KDF)
    bad_key = derive_key("wrong-pass-456", salt, FAST_KDF)

    canary = create_canary(good_key)
    assert verify_canary(canary, good_key) is True
    assert verify_canary(canary, bad_key) is False
    assert verify_canary("not-valid-base64!!!", good_key) is False
