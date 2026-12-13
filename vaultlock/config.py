"""Configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}") from exc
    if value < minimum:
        raise ValueError(f"Environment variable {name} must be >= {minimum}, got {value}")
    return value


@dataclass(frozen=True)
class Config:
    """Runtime settings for the VaultLock server."""

    vault_dir: Path
    audit_log_path: Path
    host: str = "127.0.0.1"
    port: int = 8443
    lock_timeout_seconds: int = 900  # 15 minutes
    session_ttl_seconds: int = 86400  # 24 hours
    rate_limit_max_attempts: int = 5
    rate_limit_window_seconds: int = 300  # 5 minutes
    cookie_secure: bool = False
    max_upload_bytes: int = 100 * 1024 * 1024  # 100 MiB
    argon2_time_cost: int = 3
    argon2_memory_cost: int = 65536  # 64 MiB (safe for older Android devices)
    argon2_parallelism: int = 2

    @classmethod
    def from_env(cls) -> "Config":
        vault_dir = Path(os.getenv("VAULT_DIR", "./vault_data")).expanduser().resolve()
        audit_default = Path("./vault_audit.log").expanduser().resolve()
        audit_log_path = Path(os.getenv("AUDIT_LOG_PATH", str(audit_default))).expanduser().resolve()
        max_upload_mb = _env_int("VAULT_MAX_UPLOAD_MB", 100, minimum=1)

        return cls(
            vault_dir=vault_dir,
            audit_log_path=audit_log_path,
            host=os.getenv("VAULT_HOST", "127.0.0.1"),
            port=_env_int("VAULT_PORT", 8443, minimum=1),
            lock_timeout_seconds=_env_int("VAULT_LOCK_TIMEOUT", 900, minimum=1),
            session_ttl_seconds=_env_int("VAULT_SESSION_TTL", 86400, minimum=60),
            rate_limit_max_attempts=_env_int("VAULT_RATE_LIMIT_MAX", 5, minimum=1),
            rate_limit_window_seconds=_env_int("VAULT_RATE_LIMIT_WINDOW", 300, minimum=1),
            cookie_secure=_env_bool("VAULT_COOKIE_SECURE", False),
            max_upload_bytes=max_upload_mb * 1024 * 1024,
            argon2_time_cost=_env_int("VAULT_ARGON2_TIME", 3, minimum=1),
            argon2_memory_cost=_env_int("VAULT_ARGON2_MEMORY", 65536, minimum=8192),
            argon2_parallelism=_env_int("VAULT_ARGON2_PARALLELISM", 2, minimum=1),
        )
