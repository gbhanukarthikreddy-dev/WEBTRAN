"""Security primitives: HTTP-only cookie sessions, rate limiting, and audit logging."""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass
class SessionRecord:
    ip: str
    created_at: float
    expires_at: float


class SessionManager:
    """In-memory store of hashed session tokens for HTTP-only cookie auth."""

    def __init__(
        self,
        ttl_seconds: int = 86400,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl = ttl_seconds
        self._clock = clock
        self._mu = threading.Lock()
        self._sessions: dict[str, SessionRecord] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._sessions.items() if v.expires_at <= now]
        for key in expired:
            del self._sessions[key]

    def create(self, ip: str) -> str:
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._mu:
            self._prune_locked(now)
            self._sessions[_hash_token(token)] = SessionRecord(
                ip=ip,
                created_at=now,
                expires_at=now + self._ttl,
            )
        return token

    def validate(self, token: str | None) -> bool:
        if not token:
            return False
        now = self._clock()
        hashed = _hash_token(token)
        with self._mu:
            self._prune_locked(now)
            record = self._sessions.get(hashed)
            if record is None or record.expires_at <= now:
                return False
            return True

    def revoke(self, token: str | None) -> None:
        if not token:
            return
        hashed = _hash_token(token)
        with self._mu:
            self._sessions.pop(hashed, None)

    def revoke_all(self) -> None:
        with self._mu:
            self._sessions.clear()


class RateLimiter:
    """Sliding-window per-IP rate limiter for brute-force protection."""

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: int = 300,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_attempts = max_attempts
        self._window = window_seconds
        self._clock = clock
        self._mu = threading.Lock()
        self._attempts: dict[str, deque[float]] = {}

    def _prune_locked(self, ip: str, now: float) -> deque[float]:
        q = self._attempts.setdefault(ip, deque())
        cutoff = now - self._window
        while q and q[0] <= cutoff:
            q.popleft()
        return q

    def check(self, ip: str) -> tuple[bool, int]:
        """Return (is_allowed, retry_after_seconds)."""
        now = self._clock()
        with self._mu:
            q = self._prune_locked(ip, now)
            if len(q) >= self._max_attempts:
                retry_after = max(1, int(self._window - (now - q[0])) + 1)
                return False, retry_after
            return True, 0

    def record_failure(self, ip: str) -> None:
        now = self._clock()
        with self._mu:
            q = self._prune_locked(ip, now)
            q.append(now)

    def reset(self, ip: str) -> None:
        with self._mu:
            self._attempts.pop(ip, None)


class AuditLogger:
    """Thread-safe append-only JSON-lines audit logger."""

    def __init__(self, log_path: Path | str) -> None:
        self._path = Path(log_path).expanduser().resolve()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._mu = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def log(
        self,
        *,
        ip: str,
        action: str,
        filename: str = "",
        status: int | str,
    ) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "ip": ip,
            "action": action,
            "filename": filename,
            "status": status,
        }
        line = json.dumps(entry, separators=(",", ":")) + "\n"
        with self._mu:
            with open(self._path, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
