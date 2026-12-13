"""End-to-end API tests: cookie auth, 423 Locked, path traversal, rate limiting, and audit log."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from vaultlock.config import Config
from vaultlock.server import SESSION_COOKIE, create_app


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _make_app(tmp_path: Path, *, lock_timeout: int = 900, rate_limit_max: int = 3):
    clock = FakeClock()
    cfg = Config(
        vault_dir=tmp_path / "vault",
        audit_log_path=tmp_path / "audit.log",
        lock_timeout_seconds=lock_timeout,
        rate_limit_max_attempts=rate_limit_max,
        rate_limit_window_seconds=300,
        argon2_time_cost=1,
        argon2_memory_cost=8192,
        argon2_parallelism=1,
    )
    app = create_app(cfg, clock=clock)
    return app, cfg, clock


def test_ui_and_unauthenticated_protection(tmp_path: Path) -> None:
    app, _, _ = _make_app(tmp_path)
    with TestClient(app) as client:
        res = client.get("/")
        assert res.status_code == 200
        assert "VaultLock" in res.text
        assert res.headers["x-frame-options"] == "DENY"
        assert res.headers["x-content-type-options"] == "nosniff"

        # Protected endpoints require session cookie
        assert client.get("/api/files").status_code == 401
        assert client.post("/api/vault/lock").status_code == 401
        assert client.post("/api/files/mkdir", json={"path": "docs"}).status_code == 401


def test_full_file_lifecycle_and_locked_423(tmp_path: Path) -> None:
    app, cfg, _ = _make_app(tmp_path)
    with TestClient(app) as client:
        # 1. Initialize vault -> sets HTTP-only cookie
        r = client.post("/api/vault/init", json={"password": "MasterPassword!2026"})
        assert r.status_code == 201
        set_cookie = r.headers.get("set-cookie", "").lower()
        assert SESSION_COOKIE in set_cookie
        assert "httponly" in set_cookie
        assert "samesite=strict" in set_cookie

        # 2. Create folder
        r = client.post("/api/files/mkdir", json={"path": "documents"})
        assert r.status_code == 201
        assert r.json()["created"] == "documents"

        # 3. Upload file into subfolder
        payload = b"Sensitive financial report \x00\x01\x02\xff"
        r = client.post(
            "/api/files/upload",
            data={"dir": "documents"},
            files={"file": ("report.bin", payload, "application/octet-stream")},
        )
        assert r.status_code == 201
        assert r.json()["path"] == "documents/report.bin"

        # Verify encrypted on disk
        disk_blob = (cfg.vault_dir / "documents" / "report.bin.vlock").read_bytes()
        assert b"Sensitive financial report" not in disk_blob

        # 4. List folder
        r = client.get("/api/files", params={"path": "documents"})
        assert r.status_code == 200
        entries = r.json()["entries"]
        assert len(entries) == 1
        assert entries[0]["name"] == "report.bin"
        assert entries[0]["size"] == len(payload)

        # 5. Download decrypted file
        r = client.get("/api/files/download", params={"path": "documents/report.bin"})
        assert r.status_code == 200
        assert r.content == payload

        # 6. Lock vault -> all file endpoints return 423 Locked
        r = client.post("/api/vault/lock")
        assert r.status_code == 200
        assert r.json()["unlocked"] is False

        assert client.get("/api/files").status_code == 423
        assert client.get("/api/files/download", params={"path": "documents/report.bin"}).status_code == 423
        assert client.post("/api/files/mkdir", json={"path": "newdir"}).status_code == 423
        assert client.delete("/api/files", params={"path": "documents/report.bin"}).status_code == 423
        assert (
            client.post(
                "/api/files/upload",
                data={"dir": ""},
                files={"file": ("x.txt", b"abc", "text/plain")},
            ).status_code
            == 423
        )

        # 7. Unlock and delete
        r = client.post("/api/vault/unlock", json={"password": "MasterPassword!2026"})
        assert r.status_code == 200
        assert r.json()["unlocked"] is True

        r = client.delete("/api/files", params={"path": "documents/report.bin"})
        assert r.status_code == 200
        assert client.get("/api/files/download", params={"path": "documents/report.bin"}).status_code == 404


def test_api_path_traversal_blocked(tmp_path: Path) -> None:
    app, _, _ = _make_app(tmp_path)
    with TestClient(app) as client:
        client.post("/api/vault/init", json={"password": "MasterPassword!2026"})

        assert client.get("/api/files", params={"path": "../.."}).status_code == 400
        assert client.get("/api/files/download", params={"path": "../secret.txt"}).status_code == 400
        assert client.get("/api/files/download", params={"path": ".vault_meta.json"}).status_code == 400
        assert client.post("/api/files/mkdir", json={"path": "../escape"}).status_code == 400
        assert client.delete("/api/files", params={"path": ".vault_meta.json"}).status_code == 400


def test_rate_limiting_and_audit_log(tmp_path: Path) -> None:
    app, cfg, clock = _make_app(tmp_path, lock_timeout=30, rate_limit_max=3)
    with TestClient(app) as client:
        client.post("/api/vault/init", json={"password": "CorrectPassword!1"})
        client.post("/api/vault/lock")

        # 3 failed unlock attempts -> 401
        for _ in range(3):
            r = client.post("/api/vault/unlock", json={"password": "WrongPassword!1"})
            assert r.status_code == 401

        # 4th attempt is rate-limited -> 429
        r = client.post("/api/vault/unlock", json={"password": "CorrectPassword!1"})
        assert r.status_code == 429
        assert "retry-after" in r.headers

        # Advance past rate-limit window -> unlock succeeds
        clock.advance(301)
        r = client.post("/api/vault/unlock", json={"password": "CorrectPassword!1"})
        assert r.status_code == 200

        # Advance past inactivity timeout -> auto-lock triggers 423
        clock.advance(31)
        r = client.get("/api/files")
        assert r.status_code == 423

    # Verify audit log contains structured entries for every action
    lines = cfg.audit_log_path.read_text(encoding="utf-8").strip().splitlines()
    records = [json.loads(line) for line in lines]
    actions = {rec["action"] for rec in records}
    assert {"INIT", "LOCK", "UNLOCK", "LIST", "AUTO_LOCK"}.issubset(actions)
    for rec in records:
        assert {"timestamp", "ip", "action", "filename", "status"}.issubset(rec.keys())
