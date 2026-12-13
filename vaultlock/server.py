"""FastAPI application: API routes, HTTP-only cookie auth, rate limiting, and audit logging."""

from __future__ import annotations

import asyncio
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from vaultlock.config import Config
from vaultlock.crypto import CryptoError, KdfParams
from vaultlock.sandbox import SandboxError
from vaultlock.security import AuditLogger, RateLimiter, SessionManager
from vaultlock.vault import (
    VaultAlreadyInitializedError,
    VaultAuthError,
    VaultConflictError,
    VaultError,
    VaultLockedError,
    VaultManager,
    VaultNotFoundError,
    VaultNotInitializedError,
)

SESSION_COOKIE = "vault_session"
UI_HTML_PATH = Path(__file__).parent / "static" / "index.html"


class PasswordPayload(BaseModel):
    password: str


class MkdirPayload(BaseModel):
    path: str


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _action_for_request(method: str, path: str) -> str:
    mapping = {
        ("GET", "/"): "UI",
        ("GET", "/api/vault/status"): "STATUS",
        ("POST", "/api/vault/init"): "INIT",
        ("POST", "/api/vault/unlock"): "UNLOCK",
        ("POST", "/api/vault/lock"): "LOCK",
        ("POST", "/api/auth/logout"): "LOGOUT",
        ("GET", "/api/files"): "LIST",
        ("POST", "/api/files/upload"): "UPLOAD",
        ("GET", "/api/files/download"): "DOWNLOAD",
        ("DELETE", "/api/files"): "DELETE",
        ("POST", "/api/files/mkdir"): "MKDIR",
    }
    return mapping.get((method.upper(), path), f"{method.upper()} {path}")


def _safe_content_disposition(filename: str) -> str:
    ascii_safe = re.sub(r'[^A-Za-z0-9._ -]', "_", filename)
    utf8_quoted = quote(filename, safe="")
    return f"attachment; filename=\"{ascii_safe}\"; filename*=UTF-8''{utf8_quoted}"


def create_app(
    config: Config | None = None,
    *,
    clock: Callable[[], float] | None = None,
) -> FastAPI:
    """Create and configure the VaultLock FastAPI application."""
    cfg = config or Config.from_env()
    clk = clock or time.monotonic

    audit = AuditLogger(cfg.audit_log_path)
    sessions = SessionManager(ttl_seconds=cfg.session_ttl_seconds, clock=clk)
    rate_limiter = RateLimiter(
        max_attempts=cfg.rate_limit_max_attempts,
        window_seconds=cfg.rate_limit_window_seconds,
        clock=clk,
    )
    kdf_params = KdfParams(
        time_cost=cfg.argon2_time_cost,
        memory_cost=cfg.argon2_memory_cost,
        parallelism=cfg.argon2_parallelism,
    )
    vault = VaultManager(
        cfg.vault_dir,
        lock_timeout_seconds=cfg.lock_timeout_seconds,
        kdf_params=kdf_params,
        clock=clk,
        on_auto_lock=lambda: audit.log(
            ip="system",
            action="AUTO_LOCK",
            filename="",
            status="LOCKED_TIMEOUT",
        ),
    )

    ui_html = UI_HTML_PATH.read_text(encoding="utf-8")

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        stop_event = asyncio.Event()

        async def auto_lock_watchdog() -> None:
            interval = min(5.0, max(0.5, cfg.lock_timeout_seconds / 2.0))
            while not stop_event.is_set():
                vault.check_auto_lock()
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=interval)
                except asyncio.TimeoutError:
                    continue

        task = asyncio.create_task(auto_lock_watchdog())
        try:
            yield
        finally:
            stop_event.set()
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            vault.lock()

    app = FastAPI(
        title="VaultLock",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    # Expose internals on app.state for inspection/testing
    app.state.config = cfg
    app.state.vault = vault
    app.state.sessions = sessions
    app.state.rate_limiter = rate_limiter
    app.state.audit = audit

    @app.middleware("http")
    async def security_and_audit_middleware(request: Request, call_next):
        request.state.audit_filename = request.query_params.get("path", "")
        response = await call_next(request)

        # Security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"

        audit.log(
            ip=_client_ip(request),
            action=_action_for_request(request.method, request.url.path),
            filename=str(getattr(request.state, "audit_filename", "")),
            status=response.status_code,
        )
        return response

    def _require_session(request: Request) -> str:
        token = request.cookies.get(SESSION_COOKIE)
        if not sessions.validate(token):
            raise HTTPException(status_code=401, detail="Authentication required")
        assert token is not None
        return token

    def _set_session_cookie(response: Response, token: str) -> None:
        response.set_cookie(
            key=SESSION_COOKIE,
            value=token,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="strict",
            max_age=cfg.session_ttl_seconds,
            path="/",
        )

    def _handle_vault_exception(exc: Exception) -> None:
        if isinstance(exc, VaultLockedError):
            raise HTTPException(status_code=423, detail=str(exc)) from exc
        if isinstance(exc, VaultNotInitializedError):
            raise HTTPException(status_code=423, detail=str(exc)) from exc
        if isinstance(exc, VaultAlreadyInitializedError):
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if isinstance(exc, VaultAuthError):
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        if isinstance(exc, VaultNotFoundError):
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if isinstance(exc, VaultConflictError):
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if isinstance(exc, SandboxError):
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if isinstance(exc, (CryptoError, VaultError)):
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        raise exc

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        return HTMLResponse(content=ui_html)

    @app.get("/api/vault/status")
    async def vault_status(request: Request) -> dict[str, Any]:
        authenticated = sessions.validate(request.cookies.get(SESSION_COOKIE))
        st = vault.status()
        if not authenticated:
            st["seconds_until_lock"] = None
        st["authenticated"] = authenticated
        return st

    @app.post("/api/vault/init", status_code=201)
    async def vault_init(payload: PasswordPayload, request: Request, response: Response) -> dict[str, Any]:
        ip = _client_ip(request)
        allowed, retry_after = rate_limiter.check(ip)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": f"Too many attempts. Try again in {retry_after}s."},
                headers={"Retry-After": str(retry_after)},
            )
        try:
            vault.initialize(payload.password)
        except Exception as exc:
            if isinstance(exc, VaultAuthError):
                rate_limiter.record_failure(ip)
            _handle_vault_exception(exc)

        rate_limiter.reset(ip)
        token = sessions.create(ip)
        _set_session_cookie(response, token)
        st = vault.status()
        st["authenticated"] = True
        return st

    @app.post("/api/vault/unlock")
    async def vault_unlock(payload: PasswordPayload, request: Request, response: Response) -> dict[str, Any]:
        ip = _client_ip(request)
        allowed, retry_after = rate_limiter.check(ip)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": f"Too many failed attempts. Try again in {retry_after}s."},
                headers={"Retry-After": str(retry_after)},
            )

        try:
            vault.unlock(payload.password)
        except VaultAuthError as exc:
            rate_limiter.record_failure(ip)
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except Exception as exc:
            _handle_vault_exception(exc)

        rate_limiter.reset(ip)
        # Rotate session token to prevent session fixation
        sessions.revoke(request.cookies.get(SESSION_COOKIE))
        token = sessions.create(ip)
        _set_session_cookie(response, token)
        st = vault.status()
        st["authenticated"] = True
        return st

    @app.post("/api/vault/lock")
    async def vault_lock(request: Request) -> dict[str, Any]:
        _require_session(request)
        vault.lock()
        st = vault.status()
        st["authenticated"] = True
        return st

    @app.post("/api/auth/logout")
    async def auth_logout(request: Request, response: Response) -> dict[str, bool]:
        sessions.revoke(request.cookies.get(SESSION_COOKIE))
        response.delete_cookie(key=SESSION_COOKIE, path="/")
        return {"ok": True}

    @app.get("/api/files")
    async def list_files(request: Request, path: str = Query(default="")) -> dict[str, Any]:
        _require_session(request)
        try:
            entries = vault.list_dir(path)
        except Exception as exc:
            _handle_vault_exception(exc)
        normalized = path.strip().strip("/")
        return {"path": normalized, "entries": entries}

    @app.post("/api/files/mkdir", status_code=201)
    async def create_folder(payload: MkdirPayload, request: Request) -> dict[str, str]:
        _require_session(request)
        request.state.audit_filename = payload.path
        try:
            created = vault.create_folder(payload.path)
        except Exception as exc:
            _handle_vault_exception(exc)
        return {"created": created}

    @app.post("/api/files/upload", status_code=201)
    async def upload_file(
        request: Request,
        file: UploadFile = File(...),
        dir: str = Form(default=""),
    ) -> dict[str, Any]:
        _require_session(request)
        filename = (file.filename or "").strip()
        if not filename:
            raise HTTPException(status_code=400, detail="Filename is required")

        clean_dir = dir.strip().strip("/")
        rel_path = f"{clean_dir}/{filename}" if clean_dir else filename
        request.state.audit_filename = rel_path

        # Read with size cap
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > cfg.max_upload_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=f"File exceeds maximum upload size of {cfg.max_upload_bytes // (1024 * 1024)} MiB",
                )
            chunks.append(chunk)

        data = b"".join(chunks)
        try:
            meta = vault.upload_file(rel_path, data)
        except Exception as exc:
            _handle_vault_exception(exc)
        return meta

    @app.get("/api/files/download")
    async def download_file(request: Request, path: str = Query(...)) -> Response:
        _require_session(request)
        try:
            filename, plaintext = vault.download_file(path)
        except Exception as exc:
            _handle_vault_exception(exc)
        return Response(
            content=plaintext,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": _safe_content_disposition(filename),
                "Cache-Control": "no-store",
            },
        )

    @app.delete("/api/files")
    async def delete_file(request: Request, path: str = Query(...)) -> dict[str, str]:
        _require_session(request)
        try:
            deleted = vault.delete_entry(path)
        except Exception as exc:
            _handle_vault_exception(exc)
        return {"deleted": deleted}

    return app
