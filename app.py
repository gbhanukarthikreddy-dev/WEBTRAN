"""Entrypoint for running the VaultLock server."""

from __future__ import annotations

import uvicorn

from vaultlock.config import Config
from vaultlock.server import create_app


def main() -> None:
    cfg = Config.from_env()
    app = create_app(cfg)
    uvicorn.run(
        app,
        host=cfg.host,
        port=cfg.port,
        log_level="info",
        access_log=False,  # VaultLock writes its own structured audit log
    )


if __name__ == "__main__":
    main()
