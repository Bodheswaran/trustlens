"""Hardened FastAPI application factory and localhost-only Uvicorn runner."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from trustlens.api.auth import (
    LocalhostSecurityMiddleware,
    generate_session_token,
    validate_bind_host,
)
from trustlens.api.routes import router as api_router
from trustlens.core.branding import APP_TITLE, APP_VERSION
from trustlens.storage.db import TrustLensDB
from trustlens.updates.pack_manager import PackManager
from trustlens.workers.pool import WorkerPool

UI_DIR = Path(__file__).resolve().parents[1] / "ui"
DEFAULT_DB_PATH = Path("data") / "trustlens.sqlite"
DEFAULT_CATALOG_PATH = Path("data") / "catalog" / "known_good.sqlite"
DEFAULT_PACKS_ROOT = Path("data") / "packs"
DEFAULT_TRUSTED_KEYS_DIR = Path("data") / "packs" / "trusted_keys"


def create_app(
    *,
    db_path: Path | str | None = None,
    catalog_path: Path | None = None,
    packs_root: Path | None = None,
    trusted_keys_dir: Path | None = None,
    session_token: str | None = None,
    pool_size: int = 2,
    worker_pool: WorkerPool | None = None,
) -> FastAPI:
    """Build the FastAPI app with hardened localhost middleware and managed lifecycle."""
    resolved_db = db_path or os.environ.get("TRUSTLENS_DB_PATH") or DEFAULT_DB_PATH
    resolved_catalog = (
        catalog_path
        if catalog_path is not None
        else (DEFAULT_CATALOG_PATH if DEFAULT_CATALOG_PATH.exists() else None)
    )
    resolved_packs_root = packs_root or DEFAULT_PACKS_ROOT
    resolved_keys_dir = trusted_keys_dir or DEFAULT_TRUSTED_KEYS_DIR
    resolved_token = (
        session_token
        or os.environ.get("TRUSTLENS_SESSION_TOKEN")
        or generate_session_token()
    )

    owns_pool = worker_pool is None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = TrustLensDB(resolved_db)
        pool = worker_pool or WorkerPool(pool_size=pool_size)
        pack_mgr = PackManager.from_key_dir(
            packs_root=resolved_packs_root,
            trusted_keys_dir=resolved_keys_dir,
        )
        app.state.db = db
        app.state.worker_pool = pool
        app.state.catalog_path = resolved_catalog
        app.state.pack_manager = pack_mgr
        app.state.session_token = resolved_token
        try:
            yield
        finally:
            if owns_pool:
                pool.shutdown()
            db.close()

    app = FastAPI(
        title=APP_TITLE,
        version=APP_VERSION,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.session_token = resolved_token
    app.add_middleware(LocalhostSecurityMiddleware)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(api_router)

    if UI_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(UI_DIR)), name="static")

        @app.get("/")
        def serve_index():
            return FileResponse(UI_DIR / "index.html")

    return app


def run_server(host: str = "127.0.0.1", port: int = 8745) -> None:
    """Run Uvicorn strictly bound to loopback (127.0.0.1)."""
    safe_host = validate_bind_host(host)
    app = create_app()
    uvicorn.run(app, host=safe_host, port=port, log_level="warning")


if __name__ == "__main__":
    bind_host = os.environ.get("TRUSTLENS_HOST", "127.0.0.1")
    bind_port = int(os.environ.get("TRUSTLENS_PORT", "8745"))
    run_server(host=bind_host, port=bind_port)
