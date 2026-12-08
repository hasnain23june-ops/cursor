from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import get_settings, static_root
from app.db import SessionLocal, init_db
from app.routers.auth import router as auth_router
from app.routers.ops import router as ops_router
from app.security import enforce_csrf
from app.seed import seed_if_empty
from app.util import PRODUCT, VERSION

log = logging.getLogger("meridian")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    if get_settings().seed_demo:
        db = SessionLocal()
        try:
            seed_if_empty(db)
        finally:
            db.close()
    yield
    from app.adapters.tshark_tool import CAPTURES

    CAPTURES.stop_all()


def create_app() -> FastAPI:
    app = FastAPI(title=PRODUCT, version=VERSION, docs_url="/api/docs", openapi_url="/api/openapi.json", lifespan=lifespan)

    @app.middleware("http")
    async def shield(request, call_next):
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.url.path.startswith("/api"):
            try:
                enforce_csrf(request)
            except PermissionError:
                return JSONResponse({"detail": "Cross-site request blocked"}, status_code=403)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "font-src 'self'; script-src 'self'; base-uri 'self'; frame-ancestors 'none'"
        )
        return response

    app.include_router(auth_router, prefix="/api")
    app.include_router(ops_router, prefix="/api")
    _mount_ui(app)
    return app


def _mount_ui(app: FastAPI) -> None:
    root = static_root()
    if root is None:
        return
    assets = root / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=assets), name="assets")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(root / "index.html")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        if full_path == "api" or full_path.startswith("api/"):
            return JSONResponse({"detail": "Not found"}, status_code=404)
        candidate = _safe_file(root, full_path)
        if candidate is not None:
            return FileResponse(candidate)
        return FileResponse(root / "index.html")


def _safe_file(root: Path, relative: str) -> Path | None:
    if not relative or relative.endswith("/"):
        return None
    candidate = (root / relative).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return None
    if candidate.is_file():
        return candidate
    return None


app = create_app()


def main() -> None:
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    uvicorn.run("app.main:app", host="0.0.0.0", port=8080, factory=False)


if __name__ == "__main__":
    main()
