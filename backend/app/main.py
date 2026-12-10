import json
import logging
import pathlib
from contextlib import asynccontextmanager

import uvicorn

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from .models.scan_result import ScanResultModel

from .routers import github as github_router
from .services import storage
from .services.mongo_db import init_db, close_db
from .services.phase3 import run_scan
from .services.scan_service import (
    ScanServiceError,
    scan_lockfile_data,
    serialize_graph,  # noqa: F401  (kept importable from app.main)
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Scans that were still "running" when the server stopped can never finish.
    init_db()
    interrupted = storage.fail_interrupted_scans()

    if interrupted:
        logging.warning("Marked %d interrupted scan(s) as failed", interrupted)

    try:
        yield
    finally:
        close_db()


app = FastAPI(
    title="DepGuard API",
    lifespan=lifespan,
)


# ---------------------------------------------------------
# CORS
# ---------------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=[
        "GET",
        "POST",
        "DELETE",
        "OPTIONS",
    ],
    allow_headers=["*"],
)


# ---------------------------------------------------------
# Upload configuration
# ---------------------------------------------------------

MAX_UPLOAD_SIZE = 5 * 1024 * 1024

CHUNK_SIZE = 64 * 1024


# ---------------------------------------------------------
# Health check
# ---------------------------------------------------------

@app.get("/health")
async def health_check():

    return {
        "status": "ok"
    }


# ---------------------------------------------------------
# Dependency scan endpoint (manual lockfile upload)
# ---------------------------------------------------------

@app.post(
    "/api/scan",
    response_model=ScanResultModel,
)
async def scan_endpoint(
    lockfile: UploadFile = File(...),
):

    total_size = 0

    content = bytearray()

    try:

        # 1. Read uploaded file safely

        while True:

            chunk = await lockfile.read(
                CHUNK_SIZE
            )

            if not chunk:
                break

            total_size += len(chunk)

            if total_size > MAX_UPLOAD_SIZE:

                raise HTTPException(
                    status_code=413,
                    detail=(
                        "Lockfile exceeds the 5 MiB "
                        "upload limit"
                    ),
                )

            content.extend(chunk)

        # 2. Validate JSON

        try:

            data = json.loads(content)

        except (
            json.JSONDecodeError,
            UnicodeDecodeError,
        ):

            raise HTTPException(
                status_code=400,
                detail="Uploaded file is not valid JSON",
            )

        # 3. Validate + scan (shared with the GitHub integration).
        #    `run_scan` is looked up here at call time so tests can patch
        #    app.main.run_scan.

        try:

            payload = await scan_lockfile_data(
                data,
                scanner=run_scan,
            )

        except ScanServiceError as exc:

            raise HTTPException(
                status_code=exc.status_code,
                detail=exc.detail,
            ) from exc

        return JSONResponse(content=payload)

    finally:

        await lockfile.close()


# ---------------------------------------------------------
# GitHub integration (Phase 2)
# ---------------------------------------------------------

from .routers import auth as auth_router
app.middleware("http")(auth_router.protect_api)
app.include_router(auth_router.router)
app.include_router(github_router.router)
from .routers import research as research_router
app.include_router(research_router.router)


# ---------------------------------------------------------
# Serve frontend production build (must be mounted last)
# ---------------------------------------------------------

static_path = (
    pathlib.Path(__file__).resolve().parents[2]
    / "frontend"
    / "dist"
)

if static_path.is_dir():

    app.mount(
        "/",
        StaticFiles(
            directory=str(static_path),
            html=True,
        ),
        name="frontend",
    )


# ---------------------------------------------------------
# Run backend directly
# ---------------------------------------------------------

if __name__ == "__main__":

    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
    )