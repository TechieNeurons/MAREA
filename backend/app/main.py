"""
Main FastAPI Application Entrypoint for MAREA.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import router
from app.config import settings
from app.db.database import engine, init_db
from app.services.quarantine import quarantine_service

# Configure logging
logging.basicConfig(
    level=logging.DEBUG if settings.DEBUG else logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("marea.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifecycle management.
    Initializes quarantine directory and database schema on startup,
    disposes connection pools on shutdown.
    """
    logger.info("Initializing MAREA backend service...")

    # Ensure quarantine storage is prepared
    try:
        quarantine_service.ensure_storage_ready()
        logger.info(f"Quarantine storage ready at: {settings.QUARANTINE_DIR}")
    except Exception as exc:
        logger.error(f"Failed to initialize quarantine directory: {exc}")

    # Attempt database schema auto-initialization
    try:
        await init_db()
    except Exception as exc:
        logger.warning(
            f"Could not initialize database on startup (database might still be booting): {exc}"
        )

    yield

    # Clean shutdown
    logger.info("Shutting down MAREA backend service...")
    await engine.dispose()
    logger.info("Database engine connections disposed.")


def create_application() -> FastAPI:
    """Application factory for MAREA."""
    app = FastAPI(
        title="MAREA - Malware Analysis & Reverse Engineering Agent",
        description=(
            "Autonomous multi-agent static malware analysis platform powered by a "
            "Dual-Graph architecture (Artifact Graph + Knowledge Graph), LiteLLM model routing, "
            "and headless PyGhidra decompiler integration."
        ),
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # Cross-Origin Resource Sharing
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Register API routers
    app.include_router(router)

    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception):
        logger.error(f"Unhandled server error on {request.method} {request.url.path}: {exc}", exc_info=True)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": "An internal server error occurred while processing the request.",
                "error_type": exc.__class__.__name__,
            },
        )

    return app


app = create_application()
