"""FastAPI application factory."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware

from app import __version__
from app.api.v1 import api_router
from app.core.config import settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.core.redis import close_redis
from app.db.session import dispose_engine
from app.jobs.promote_reports import ReportPromotionScheduler
from app.services.http_client import close_http_client

log = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    log.info(
        "startup",
        version=__version__,
        environment=settings.environment,
        threat_intel=settings.threat_intel_enabled,
    )
    if not settings.threat_intel_enabled:
        log.warning(
            "threat_intel_disabled",
            detail="No Safe Browsing / VirusTotal key: running on heuristics only.",
        )

    # Community reports only change verdicts once promoted into the blocklist.
    # Without this, reporting is write-only (see app/jobs/promote_reports.py).
    scheduler = ReportPromotionScheduler(
        settings.promote_reports_interval_seconds,
        settings.promote_min_reporters,
    )
    scheduler.start()

    try:
        yield
    finally:
        await scheduler.stop()
        await close_http_client()
        await close_redis()
        await dispose_engine()
        log.info("shutdown")


def create_app() -> FastAPI:
    app = FastAPI(
        title="SafeLink PH API",
        description=(
            "Privacy-first phishing URL analysis for Philippine mobile users. "
            "Accepts a single normalized URL — never a message body."
        ),
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if not settings.is_production else None,
        redoc_url=None,
        openapi_url="/openapi.json" if not settings.is_production else None,
    )

    app.add_middleware(GZipMiddleware, minimum_size=1024)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"] if not settings.is_production else [],
        allow_methods=["GET", "POST"],
        allow_headers=["content-type"],
        max_age=600,
    )

    register_exception_handlers(app)
    app.include_router(api_router, prefix=settings.api_v1_prefix)

    @app.get("/", include_in_schema=False)
    async def root() -> dict[str, str]:
        return {
            "name": settings.project_name,
            "version": __version__,
            "docs": "/docs",
            "health": f"{settings.api_v1_prefix}/health",
        }

    return app


app = create_app()
