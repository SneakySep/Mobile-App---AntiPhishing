"""API v1 router aggregation."""

from fastapi import APIRouter

from app.api.v1 import allowlist, health, report, scan

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(scan.router)
api_router.include_router(report.router)
api_router.include_router(allowlist.router)

__all__ = ["api_router"]
