"""Domain exceptions and FastAPI exception handlers."""

from __future__ import annotations

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from app.core.logging import get_logger

log = get_logger(__name__)


class SafeLinkError(Exception):
    """Base class for errors that map to a clean API response."""

    status_code: int = status.HTTP_400_BAD_REQUEST
    code: str = "bad_request"

    def __init__(self, message: str, *, detail: dict | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail or {}


class InvalidURLError(SafeLinkError):
    status_code = 422
    code = "invalid_url"


class BlockedTargetError(SafeLinkError):
    """SSRF guard rejected the target host: it points into private space."""

    status_code = status.HTTP_400_BAD_REQUEST
    code = "blocked_target"


class UnresolvableHostError(SafeLinkError):
    """DNS could not resolve the host.

    Deliberately distinct from BlockedTargetError: a domain that does not exist
    is a dead or throwaway link, not a server-side request forgery attempt. It
    must not be reported to the user as an attack.
    """

    status_code = status.HTTP_400_BAD_REQUEST
    code = "unresolvable_host"


class UpstreamError(SafeLinkError):
    status_code = status.HTTP_502_BAD_GATEWAY
    code = "upstream_error"


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(SafeLinkError)
    async def _safelink_handler(_: Request, exc: SafeLinkError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": exc.code, "message": exc.message, **exc.detail}},
        )

    @app.exception_handler(Exception)
    async def _unhandled_handler(request: Request, exc: Exception) -> JSONResponse:
        log.error("unhandled_exception", path=request.url.path, error=str(exc), exc_info=True)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": {"code": "internal_error", "message": "Internal server error."}},
        )
