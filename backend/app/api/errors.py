"""Consistent API error responses."""

import logging

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse


logger = logging.getLogger(__name__)


def api_error(status_code: int, detail: str) -> HTTPException:
    """Create a uniform HTTP error with a machine-readable code."""

    return HTTPException(status_code=status_code, detail=detail)


def not_found(resource: str) -> HTTPException:
    """Return a 404 error for a missing resource."""

    return api_error(404, f"{resource} not found")


def conflict(detail: str) -> HTTPException:
    """Return a 409 error for conflicts such as duplicate associations."""

    return api_error(409, detail)


async def http_exception_handler(_: Request, exc: HTTPException) -> JSONResponse:
    """Render HTTP errors in a consistent JSON envelope."""

    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"status_code": exc.status_code, "detail": exc.detail}},
        headers=exc.headers,
    )


class ValidationErrorEnvelope(HTTPException):
    """Structured multi-field validation failure (used by bulk target input).

    Carries a list of per-line error dicts so the frontend can highlight the
    exact offending target lines without leaking backend internals.
    """

    def __init__(self, errors: list[dict]):
        self.errors = errors
        super().__init__(status_code=422, detail="Some targets are invalid")


async def validation_error_handler(
    _: Request, exc: ValidationErrorEnvelope
) -> JSONResponse:
    """Render structured line-level validation errors."""

    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "status_code": 422,
                "detail": exc.detail,
                "errors": exc.errors,
            }
        },
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Convert any unhandled exception into a sanitized 500 response.

    The full traceback is logged server-side only; the client receives a generic
    message with no exception text, stack trace, SQL, or internal URL, so no
    internal detail can leak to the browser.
    """

    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "status_code": 500,
                "detail": "An unexpected error occurred. Please try again.",
            }
        },
    )
