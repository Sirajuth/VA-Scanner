"""Consistent API error responses."""

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse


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