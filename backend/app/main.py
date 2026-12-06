"""FastAPI application entry point."""

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from app.api.api_router import api_router
from app.api.errors import (
    http_exception_handler,
    unhandled_exception_handler,
    ValidationErrorEnvelope,
    validation_error_handler,
)
from app.config import settings
from app.db.session import SessionLocal


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add defense-in-depth HTTP security headers to every response."""

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'",
        )
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        # Do not leak backend internals via the Server header.
        response.headers.setdefault("X-Powered-By", "")
        return response


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""

    is_production = settings.ENVIRONMENT.lower() == "production"

    app = FastAPI(
        title=settings.APP_NAME,
        description="Self-Hosted Vulnerability Assessment Platform",
        version="0.1.0",
        debug=settings.DEBUG and not is_production,
        # Disable interactive docs/OpenAPI in production to reduce information
        # disclosure of the API surface.
        docs_url=None if is_production else "/docs",
        redoc_url=None if is_production else "/redoc",
        openapi_url=None if is_production else "/openapi.json",
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.add_exception_handler(HTTPException, http_exception_handler)
    app.add_exception_handler(ValidationErrorEnvelope, validation_error_handler)
    # Defense-in-depth: any unhandled exception is logged server-side and reduced
    # to a generic 500 so no stack trace / SQL / internal URL reaches a client.
    app.add_exception_handler(Exception, unhandled_exception_handler)

    app.include_router(api_router, prefix="/api/v1")

    @app.on_event("startup")
    def _on_startup() -> None:
        """Bootstrap the initial Administrator when auth is enabled.

        Runs after migrations (the container entrypoint executes
        ``alembic upgrade head`` before uvicorn starts). Idempotent.
        """

        if not settings.AUTH_ENABLED:
            return
        try:
            from app.api.auth import bootstrap_admin

            db = SessionLocal()
            try:
                bootstrap_admin(db)
            finally:
                db.close()
        except Exception:  # noqa: BLE001 - never block startup on bootstrap
            import logging

            logging.getLogger(__name__).exception("Administrator bootstrap failed")

    @app.get("/", tags=["root"])
    def root():
        return {
            "name": settings.APP_NAME,
            "version": "0.1.0",
            "environment": settings.ENVIRONMENT,
        }

    return app


app = create_app()