"""Health-check endpoints for backend, database, and Redis."""

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

import redis as redis_py
from app.db.session import get_db
from app.config import settings

router = APIRouter()


@router.get("")
def health_check():
    """Basic application health check."""
    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "environment": settings.ENVIRONMENT,
    }


@router.get("/db")
def database_health(db: Session = Depends(get_db)):
    """Verify database connectivity."""
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "connected"}


@router.get("/redis")
def redis_health():
    """Verify Redis connectivity."""

    client = redis_py.Redis.from_url(settings.REDIS_URL, socket_timeout=2)
    client.ping()
    return {"status": "ok", "redis": "connected"}


@router.get("/ready")
def readiness(db: Session = Depends(get_db)):
    """Readiness probe combining db and redis checks."""
    db.execute(text("SELECT 1"))
    redis_py.Redis.from_url(settings.REDIS_URL, socket_timeout=2).ping()
    return {"status": "ready"}