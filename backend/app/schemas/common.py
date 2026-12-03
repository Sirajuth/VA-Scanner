"""Shared Pydantic helpers for pagination and serialized responses."""

from datetime import datetime
from typing import Any, Generic, TypeVar

from pydantic import BaseModel

T = TypeVar("T")


class PaginationMeta(BaseModel):
    """Metadata describing a page of results."""

    total: int
    page: int
    per_page: int
    pages: int


class PaginatedResponse(BaseModel, Generic[T]):
    """Envelope returned by list endpoints."""

    items: list[T]
    meta: PaginationMeta


def serialize_datetime(value: datetime | None) -> str | None:
    """Render a datetime as an ISO-8601 string (or None)."""

    return value.isoformat() if value is not None else None


def iso(value: Any) -> Any:
    """Best-effort ISO rendering for datetime-like values."""

    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, list):
        return [iso(item) for item in value]
    if isinstance(value, dict):
        return {key: iso(item) for key, item in value.items()}
    return value