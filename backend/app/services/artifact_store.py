"""Controlled persistent storage for raw scan artifacts.

Artifacts are written to a dedicated volume (``ARTIFACT_DIR``) rather than into
frequently-queried database columns. The database keeps only metadata (path,
checksum, size) so large XML documents never bloat ``scan_jobs``.
"""

from __future__ import annotations

import hashlib
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from app.config import settings

ARTIFACT_KIND_NMAP_XML = "nmap_xml"
ARTIFACT_KIND_NMAP_LOG = "nmap_log"
ARTIFACT_KIND_NUCLEI_JSONL = "nuclei_jsonl"
ARTIFACT_KIND_NUCLEI_LOG = "nuclei_log"


@dataclass
class StoredArtifact:
    path: str
    file_name: str
    size_bytes: int
    checksum: str
    content_type: str
    truncated: bool = False


def artifact_root() -> Path:
    """Return (and create) the artifact root directory."""

    root = Path(settings.ARTIFACT_DIR)
    root.mkdir(parents=True, exist_ok=True)
    return root


def job_artifact_dir(job_id: uuid.UUID, scanner: str = "nmap") -> Path:
    """Return the artifact directory for a scan job, creating it if needed."""

    directory = artifact_root() / scanner / str(job_id)
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def job_xml_path(job_id: uuid.UUID) -> str:
    """Absolute path where Nmap should write its XML output for a job."""

    return str(job_artifact_dir(job_id, "nmap") / "nmap.xml")


def job_nuclei_dir(job_id: uuid.UUID) -> Path:
    """Return the artifact directory for a Nuclei scan job."""

    return job_artifact_dir(job_id, "nuclei")


def job_jsonl_path(job_id: uuid.UUID) -> str:
    """Absolute path where Nuclei should write its JSONL output for a job."""

    return str(job_nuclei_dir(job_id) / "nuclei.jsonl")


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def record_file(
    path: str | Path,
    *,
    content_type: str = "application/xml",
    truncated: bool = False,
) -> StoredArtifact:
    """Hash and describe a file already present on disk."""

    file_path = Path(path)
    size = file_path.stat().st_size
    return StoredArtifact(
        path=str(file_path),
        file_name=file_path.name,
        size_bytes=size,
        checksum=sha256_file(file_path),
        content_type=content_type,
        truncated=truncated,
    )


def write_bytes(
    path: str | Path,
    data: bytes,
    *,
    content_type: str = "text/plain",
    limit: Optional[int] = None,
    truncated: bool = False,
) -> StoredArtifact:
    """Write data to disk (bounded) and return its metadata."""

    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    payload = data
    if limit is not None and len(payload) > limit:
        payload = payload[:limit]
        truncated = True
    file_path.write_bytes(payload)
    return record_file(file_path, content_type=content_type, truncated=truncated)


def read_artifact_text(path: str, limit: Optional[int] = None) -> str:
    """Read an artifact for API display, refusing paths outside the root."""

    resolved = Path(path).resolve()
    root = artifact_root().resolve()
    if not str(resolved).startswith(str(root)):
        raise ValueError("Artifact path is outside the configured storage root")
    if not resolved.is_file():
        raise FileNotFoundError(path)
    cap = limit if limit is not None else settings.ARTIFACT_PREVIEW_BYTES
    with open(resolved, "rb") as handle:
        return handle.read(cap).decode("utf-8", errors="replace")


def file_exists(path: Optional[str]) -> bool:
    return bool(path) and os.path.isfile(path)
