"""Normalized Nmap observation and artifact models (Phase 4).

These tables keep *observations* (hosts, ports, services, OS matches, NSE script
output) separate from normalized vulnerability ``Finding`` rows. An open port or a
detected service version is never stored as a vulnerability by itself.
"""

import uuid
from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDMixin


class ScanHost(UUIDMixin, TimestampMixin, Base):
    """A host discovered during a specific scan job."""

    __tablename__ = "scan_hosts"
    __table_args__ = (
        UniqueConstraint("scan_job_id", "address", name="uq_scan_hosts_job_address"),
    )

    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    address: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    address_type: Mapped[str] = mapped_column(String(32), nullable=False, default="ipv4")
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    hostnames_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    state_reason: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    vendor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    os_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    os_family: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    os_accuracy: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    os_cpe_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    host_started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    host_finished_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    ports: Mapped[List["ScanPort"]] = relationship(
        "ScanPort", back_populates="host", cascade="all, delete-orphan"
    )
    scripts: Mapped[List["ScanScriptResult"]] = relationship(
        "ScanScriptResult", back_populates="host", cascade="all, delete-orphan"
    )


class ScanPort(UUIDMixin, TimestampMixin, Base):
    """A port observation (open, closed or filtered) for a scanned host."""

    __tablename__ = "scan_ports"
    __table_args__ = (
        UniqueConstraint(
            "scan_host_id", "port", "protocol", name="uq_scan_ports_host_port_proto"
        ),
    )

    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_host_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scan_hosts.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    port: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False, default="tcp")
    state: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    state_reason: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    service_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    product: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    version: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    extra_info: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    cpe_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    detection_method: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    confidence: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    host: Mapped["ScanHost"] = relationship("ScanHost", back_populates="ports")
    scripts: Mapped[List["ScanScriptResult"]] = relationship(
        "ScanScriptResult", back_populates="port_row", cascade="all, delete-orphan"
    )


class ScanScriptResult(UUIDMixin, TimestampMixin, Base):
    """Raw NSE script output captured for a host or port."""

    __tablename__ = "scan_script_results"

    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_host_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scan_hosts.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_port_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scan_ports.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    script_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    output: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    elements_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    security_relevant: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    security_state: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unknown"
    )

    host: Mapped["ScanHost"] = relationship("ScanHost", back_populates="scripts")
    # Named port_row to avoid colliding with the integer ``port`` column that
    # records the script's own reported port number.
    port_row: Mapped[Optional["ScanPort"]] = relationship(
        "ScanPort", back_populates="scripts"
    )


class ScanArtifact(UUIDMixin, TimestampMixin, Base):
    """Metadata record for a raw scan artifact stored on disk."""

    __tablename__ = "scan_artifacts"

    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    kind: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(String(2048), nullable=False)
    file_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    content_type: Mapped[str] = mapped_column(
        String(128), nullable=False, default="application/xml"
    )
    checksum: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    size_bytes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

