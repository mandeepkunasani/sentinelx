"""Owned by: Log Collection Service (sources) and Event Processing Service (events).

Storage: PostgreSQL `security_events` is the system of record with a short retention
(raw_event_retention_days) except for evidence rows referenced by alerts, which are kept for
evidence_retention_days. OpenSearch, when enabled, mirrors every event for scale search.
"""
import uuid
from datetime import datetime

from sqlalchemy import (BigInteger, CheckConstraint, DateTime, Float, ForeignKey, Index, Integer, String,
                        Text, UniqueConstraint, func)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import (Base, DataOrigin, EventCategory, OrgScoped, Severity, SourceHealth, SourceType,
                             Timestamps, UUIDPk, str_enum)


class SecuritySource(UUIDPk, Timestamps, OrgScoped, Base):
    __tablename__ = "security_sources"
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    source_type: Mapped[SourceType] = mapped_column(str_enum(SourceType, "source_type"), nullable=False)
    ingest_key_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)  # per-source API key
    config: Mapped[dict] = mapped_column(JSONB, default=dict, server_default="{}", nullable=False)
    is_enabled: Mapped[bool] = mapped_column(default=True, server_default="true", nullable=False)
    health: Mapped[SourceHealth] = mapped_column(str_enum(SourceHealth, "source_health"),
                                                 default=SourceHealth.UNKNOWN, server_default="unknown",
                                                 nullable=False)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expected_interval_seconds: Mapped[int] = mapped_column(Integer, default=300, server_default="300", nullable=False)

    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_sources_org_name"),
        CheckConstraint("expected_interval_seconds > 0", name="interval_positive"),
    )


class SecurityEvent(UUIDPk, OrgScoped, Base):
    """Unified normalized event format (Phase 4). Same shape as the OpenSearch document."""
    __tablename__ = "security_events"
    source_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True),
                                                 ForeignKey("security_sources.id", ondelete="RESTRICT"),
                                                 nullable=False)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)   # normalized to UTC
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    category: Mapped[EventCategory] = mapped_column(str_enum(EventCategory, "event_category"), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)          # e.g. "login_failed"
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    src_ip: Mapped[str | None] = mapped_column(INET)
    dst_ip: Mapped[str | None] = mapped_column(INET)
    protocol: Mapped[str | None] = mapped_column(String(16))
    username: Mapped[str | None] = mapped_column(String(255))
    hostname: Mapped[str | None] = mapped_column(String(255))
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False)       # sha256 of canonical raw event
    raw_ref: Mapped[str] = mapped_column(String(255), nullable=False)        # "kafka:raw.security.events/3/88123"
    normalized: Mapped[dict] = mapped_column(JSONB, default=dict, server_default="{}", nullable=False)
    origin: Mapped[DataOrigin] = mapped_column(str_enum(DataOrigin, "data_origin"),
                                               default=DataOrigin.INGESTED, server_default="ingested",
                                               nullable=False)

    network: Mapped["NetworkEvent | None"] = relationship(back_populates="event", uselist=False,
                                                          cascade="all, delete-orphan")

    __table_args__ = (
        UniqueConstraint("organization_id", "dedup_hash", name="uq_events_org_dedup"),  # idempotent inserts
        Index("ix_events_org_time", "organization_id", "event_time"),
        Index("ix_events_src_ip", "organization_id", "src_ip", "event_time"),
        Index("ix_events_username", "organization_id", "username", "event_time"),
        Index("ix_events_category_time", "organization_id", "category", "event_time"),
        Index("ix_events_dst_ip", "organization_id", "dst_ip", "event_time"),
        Index("ix_events_normalized_gin", "normalized", postgresql_using="gin"),
    )


class NetworkEvent(Base):
    """1:1 extension of SecurityEvent for Zeek/NetFlow-style connection metadata.
    Metadata only - no payload capture (Phase 6 rule)."""
    __tablename__ = "network_events"
    event_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True),
                                                ForeignKey("security_events.id", ondelete="CASCADE"),
                                                primary_key=True)
    src_port: Mapped[int | None] = mapped_column(Integer)
    dst_port: Mapped[int | None] = mapped_column(Integer)
    transport: Mapped[str | None] = mapped_column(String(8))         # tcp/udp/icmp
    app_protocol: Mapped[str | None] = mapped_column(String(32))     # dns/http/ssl...
    duration_seconds: Mapped[float | None] = mapped_column(Float)
    bytes_out: Mapped[int | None] = mapped_column(BigInteger)
    bytes_in: Mapped[int | None] = mapped_column(BigInteger)
    packets_out: Mapped[int | None] = mapped_column(BigInteger)
    packets_in: Mapped[int | None] = mapped_column(BigInteger)
    conn_state: Mapped[str | None] = mapped_column(String(16))       # Zeek conn_state, e.g. S0, REJ, SF
    geo_country: Mapped[str | None] = mapped_column(String(2))       # only set when enrichment is reliable

    event: Mapped[SecurityEvent] = relationship(back_populates="network")

    __table_args__ = (
        CheckConstraint("src_port IS NULL OR src_port BETWEEN 0 AND 65535", name="src_port_range"),
        CheckConstraint("dst_port IS NULL OR dst_port BETWEEN 0 AND 65535", name="dst_port_range"),
        CheckConstraint("coalesce(bytes_out,0) >= 0 AND coalesce(bytes_in,0) >= 0", name="bytes_nonneg"),
    )
