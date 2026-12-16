"""Owned by: Threat Intelligence Service (indicators) and Notification Service."""
import uuid
from datetime import datetime

from sqlalchemy import (Boolean, CheckConstraint, DateTime, Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, func)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import (Base, IndicatorType, NotificationChannel, OrgScoped, Severity, Timestamps, UUIDPk,
                             str_enum)


class ThreatSource(UUIDPk, Timestamps, OrgScoped, Base):
    """A documented, legitimate feed (e.g. abuse.ch URLhaus, AlienVault OTX, an internal list)."""
    __tablename__ = "threat_sources"
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    provider: Mapped[str] = mapped_column(String(80), nullable=False)
    reference_url: Mapped[str] = mapped_column(String(500), nullable=False)   # documentation / terms of use
    api_key_secret_ref: Mapped[str | None] = mapped_column(String(200))     # pointer into secret store, never the key
    default_confidence: Mapped[int] = mapped_column(Integer, default=50, server_default="50", nullable=False)
    refresh_interval_minutes: Mapped[int] = mapped_column(Integer, default=60, server_default="60", nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default="true", nullable=False)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_sync_status: Mapped[str | None] = mapped_column(String(16))

    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_threat_sources_org_name"),
        CheckConstraint("default_confidence BETWEEN 0 AND 100", name="confidence_range"),
        CheckConstraint("refresh_interval_minutes >= 5", name="refresh_min"),
    )


class ThreatIndicator(UUIDPk, Timestamps, OrgScoped, Base):
    """Enrichment only. Spec rule: a feed hit never triggers an automatic block."""
    __tablename__ = "threat_indicators"
    source_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True),
                                                 ForeignKey("threat_sources.id", ondelete="CASCADE"), nullable=False)
    indicator_type: Mapped[IndicatorType] = mapped_column(str_enum(IndicatorType, "indicator_type"), nullable=False)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)        # normalized (lower-cased, canonical IP)
    reputation: Mapped[str] = mapped_column(String(16), nullable=False)     # malicious|suspicious|benign|unknown
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    tags: Mapped[list] = mapped_column(JSONB, default=list, server_default="[]", nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                      nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    history: Mapped[list] = mapped_column(JSONB, default=list, server_default="[]", nullable=False)

    source: Mapped[ThreatSource] = relationship()

    __table_args__ = (
        UniqueConstraint("organization_id", "source_id", "indicator_type", "value", name="uq_indicator_per_source"),
        Index("ix_indicators_lookup", "organization_id", "indicator_type", "value"),
        Index("ix_indicators_expiry", "expires_at", postgresql_where="expires_at IS NOT NULL"),
        CheckConstraint("confidence BETWEEN 0 AND 100", name="confidence_range"),
        CheckConstraint("reputation IN ('malicious','suspicious','benign','unknown')", name="reputation_valid"),
    )


class Notification(UUIDPk, OrgScoped, Base):
    __tablename__ = "notifications"
    recipient_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
                                                    nullable=False)
    channel: Mapped[NotificationChannel] = mapped_column(str_enum(NotificationChannel, "notification_channel"),
                                                         nullable=False)
    kind: Mapped[str] = mapped_column(String(48), nullable=False)            # alert.critical, incident.assigned...
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    body: Mapped[str] = mapped_column(Text, default="", nullable=False)
    link: Mapped[str | None] = mapped_column(String(500))
    dedup_key: Mapped[str] = mapped_column(String(128), nullable=False)
    delivery_status: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending",
                                                 nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("recipient_id", "channel", "dedup_key", name="uq_notifications_dedup"),
        Index("ix_notifications_inbox", "recipient_id", "created_at", postgresql_where="read_at IS NULL"),
        CheckConstraint("delivery_status IN ('pending','sent','failed','skipped')", name="delivery_valid"),
    )
