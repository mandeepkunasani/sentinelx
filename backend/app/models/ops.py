"""Supporting tables added in migration 0002."""
import uuid
from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, OrgScoped, UUIDPk


class OrgCounter(Base):
    """Per-org sequences for human-friendly ids (ALR-12, INC-3). UPDATE..RETURNING is atomic."""
    __tablename__ = "org_counters"
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True)
    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    value: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0", nullable=False)


class EntityBaseline(UUIDPk, OrgScoped, Base):
    """UEBA baseline for a user or host, built from history and updated incrementally."""
    __tablename__ = "entity_baselines"
    entity_type: Mapped[str] = mapped_column(String(16), nullable=False)   # user | host | ip
    entity_value: Mapped[str] = mapped_column(String(255), nullable=False)
    stats: Mapped[dict] = mapped_column(JSONB, default=dict, server_default="{}", nullable=False)
    observations: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 onupdate=func.now(), nullable=False)

    __table_args__ = (UniqueConstraint("organization_id", "entity_type", "entity_value", name="uq_baseline_entity"),)


class DeadLetter(UUIDPk, Base):
    """Every message that exhausted its retries. Never silently discarded; replayable from admin."""
    __tablename__ = "dead_letters"
    organization_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    topic: Mapped[str] = mapped_column(String(80), nullable=False)
    handler: Mapped[str] = mapped_column(String(80), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    error_type: Mapped[str] = mapped_column(String(120), nullable=False)
    error_message: Mapped[str] = mapped_column(Text, nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending", nullable=False)
    failed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    replayed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_dead_letters_status_time", "status", "failed_at"),)


class ModelMonitoringSnapshot(UUIDPk, Base):
    """Periodic drift / prediction-distribution snapshot for a deployed model version."""
    __tablename__ = "model_monitoring_snapshots"
    model_version_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("model_versions.id", ondelete="CASCADE"), nullable=False)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    n_predictions: Mapped[int] = mapped_column(Integer, nullable=False)
    positive_rate: Mapped[float] = mapped_column(Float, nullable=False)
    max_psi: Mapped[float] = mapped_column(Float, nullable=False)
    feature_psi: Mapped[dict] = mapped_column(JSONB, nullable=False)
    score_histogram: Mapped[list] = mapped_column(JSONB, nullable=False)
    drift_detected: Mapped[bool] = mapped_column(default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (Index("ix_monitoring_version_time", "model_version_id", "created_at"),)
