"""Owned by: Threat Detection Engine (rules) and ML Inference Service (models)."""
import uuid
from datetime import datetime

from sqlalchemy import (Boolean, CheckConstraint, DateTime, Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, func)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, ModelStage, OrgScoped, RuleType, Severity, Timestamps, UUIDPk, str_enum


class DetectionRule(UUIDPk, Timestamps, OrgScoped, Base):
    __tablename__ = "detection_rules"
    key: Mapped[str] = mapped_column(String(80), nullable=False)          # stable id, e.g. "auth.bruteforce.v1"
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    rule_type: Mapped[RuleType] = mapped_column(str_enum(RuleType, "rule_type"), nullable=False)
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"), nullable=False)
    definition: Mapped[dict] = mapped_column(JSONB, nullable=False)       # thresholds/windows/query, validated in API
    mitre_techniques: Mapped[list] = mapped_column(JSONB, default=list, server_default="[]", nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default="true", nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)
    suppression_window_seconds: Mapped[int] = mapped_column(Integer, default=900, server_default="900",
                                                            nullable=False)
    detection_model_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("detection_models.id", ondelete="SET NULL"))
    # Analyst-feedback statistics and threshold suggestions (applied only by an admin).
    tuning: Mapped[dict] = mapped_column(JSONB, default=dict, server_default="{}", nullable=False)

    __table_args__ = (
        UniqueConstraint("organization_id", "key", name="uq_rules_org_key"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("suppression_window_seconds >= 0", name="suppression_nonneg"),
        CheckConstraint("rule_type <> 'ml' OR detection_model_id IS NOT NULL", name="ml_rule_has_model"),
    )


class DetectionModel(UUIDPk, Timestamps, OrgScoped, Base):
    """Logical model, e.g. 'network-anomaly-iforest'. Versions hang off it."""
    __tablename__ = "detection_models"
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(40), nullable=False)    # isolation_forest|random_forest|xgboost|autoencoder
    task: Mapped[str] = mapped_column(String(20), nullable=False)          # anomaly | classification
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    mlflow_registered_name: Mapped[str | None] = mapped_column(String(200))

    versions: Mapped[list["ModelVersion"]] = relationship(back_populates="model", cascade="all, delete-orphan",
                                                          order_by="ModelVersion.version")

    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_models_org_name"),
        CheckConstraint("task IN ('anomaly','classification')", name="task_valid"),
    )


class ModelVersion(UUIDPk, Base):
    __tablename__ = "model_versions"
    model_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True),
                                                ForeignKey("detection_models.id", ondelete="CASCADE"),
                                                nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    stage: Mapped[ModelStage] = mapped_column(str_enum(ModelStage, "model_stage"),
                                              default=ModelStage.CANDIDATE, server_default="candidate",
                                              nullable=False)
    mlflow_run_id: Mapped[str | None] = mapped_column(String(64))
    artifact_uri: Mapped[str] = mapped_column(String(500), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)  # verified before loading
    training_dataset: Mapped[str] = mapped_column(String(200), nullable=False)
    feature_schema: Mapped[dict] = mapped_column(JSONB, nullable=False)
    metrics: Mapped[dict] = mapped_column(JSONB, default=dict, server_default="{}", nullable=False)  # measured only
    decision_threshold: Mapped[float | None] = mapped_column(Float)
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True),
                                                             ForeignKey("users.id", ondelete="SET NULL"))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    model: Mapped[DetectionModel] = relationship(back_populates="versions")

    __table_args__ = (
        UniqueConstraint("model_id", "version", name="uq_model_versions_model_version"),
        # Phase 17: nothing reaches production without a recorded human approval.
        CheckConstraint("stage <> 'production' OR (approved_by_id IS NOT NULL AND approved_at IS NOT NULL)",
                        name="production_requires_approval"),
        # At most one production version per model -> rollback = swap which row is production.
        Index("uq_model_versions_one_production", "model_id", unique=True,
              postgresql_where="stage = 'production'"),
        CheckConstraint("decision_threshold IS NULL OR decision_threshold BETWEEN 0 AND 1",
                        name="threshold_range"),
    )
