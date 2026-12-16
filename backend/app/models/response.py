"""Owned by: Alert Management Service (alerts) and Incident Response Service (incidents)."""
import uuid
from datetime import datetime

from sqlalchemy import (CheckConstraint, Column, DateTime, Float, ForeignKey, Index, Integer, String, Table,
                        Text, func)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import (AlertStatus, Base, IncidentStatus, OrgScoped, Severity, Timestamps, UUIDPk,
                             str_enum)

incident_alerts = Table(
    "incident_alerts", Base.metadata,
    Column("incident_id", UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True),
    Column("alert_id", UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
)


class Alert(UUIDPk, Timestamps, OrgScoped, Base):
    __tablename__ = "alerts"
    short_id: Mapped[int] = mapped_column(Integer, nullable=False)        # human id: ALR-1042 (per org)
    rule_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True),
                                               ForeignKey("detection_rules.id", ondelete="RESTRICT"), nullable=False)
    rule_version: Mapped[int] = mapped_column(Integer, nullable=False)    # rule version that fired
    model_version_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("model_versions.id", ondelete="SET NULL"))
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)      # 0-100, explained in `explanation`
    # Model/rule confidence in its own signal - NOT P(attack). Documented in threat-detection methodology.
    detector_confidence: Mapped[float | None] = mapped_column(Float)
    explanation: Mapped[dict] = mapped_column(JSONB, nullable=False)      # contributing factors, thresholds, values
    status: Mapped[AlertStatus] = mapped_column(str_enum(AlertStatus, "alert_status"),
                                                default=AlertStatus.NEW, server_default="new", nullable=False)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True),
                                                          ForeignKey("users.id", ondelete="SET NULL"))
    correlation_key: Mapped[str] = mapped_column(String(255), nullable=False)  # rule+entity, used for suppression
    entity_type: Mapped[str | None] = mapped_column(String(32))          # src_ip | username | dst_ip | host
    entity_value: Mapped[str | None] = mapped_column(String(255))
    category: Mapped[str | None] = mapped_column(String(48))             # threat category for dashboards
    group_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True),
                                                       ForeignKey("alerts.id", ondelete="SET NULL"))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolution: Mapped[str | None] = mapped_column(Text)
    history: Mapped[list] = mapped_column(JSONB, default=list, server_default="[]", nullable=False)

    events: Mapped[list["AlertEvent"]] = relationship(back_populates="alert", cascade="all, delete-orphan")

    __table_args__ = (
        Index("uq_alerts_org_short_id", "organization_id", "short_id", unique=True),
        Index("ix_alerts_queue", "organization_id", "status", "severity", "created_at"),
        Index("ix_alerts_assignee_open", "assignee_id",
              postgresql_where="status IN ('new','acknowledged','investigating','escalated')"),
        # Suppression lookup: "is there an open alert for this rule+entity?"
        Index("ix_alerts_entity", "organization_id", "entity_value", "created_at"),
        Index("ix_alerts_correlation_open", "organization_id", "correlation_key",
              postgresql_where="status NOT IN ('resolved','false_positive')"),
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="risk_score_range"),
        CheckConstraint("detector_confidence IS NULL OR detector_confidence BETWEEN 0 AND 1",
                        name="confidence_range"),
        CheckConstraint("last_seen_at >= first_seen_at", name="seen_order"),
        CheckConstraint("occurrence_count >= 1", name="occurrence_positive"),
        CheckConstraint("status NOT IN ('resolved','false_positive') OR resolved_at IS NOT NULL",
                        name="resolved_has_timestamp"),
    )


class AlertEvent(Base):
    """Evidence link: which events triggered/contributed to an alert."""
    __tablename__ = "alert_events"
    alert_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"),
                                                primary_key=True)
    event_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True),
                                                ForeignKey("security_events.id", ondelete="RESTRICT"),
                                                primary_key=True)
    role: Mapped[str] = mapped_column(String(16), default="trigger", server_default="trigger", nullable=False)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    alert: Mapped[Alert] = relationship(back_populates="events")

    __table_args__ = (
        Index("ix_alert_events_event", "event_id"),
        CheckConstraint("role IN ('trigger','context')", name="role_valid"),
    )


class Incident(UUIDPk, Timestamps, OrgScoped, Base):
    __tablename__ = "incidents"
    short_id: Mapped[int] = mapped_column(Integer, nullable=False)        # INC-207
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"), nullable=False)
    status: Mapped[IncidentStatus] = mapped_column(str_enum(IncidentStatus, "incident_status"),
                                                   default=IncidentStatus.NEW, server_default="new", nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True),
                                                            ForeignKey("users.id", ondelete="SET NULL"))
    playbook_key: Mapped[str | None] = mapped_column(String(80))
    checklist: Mapped[list] = mapped_column(JSONB, default=list, server_default="[]", nullable=False)
    evidence_refs: Mapped[list] = mapped_column(JSONB, default=list, server_default="[]", nullable=False)
    resolution_notes: Mapped[str | None] = mapped_column(Text)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    alerts = relationship("Alert", secondary=incident_alerts, lazy="selectin")
    assignments: Mapped[list["IncidentAssignment"]] = relationship(back_populates="incident",
                                                                   cascade="all, delete-orphan")
    notes: Mapped[list["IncidentNote"]] = relationship(back_populates="incident", cascade="all, delete-orphan",
                                                       order_by="IncidentNote.created_at")

    __table_args__ = (
        Index("uq_incidents_org_short_id", "organization_id", "short_id", unique=True),
        Index("ix_incidents_board", "organization_id", "status", "severity"),
        CheckConstraint("status <> 'closed' OR (closed_at IS NOT NULL AND resolution_notes IS NOT NULL)",
                        name="closed_requires_resolution"),
    )


class IncidentAssignment(UUIDPk, Base):
    """Assignment history; the current owner is the row with unassigned_at IS NULL."""
    __tablename__ = "incident_assignments"
    incident_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True),
                                                   ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"),
                                               nullable=False)
    assigned_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True),
                                                             ForeignKey("users.id", ondelete="SET NULL"))
    role: Mapped[str] = mapped_column(String(16), default="lead", server_default="lead", nullable=False)
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    unassigned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    incident: Mapped[Incident] = relationship(back_populates="assignments")

    __table_args__ = (
        Index("uq_incident_one_active_lead", "incident_id", unique=True,
              postgresql_where="unassigned_at IS NULL AND role = 'lead'"),
        Index("ix_incident_assignments_user_active", "user_id", postgresql_where="unassigned_at IS NULL"),
        CheckConstraint("role IN ('lead','support')", name="role_valid"),
    )


class IncidentNote(UUIDPk, Base):
    """Notes + system entries (status changes, alert links) form the incident timeline."""
    __tablename__ = "incident_notes"
    incident_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True),
                                                   ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    author_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True),
                                                        ForeignKey("users.id", ondelete="SET NULL"))
    kind: Mapped[str] = mapped_column(String(16), default="note", server_default="note", nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    data: Mapped[dict] = mapped_column(JSONB, default=dict, server_default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    incident: Mapped[Incident] = relationship(back_populates="notes")

    __table_args__ = (
        Index("ix_incident_notes_timeline", "incident_id", "created_at"),
        CheckConstraint("kind IN ('note','status_change','evidence','system','action')", name="kind_valid"),
    )
