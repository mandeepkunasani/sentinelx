"""Shared declarative base, mixins and enums for every SENTINELX table.

Enums are stored as VARCHAR + CHECK constraint (native_enum=False) so new
values can be added with a plain migration instead of ALTER TYPE.
"""
import enum
import uuid
from datetime import datetime

from sqlalchemy import DateTime, Enum, ForeignKey, MetaData, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# Deterministic constraint names -> clean, reviewable Alembic diffs.
NAMING = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)


def str_enum(e: type[enum.Enum], name: str) -> Enum:
    return Enum(e, name=name, native_enum=False, create_constraint=True,
                values_callable=lambda x: [m.value for m in x], length=32)


class UUIDPk:
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


class Timestamps:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(),
                                                 onupdate=func.now(), nullable=False)


class OrgScoped:
    """Every tenant-owned row carries organization_id; all queries filter on it."""
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)


# ---------------------------------------------------------------- enums
class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class SourceType(str, enum.Enum):
    LINUX_SYSLOG = "linux_syslog"
    LINUX_AUTH = "linux_auth"
    WINDOWS_SECURITY = "windows_security"
    WEB_ACCESS = "web_access"
    APPLICATION = "application"
    FIREWALL = "firewall"
    ZEEK = "zeek"
    SURICATA = "suricata"
    NETFLOW = "netflow"


class SourceHealth(str, enum.Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    FAILING = "failing"
    UNKNOWN = "unknown"


class EventCategory(str, enum.Enum):
    AUTHENTICATION = "authentication"
    NETWORK = "network"
    PROCESS = "process"
    FILE = "file"
    WEB = "web"
    IDS = "ids"
    APPLICATION = "application"
    SYSTEM = "system"


class DataOrigin(str, enum.Enum):
    """Spec rule: demo data must be distinguishable from real ingestion."""
    INGESTED = "ingested"
    SYNTHETIC = "synthetic"
    DATASET = "dataset"


class RuleType(str, enum.Enum):
    THRESHOLD = "threshold"
    CORRELATION = "correlation"
    INDICATOR_MATCH = "indicator_match"
    ML = "ml"
    BEHAVIORAL = "behavioral"


class ModelStage(str, enum.Enum):
    CANDIDATE = "candidate"
    VALIDATED = "validated"
    PRODUCTION = "production"
    ARCHIVED = "archived"


class AlertStatus(str, enum.Enum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    ESCALATED = "escalated"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    SUPPRESSED = "suppressed"


class IncidentStatus(str, enum.Enum):
    NEW = "new"
    TRIAGED = "triaged"
    INVESTIGATING = "investigating"
    CONTAINMENT = "containment"
    RESOLUTION = "resolution"
    CLOSED = "closed"


class IndicatorType(str, enum.Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    FILE_SHA256 = "sha256"
    EMAIL = "email"


class NotificationChannel(str, enum.Enum):
    IN_APP = "in_app"
    EMAIL = "email"
