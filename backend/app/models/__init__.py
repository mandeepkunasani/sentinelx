"""Importing this package registers every table on Base.metadata (Alembic relies on it)."""
from app.models.base import Base  # noqa: F401
from app.models.detection import DetectionModel, DetectionRule, ModelVersion  # noqa: F401
from app.models.identity import AuditLog, Organization, Permission, Role, User, UserSession  # noqa: F401
from app.models.intel import Notification, ThreatIndicator, ThreatSource  # noqa: F401
from app.models.response import Alert, AlertEvent, Incident, IncidentAssignment, IncidentNote  # noqa: F401
from app.models.telemetry import NetworkEvent, SecurityEvent, SecuritySource  # noqa: F401
from app.models.ops import DeadLetter, EntityBaseline, ModelMonitoringSnapshot, OrgCounter  # noqa: F401
