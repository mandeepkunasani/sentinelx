"""Single source of truth for permissions and the five system roles (Phase 3).

The backend enforces these on every sensitive route via `require(permission)`
(added in Phase 3). The frontend only hides buttons; it never decides access.
"""
from sqlalchemy import select
from sqlalchemy.orm import Session

PERMISSIONS: dict[str, str] = {
    "events:read": "Search and view security events",
    "events:ingest": "Submit events through ingestion APIs",
    "events:export": "Export investigation reports",
    "alerts:read": "View alerts",
    "alerts:write": "Acknowledge, assign, comment on, resolve alerts",
    "incidents:read": "View incidents",
    "incidents:write": "Create and update incidents, notes, checklists",
    "incidents:close": "Close incidents",
    "playbooks:execute": "Run authorized response actions",
    "rules:read": "View detection rules",
    "rules:write": "Create and edit detection rules",
    "models:read": "View detection models and evaluations",
    "models:approve": "Approve or roll back model versions",
    "intel:read": "View threat indicators",
    "intel:write": "Manage threat feeds and indicators",
    "sources:read": "View ingestion sources and health",
    "sources:write": "Configure ingestion sources",
    "users:read": "View users",
    "users:write": "Create, disable and change roles of users",
    "roles:write": "Create and edit custom roles",
    "audit:read": "Read audit logs",
    "org:admin": "Organization-level settings",
    "system:admin": "Platform-wide administration",
}

_READ_ALL = [p for p in PERMISSIONS if p.endswith(":read")]

SYSTEM_ROLES: dict[str, list[str]] = {
    "super_admin": list(PERMISSIONS),
    "security_admin": [p for p in PERMISSIONS if p not in ("system:admin",)],
    "soc_analyst": _READ_ALL + ["alerts:write", "incidents:write", "events:export"],
    "security_investigator": _READ_ALL + ["alerts:write", "incidents:write", "incidents:close",
                                          "events:export", "playbooks:execute"],
    "read_only_auditor": _READ_ALL,
}


def seed_rbac(db: Session) -> None:
    """Idempotent: safe to run on every deploy."""
    from app.models import Permission, Role

    existing = {p.code: p for p in db.scalars(select(Permission))}
    for code, desc in PERMISSIONS.items():
        if code not in existing:
            existing[code] = Permission(code=code, description=desc)
            db.add(existing[code])
    db.flush()

    for name, perms in SYSTEM_ROLES.items():
        role = db.scalar(select(Role).where(Role.name == name, Role.organization_id.is_(None)))
        if role is None:
            role = Role(name=name, is_system=True, description=name.replace("_", " ").title())
            db.add(role)
        role.permissions = [existing[p] for p in perms]
    db.commit()
