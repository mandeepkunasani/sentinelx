from sqlalchemy.orm import Session


def audit(db: Session, principal, action: str, resource_type: str, resource_id=None, *,
          outcome: str = "success", details: dict | None = None, org_id=None, ip: str | None = None) -> None:
    """Append an audit record in the caller's transaction (commits with the change it describes)."""
    from app.models import AuditLog

    db.add(AuditLog(
        organization_id=org_id or (principal.org_id if principal else None),
        actor_user_id=principal.user_id if principal else None,
        action=action, resource_type=resource_type,
        resource_id=str(resource_id)[:64] if resource_id is not None else None,
        outcome=outcome, ip_address=ip or (principal.ip if principal else None),
        details=details or {},
    ))
