"""Write audit-trail entries. Call record() for every important user action, allowed or denied."""
from fastapi import Request
from sqlalchemy.orm import Session

from .. import models


def record(
    db: Session,
    action: str,
    *,
    user: models.User | None = None,
    username: str | None = None,
    request: Request | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    case_id: str | None = None,
    success: bool = True,
    details: dict | None = None,
    commit: bool = True,
) -> None:
    db.add(
        models.AuditLog(
            user_id=user.user_id if user else None,
            username=user.username if user else username,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            case_id=case_id,
            client_ip=request.client.host if request and request.client else None,
            success=success,
            details=details,
        )
    )
    if commit:
        db.commit()
