"""Password hashing, JWT tokens and role checks.

Roles, lowest to highest:
  analyst       read cases, evidence and events
  investigator  + create cases, upload evidence, read a case's audit trail
  admin         + manage users, read the full audit log
"""
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from . import models
from .config import settings
from .database import get_db

ROLES = ("analyst", "investigator", "admin")
_RANK = {r: i for i, r in enumerate(ROLES)}
ALGORITHM = "HS256"

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError:
        return False


def create_access_token(user: models.User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.user_id,
        "role": user.role,
        "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_minutes),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM)


def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> models.User:
    unauthorized = HTTPException(
        status.HTTP_401_UNAUTHORIZED, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"}
    )
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        raise unauthorized
    # Look the user up on every request, so deactivating someone takes effect immediately.
    user = db.get(models.User, payload.get("sub"))
    if user is None or not user.is_active:
        raise unauthorized
    return user


def require_role(minimum: str):
    """Dependency factory: require_role("investigator") allows investigators and admins."""
    if minimum not in _RANK:
        raise ValueError(f"Unknown role {minimum!r}")

    def checker(user: models.User = Depends(get_current_user)) -> models.User:
        if _RANK[user.role] < _RANK[minimum]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires role '{minimum}' or higher")
        return user

    return checker
