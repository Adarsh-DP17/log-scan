from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..auth import create_access_token, get_current_user, hash_password, require_role, verify_password
from ..database import get_db
from ..services import audit

router = APIRouter(tags=["auth & users"])


@router.post("/auth/token", response_model=schemas.Token)
def login(request: Request, form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.scalar(select(models.User).where(models.User.username == form.username))
    if user is None or not user.is_active or not verify_password(form.password, user.password_hash):
        audit.record(db, "login", username=form.username, request=request, success=False,
                     details={"reason": "bad credentials or inactive user"})
        # Same message for every failure, so attackers can't tell which usernames exist.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Incorrect username or password",
                            headers={"WWW-Authenticate": "Bearer"})
    audit.record(db, "login", user=user, request=request)
    return schemas.Token(access_token=create_access_token(user), role=user.role)


@router.get("/auth/me", response_model=schemas.UserOut)
def me(user: models.User = Depends(get_current_user)):
    return user


@router.post("/users", response_model=schemas.UserOut, status_code=201)
def create_user(body: schemas.UserCreate, request: Request, db: Session = Depends(get_db),
                admin: models.User = Depends(require_role("admin"))):
    if db.scalar(select(models.User).where(models.User.username == body.username)):
        raise HTTPException(409, "Username already exists")
    user = models.User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    db.add(user)
    db.flush()
    audit.record(db, "user_create", user=admin, request=request, resource_type="user",
                 resource_id=user.user_id, details={"username": user.username, "role": user.role})
    return user


@router.get("/users", response_model=list[schemas.UserOut])
def list_users(db: Session = Depends(get_db), _: models.User = Depends(require_role("admin"))):
    return db.scalars(select(models.User).order_by(models.User.created_at)).all()


@router.patch("/users/{user_id}", response_model=schemas.UserOut)
def update_user(user_id: str, body: schemas.UserUpdate, request: Request, db: Session = Depends(get_db),
                admin: models.User = Depends(require_role("admin"))):
    user = db.get(models.User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    if user.user_id == admin.user_id and (body.is_active is False or (body.role and body.role != "admin")):
        raise HTTPException(400, "Admins cannot deactivate or demote themselves")
    changes = body.model_dump(exclude_none=True)
    if "password" in changes:
        user.password_hash = hash_password(changes.pop("password"))
        changes["password"] = "changed"
    for k, v in changes.items():
        if k != "password":
            setattr(user, k, v)
    audit.record(db, "user_update", user=admin, request=request, resource_type="user",
                 resource_id=user.user_id, details=changes)
    return user
