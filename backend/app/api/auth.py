from fastapi import APIRouter, Depends, HTTPException, status
from sqlmodel import Session

from app.core.db import get_session
from app.core.rbac import get_current_user
from app.core.security import create_access_token
from app.models.user import User
from app.modules.commission import service
from app.modules.commission.schemas import LoginRequest, TokenResponse, UserRead

router = APIRouter(prefix="/auth", tags=["auth"])


def to_user_read(u: User) -> UserRead:
    assert u.id is not None
    return UserRead(id=u.id, email=u.email, display_name=u.display_name, role=u.role)


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, session: Session = Depends(get_session)) -> TokenResponse:
    user = service.authenticate(session, body.email, body.password)
    if user is None or user.id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_credentials")
    return TokenResponse(
        access_token=create_access_token(user.id, user.role.value), user=to_user_read(user)
    )


@router.get("/me", response_model=UserRead)
def me(user: User = Depends(get_current_user)) -> UserRead:
    return to_user_read(user)
