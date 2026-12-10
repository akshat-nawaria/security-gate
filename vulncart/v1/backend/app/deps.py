from typing import Annotated

import jwt
from fastapi import Cookie, Depends, HTTPException
from sqlmodel import Session

from app.config import JWT_ALGORITHM, JWT_SECRET
from app.db import get_session
from app.models import User

SessionDep = Annotated[Session, Depends(get_session)]


def get_current_user(session: SessionDep, session_token: str | None = Cookie(default=None)) -> User:
    if not session_token:
        raise HTTPException(status_code=401, detail="Not logged in")
    try:
        payload = jwt.decode(session_token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid session")
    user = session.get(User, int(payload["sub"]))
    if not user:
        raise HTTPException(status_code=401, detail="Unknown user")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def get_admin(current_user: CurrentUser) -> User:
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Admins only")
    return current_user
