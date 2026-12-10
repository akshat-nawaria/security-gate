import jwt
from fastapi import APIRouter, Depends, HTTPException, Response
from pwdlib import PasswordHash
from sqlmodel import select

from app.config import JWT_ALGORITHM, JWT_SECRET
from app.deps import SessionDep, rate_limit
from app.models import LoginIn, SignupIn, User

router = APIRouter(prefix="/api/auth", tags=["auth"], dependencies=[Depends(rate_limit)])
password_hash = PasswordHash.recommended()


@router.post("/signup")
def signup(body: SignupIn, session: SessionDep):
    user = User(email=body.email, name=body.name, hashed_password=password_hash.hash(body.password))
    session.add(user)
    session.commit()
    session.refresh(user)
    return {"id": user.id, "email": user.email}


@router.post("/login")
def login(body: LoginIn, response: Response, session: SessionDep):
    user = session.exec(select(User).where(User.email == body.email)).first()
    if not user or not password_hash.verify(body.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Wrong email or password")
    token = jwt.encode({"sub": str(user.id)}, JWT_SECRET, algorithm=JWT_ALGORITHM)
    response.set_cookie("session_token", token, httponly=True, secure=True, samesite="lax")
    return {"ok": True}
