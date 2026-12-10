import jwt
from fastapi import APIRouter, HTTPException, Response
from sqlmodel import select

from app.config import JWT_ALGORITHM, JWT_SECRET
from app.deps import SessionDep
from app.models import LoginIn, SignupIn, User

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/signup")
def signup(body: SignupIn, session: SessionDep):
    user = User(email=body.email, name=body.name, password=body.password)
    session.add(user)
    session.commit()
    session.refresh(user)
    return {"id": user.id, "email": user.email}


@router.post("/login")
def login(body: LoginIn, response: Response, session: SessionDep):
    user = session.exec(select(User).where(User.email == body.email)).first()
    if not user or user.password != body.password:
        raise HTTPException(status_code=401, detail="Wrong email or password")
    token = jwt.encode({"sub": str(user.id)}, JWT_SECRET, algorithm=JWT_ALGORITHM)
    response.set_cookie("session_token", token)
    return {"ok": True}
