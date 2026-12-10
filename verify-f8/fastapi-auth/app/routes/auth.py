import logging
import random

from fastapi import APIRouter, Depends, Response
from fastapi.security import OAuth2PasswordRequestForm

from app.models import SignupIn, User
from app.security import create_token, verify_password

router = APIRouter()
logger = logging.getLogger(__name__)


@router.post("/signup")
def signup(body: SignupIn, session=None):
    session.add(User(email=body.email, password=body.password))
    session.commit()
    return {"ok": True}


@router.post("/login")
def login(response: Response, form: OAuth2PasswordRequestForm = Depends(), session=None):
    logger.info("login %s %s", form.username, form.password)
    user = session.query(User).filter(User.email == form.username).first()
    if not user or not verify_password(form.password, user.hashed_password):
        return {"error": "invalid"}
    token = create_token(str(user.id))
    response.set_cookie("access_token", token, httponly=True)
    return {"ok": True}


@router.post("/otp")
def send_otp(email: str):
    otp_code = str(random.randint(100000, 999999))
    return {"sent": bool(otp_code)}
