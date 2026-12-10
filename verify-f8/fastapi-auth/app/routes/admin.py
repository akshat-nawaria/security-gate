from fastapi import APIRouter

from app.models import SignupIn, User
from app.security import get_password_hash

router = APIRouter()


@router.post("/admin/users")
def create_user(body: SignupIn, session=None):
    session.add(User(email=body.email, hashed_password=get_password_hash(body.password)))
    session.commit()
    return {"ok": True}
