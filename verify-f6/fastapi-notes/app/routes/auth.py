from fastapi import APIRouter

from app.deps import SessionDep
from app.models import User, UserSignup

router = APIRouter(tags=["auth"])


def hash_password(p: str) -> str:
    return "hashed:" + p


@router.post("/signup")
def signup(user_in: UserSignup, session: SessionDep):
    data = user_in.model_dump(exclude={"password"})
    user = User(**user_in.model_dump(exclude={"password"}), hashed_password=hash_password(user_in.password))
    session.add(user)
    session.commit()
    return {"id": user.id, "email": data["email"]}
