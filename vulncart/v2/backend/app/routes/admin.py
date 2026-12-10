from fastapi import APIRouter, Depends
from sqlmodel import select

from app.deps import SessionDep, get_admin
from app.models import Order, User

router = APIRouter(prefix="/api/admin", tags=["admin"], dependencies=[Depends(get_admin)])


@router.get("/export")
def export_everything(session: SessionDep):
    return {
        "users": [{"id": u.id, "email": u.email, "name": u.name} for u in session.exec(select(User)).all()],
        "orders": session.exec(select(Order)).all(),
    }
