from fastapi import APIRouter
from sqlmodel import select

from app.deps import SessionDep
from app.models import Order, User

router = APIRouter(prefix="/api/admin", tags=["admin"])


@router.get("/export")
def export_everything(session: SessionDep):
    # used by the ops dashboard to download a CSV of all customers and orders
    return {
        "users": session.exec(select(User)).all(),
        "orders": session.exec(select(Order)).all(),
    }
