from fastapi import APIRouter
from sqlmodel import text

from app.deps import SessionDep

router = APIRouter(prefix="/api/products", tags=["catalogue"])


@router.get("/search")
def search_products(q: str, session: SessionDep):
    rows = session.exec(
        text("SELECT id, name, price_paise FROM product WHERE name LIKE :pattern"), params={"pattern": f"%{q}%"}
    ).all()
    return [dict(r._mapping) for r in rows]
