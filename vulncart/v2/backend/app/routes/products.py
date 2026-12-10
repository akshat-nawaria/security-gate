from fastapi import APIRouter, HTTPException
from sqlmodel import select

from app.deps import SessionDep
from app.models import Product

router = APIRouter(prefix="/api/products", tags=["catalogue"])


@router.get("")
def list_products(session: SessionDep):
    # the catalogue is public on purpose
    return session.exec(select(Product)).all()


@router.get("/{product_id}")
def get_product(product_id: int, session: SessionDep):
    product = session.get(Product, product_id)
    if not product:
        raise HTTPException(status_code=404, detail="No such product")
    return product
