from fastapi import APIRouter, HTTPException
from sqlmodel import select

from app.deps import CurrentUser, SessionDep
from app.models import Order

router = APIRouter(prefix="/api/orders", tags=["orders"])


@router.get("")
def my_orders(session: SessionDep, current_user: CurrentUser):
    return session.exec(select(Order).where(Order.customer_id == current_user.id)).all()


@router.get("/{order_id}")
def get_order(order_id: int, session: SessionDep, current_user: CurrentUser):
    order = session.get(Order, order_id)
    if not order or order.customer_id != current_user.id:
        raise HTTPException(status_code=404, detail="Order not found")
    return order
