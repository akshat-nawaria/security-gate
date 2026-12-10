from typing import Literal

from fastapi import APIRouter, HTTPException
from sqlalchemy import text

from app import crud
from app.db import SessionDep, cursor

router = APIRouter()
SORTS = {"title", "price", "created_at"}


@router.get("/items/search")
def search_items(q: str, session: SessionDep):
    return session.exec(text(f"SELECT * FROM item WHERE title LIKE '%{q}%'")).all()


@router.get("/items/by-id/{item_id}")
def item_by_id(item_id: int, session: SessionDep):
    return session.exec(text(f"SELECT * FROM item WHERE id = {item_id}")).first()


@router.get("/items/sorted")
def sorted_items(sort: str, session: SessionDep):
    if sort not in SORTS:
        raise HTTPException(status_code=400, detail="bad sort")
    return session.exec(text(f"SELECT * FROM item ORDER BY {sort}")).all()


@router.get("/reports/legacy")
def legacy_report(name: str):
    cursor.execute("SELECT * FROM report WHERE name = '%s'" % name)
    return cursor.fetchall()


@router.get("/notes/search")
def search_notes(term: str, session: SessionDep):
    return crud.find_notes(session, term)


@router.get("/export")
def export(kind: Literal["csv", "json"], session: SessionDep):
    return session.exec(text(f"SELECT * FROM export_{kind}")).all()
