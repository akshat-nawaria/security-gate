import sqlite3
from typing import Annotated

from fastapi import Depends
from sqlmodel import Session, create_engine

engine = create_engine("sqlite:///tools.db")
legacy = sqlite3.connect("legacy.db", check_same_thread=False)
cursor = legacy.cursor()


def get_session():
    with Session(engine) as session:
        yield session


SessionDep = Annotated[Session, Depends(get_session)]
