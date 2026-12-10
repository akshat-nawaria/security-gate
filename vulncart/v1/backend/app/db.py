import os

from sqlmodel import Session, create_engine

engine = create_engine(os.getenv("DATABASE_URL", "sqlite:///vulncart.db"))


def get_session():
    with Session(engine) as session:
        yield session
