from sqlmodel import Field, SQLModel


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str
    password: str | None = None
    hashed_password: str | None = None


class SignupIn(SQLModel):
    email: str
    password: str
