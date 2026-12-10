from datetime import datetime

from sqlmodel import Field, SQLModel


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str = Field(unique=True)
    name: str = ""
    hashed_password: str
    is_admin: bool = False


class Product(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str
    price_paise: int
    stock: int = 0


class Order(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    customer_id: int = Field(foreign_key="user.id")
    total_paise: int
    status: str = "pending"
    shipping_address: str = ""
    phone: str = ""
    created_at: datetime = Field(default_factory=datetime.utcnow)


class SignupIn(SQLModel):
    email: str
    name: str = ""
    password: str


class LoginIn(SQLModel):
    email: str
    password: str


class ChatIn(SQLModel):
    message: str
