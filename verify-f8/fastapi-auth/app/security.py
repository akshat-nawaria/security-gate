import hashlib

import jwt
from passlib.context import CryptContext

from app.config import ALGORITHM, SECRET_KEY

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def legacy_hash(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest()


def create_token(sub: str) -> str:
    return jwt.encode({"sub": sub}, SECRET_KEY, algorithm=ALGORITHM)


def read_token(token: str) -> dict:
    return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
