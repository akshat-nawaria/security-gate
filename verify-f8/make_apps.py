"""Writes the three fresh apps used to verify Feature 8 (login and session; see EXPECTED.md). Run: python make_apps.py"""
import json
import textwrap
from pathlib import Path

HERE = Path(__file__).parent

A = {
    "package.json": json.dumps({"name": "express-auth", "private": True, "dependencies": {
        "express": "4.21.2", "express-session": "1.18.1", "express-rate-limit": "7.4.1", "jsonwebtoken": "9.0.2",
        "mongoose": "8.9.0"}}, indent=2),
    "models.js": """
const mongoose = require('mongoose');
const User = mongoose.model('User', new mongoose.Schema({ email: String, passwordHash: String }));
const Admin = mongoose.model('Admin', new mongoose.Schema({ email: String, password: String }));
module.exports = { User, Admin };
""",
    "lib/hash.js": """
const crypto = require('crypto');

function hashPassword(pw) {
  return crypto.createHash('sha1').update(pw).digest('hex');
}

module.exports = { hashPassword };
""",
    "config/jwt.js": """
const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET || "supersecret";

function issue(user) {
  return jwt.sign({ id: user._id }, JWT_SECRET, { expiresIn: '1h' });
}

module.exports = { issue, JWT_SECRET };
""",
    "middleware/auth.js": """
const jwt = require('jsonwebtoken');
const { JWT_SECRET } = require('../config/jwt');

function requireAuth(req, res, next) {
  try {
    req.user = jwt.verify(req.headers.authorization || '', JWT_SECRET);
    next();
  } catch (e) {
    res.status(401).end();
  }
}

module.exports = { requireAuth };
""",
    "routes/auth.js": """
const express = require('express');
const { User } = require('../models');
const { hashPassword } = require('../lib/hash');
const { issue } = require('../config/jwt');

const router = express.Router();

router.post('/signup', async (req, res) => {
  const { email, password } = req.body;
  const user = await User.create({ email: String(email), passwordHash: hashPassword(password) });
  res.status(201).json({ id: user._id });
});

router.post('/login', async (req, res) => {
  console.log("login attempt", req.body);
  const { email, password } = req.body;
  const user = await User.findOne({ email: String(email) });
  if (!user || user.passwordHash !== hashPassword(password)) return res.status(401).end();
  req.session.regenerate(() => {
    req.session.userId = user._id;
    res.cookie("token", issue(user), { httpOnly: true });
    res.json({ ok: true });
  });
});

module.exports = router;
""",
    "routes/admin.js": """
const express = require('express');
const { Admin } = require('../models');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.post('/admins', requireAuth, async (req, res) => {
  const { email, password } = req.body;
  await Admin.create({ email, password });
  res.status(201).end();
});

module.exports = router;
""",
    "routes/sso.js": """
const express = require('express');
const router = express.Router();

router.get('/sso/callback', async (req, res) => {
  const profile = await exchangeCode(String(req.query.code));
  req.session.user = profile;
  res.redirect('/dashboard');
});

module.exports = router;
""",
    "routes/reset.js": """
const express = require('express');
const router = express.Router();

router.post('/reset', async (req, res) => {
  const resetCode = Math.floor(100000 + Math.random() * 900000);
  await sendMail(String(req.body.email), `Your code: ${resetCode}`);
  res.json({ sent: true });
});

module.exports = router;
""",
    "routes/invite.js": """
const crypto = require('crypto');
const express = require('express');
const router = express.Router();

router.post('/invite', async (req, res) => {
  const inviteCode = crypto.randomBytes(16).toString('hex');
  res.json({ inviteCode });
});

module.exports = router;
""",
    "server.js": """
const express = require('express');
const session = require('express-session');
const rateLimit = require('express-rate-limit');

const app = express();
app.use(express.json());
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: "lax" },
}));
app.use('/login', rateLimit({ windowMs: 60_000, max: 5, keyGenerator: (req) => req.ip }));
app.use(require('./routes/auth'));
app.use(require('./routes/admin'));
app.use(require('./routes/sso'));
app.use(require('./routes/reset'));
app.use(require('./routes/invite'));
app.listen(3000);
""",
}

B = {
    "package.json": json.dumps({"name": "next-jwt", "private": True, "dependencies": {
        "next": "15.3.2", "react": "19.0.0", "jose": "5.9.6", "jsonwebtoken": "9.0.2", "bcryptjs": "2.4.3",
        "@prisma/client": "6.1.0", "pino": "9.5.0"}}, indent=2),
    "tsconfig.json": json.dumps({"compilerOptions": {"paths": {"@/*": ["./*"]}}}, indent=2),
    "lib/prisma.ts": "import { PrismaClient } from \"@prisma/client\";\nexport const prisma = new PrismaClient();\n",
    "lib/logger.ts": "import pino from \"pino\";\nexport const logger = pino();\n",
    "lib/session.ts": """
import { SignJWT, jwtVerify } from "jose";
import { cookies } from "next/headers";

const secretKey = new TextEncoder().encode(process.env.SESSION_SECRET ?? "dev-session-secret");

export async function createSession(userId: string) {
  const token = await new SignJWT({ userId }).setProtectedHeader({ alg: "HS256" }).setExpirationTime("7d")
    .sign(secretKey);
  (await cookies()).set("session", token, { httpOnly: true, secure: true, sameSite: "lax", path: "/" });
}

export async function readSession(token: string) {
  const { payload } = await jwtVerify(token, secretKey, { algorithms: ["HS256"] });
  return payload;
}
""",
    "lib/otp.ts": """
export function generateOtp() {
  return String(Math.floor(Math.random() * 1_000_000)).padStart(6, "0");
}
""",
    "app/api/login/route.ts": """
import bcrypt from "bcryptjs";
import { prisma } from "@/lib/prisma";
import { logger } from "@/lib/logger";
import { createSession } from "@/lib/session";

export async function POST(request: Request) {
  const { email, password } = await request.json();
  logger.info({ email, password }, "login attempt");
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    return Response.json({ error: "invalid" }, { status: 401 });
  }
  await createSession(user.id);
  return Response.json({ ok: true });
}
""",
    "app/api/reset/route.ts": """
import { prisma } from "@/lib/prisma";

export async function POST(request: Request) {
  const { email } = await request.json();
  const token = crypto.randomUUID();
  await prisma.resetToken.create({ data: { email, token } });
  return Response.json({ sent: true });
}
""",
    "app/api/partner/verify/route.ts": """
import jwt from "jsonwebtoken";

const PARTNER_PUBLIC_KEY = process.env.PARTNER_PUBLIC_KEY!;

export async function POST(request: Request) {
  const { token } = await request.json();
  const claims = jwt.verify(token, PARTNER_PUBLIC_KEY);
  return Response.json({ claims });
}
""",
    "app/api/remember/route.ts": """
import { cookies } from "next/headers";

export async function POST() {
  const t = crypto.randomUUID();
  (await cookies()).set("remember_token", t, { secure: true, maxAge: 60 * 60 * 24 * 30 });
  return Response.json({ ok: true });
}
""",
}

C = {
    "requirements.txt": "fastapi==0.115.0\nsqlmodel==0.0.22\npyjwt==2.10.1\npasslib[bcrypt]==1.7.4\n",
    "app/__init__.py": "",
    "app/routes/__init__.py": "",
    "app/config.py": """
import os

SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-change-me")
ALGORITHM = "HS256"
""",
    "app/models.py": """
from sqlmodel import Field, SQLModel


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str
    password: str | None = None
    hashed_password: str | None = None


class SignupIn(SQLModel):
    email: str
    password: str
""",
    "app/security.py": """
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
""",
    "app/routes/auth.py": """
import logging
import random

from fastapi import APIRouter, Depends, Response
from fastapi.security import OAuth2PasswordRequestForm

from app.models import SignupIn, User
from app.security import create_token, verify_password

router = APIRouter()
logger = logging.getLogger(__name__)


@router.post("/signup")
def signup(body: SignupIn, session=None):
    session.add(User(email=body.email, password=body.password))
    session.commit()
    return {"ok": True}


@router.post("/login")
def login(response: Response, form: OAuth2PasswordRequestForm = Depends(), session=None):
    logger.info("login %s %s", form.username, form.password)
    user = session.query(User).filter(User.email == form.username).first()
    if not user or not verify_password(form.password, user.hashed_password):
        return {"error": "invalid"}
    token = create_token(str(user.id))
    response.set_cookie("access_token", token, httponly=True)
    return {"ok": True}


@router.post("/otp")
def send_otp(email: str):
    otp_code = str(random.randint(100000, 999999))
    return {"sent": bool(otp_code)}
""",
    "app/routes/admin.py": """
from fastapi import APIRouter

from app.models import SignupIn, User
from app.security import get_password_hash

router = APIRouter()


@router.post("/admin/users")
def create_user(body: SignupIn, session=None):
    session.add(User(email=body.email, hashed_password=get_password_hash(body.password)))
    session.commit()
    return {"ok": True}
""",
    "app/main.py": """
from fastapi import FastAPI

from app.routes import admin, auth

app = FastAPI()
app.include_router(auth.router)
app.include_router(admin.router)
""",
}


def write(name: str, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = HERE / name / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")


if __name__ == "__main__":
    write("express-auth", A)
    write("next-jwt", B)
    write("fastapi-auth", C)
    print("wrote express-auth, next-jwt, fastapi-auth in", HERE)
