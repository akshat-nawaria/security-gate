"""Writes the three fresh apps used to verify Feature 7 (injection; see EXPECTED.md). Run: python make_apps.py"""
import json
import textwrap
from pathlib import Path

HERE = Path(__file__).parent

A = {
    "requirements.txt": "fastapi==0.115.0\nsqlmodel==0.0.22\nhttpx==0.27.0\npyyaml==6.0.2\n",
    "app/__init__.py": "",
    "app/routes/__init__.py": "",
    "app/main.py": """
from fastapi import FastAPI

from app.routes import files, items, tools

app = FastAPI(title="Tools")
app.include_router(items.router)
app.include_router(tools.router)
app.include_router(files.router)
""",
    "app/db.py": """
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
""",
    "app/crud.py": """
from sqlalchemy import text


def find_notes(session, term: str):
    # "quick" search the AI wrote
    return session.exec(text("SELECT * FROM note WHERE body LIKE '%" + term + "%'")).all()
""",
    "app/routes/items.py": """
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
""",
    "app/routes/tools.py": """
import subprocess

import yaml
from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

router = APIRouter()


class PingIn(BaseModel):
    host: str


class ConvertIn(BaseModel):
    filename: str


class CalcIn(BaseModel):
    expr: str


@router.post("/tools/ping")
def ping(body: PingIn):
    out = subprocess.run(f"ping -c 1 {body.host}", shell=True, capture_output=True, text=True)
    return {"output": out.stdout}


@router.post("/tools/convert")
def convert(body: ConvertIn):
    subprocess.run(["convert", body.filename, "out.png"], check=True)
    return {"ok": True}


@router.post("/calc")
def calc(body: CalcIn):
    return {"result": eval(body.expr)}


@router.post("/import")
async def import_config(request: Request):
    data = yaml.load(await request.body())
    return {"keys": list(data)}


@router.get("/go")
def go(next: str):
    return RedirectResponse(next)


@router.get("/go/settings")
def go_settings(tab: str):
    return RedirectResponse(f"/settings/{tab}")
""",
    "app/routes/files.py": """
import os

import httpx
from fastapi import APIRouter
from fastapi.responses import FileResponse

router = APIRouter()
UPLOAD_DIR = "/srv/uploads"


@router.get("/files/{name}")
def get_file(name: str):
    return FileResponse(os.path.join(UPLOAD_DIR, name))


@router.get("/files/safe/{name}")
def get_file_safe(name: str):
    return FileResponse(os.path.join(UPLOAD_DIR, os.path.basename(name)))


@router.get("/preview")
async def preview(url: str):
    r = httpx.get(url, timeout=5)
    return {"status": r.status_code, "body": r.text[:500]}


@router.get("/weather")
async def weather(city: str):
    r = httpx.get(f"https://api.weather.example.com/v1/{city}")
    return r.json()
""",
}

B = {
    "package.json": json.dumps({"name": "next-shop", "private": True,
                                "dependencies": {"next": "15.3.2", "react": "19.0.0", "@prisma/client": "6.1.0",
                                                 "zod": "3.24.1"}}, indent=2),
    "tsconfig.json": json.dumps({"compilerOptions": {"paths": {"@/*": ["./*"]}}}, indent=2),
    "lib/prisma.ts": """
import { PrismaClient } from "@prisma/client";
export const prisma = new PrismaClient();
""",
    "app/api/products/search/route.ts": """
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams.get("q") ?? "";
  const rows = await prisma.$queryRawUnsafe(
    `SELECT id, name, price FROM "Product" WHERE name ILIKE '%${q}%' LIMIT 20`
  );
  return NextResponse.json(rows);
}
""",
    "app/api/products/route.ts": """
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams.get("q") ?? "";
  const rows = await prisma.$queryRaw`SELECT id, name FROM "Product" WHERE name ILIKE ${"%" + q + "%"}`;
  return NextResponse.json(rows);
}
""",
    "app/api/track/route.ts": """
import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function POST(request: Request) {
  const ip = request.headers.get("x-forwarded-for") ?? "0.0.0.0";
  await prisma.$executeRawUnsafe(`INSERT INTO "Visit" (ip) VALUES ('${ip}')`);
  return NextResponse.json({ ok: true });
}
""",
    "app/api/export/route.ts": """
import { NextResponse } from "next/server";
import { exec } from "child_process";

export async function POST(request: Request) {
  const body = await request.json();
  exec(`zip -r /tmp/export.zip ./exports/${body.folder}`);
  return NextResponse.json({ started: true });
}
""",
    "app/api/avatar/route.ts": """
import { readFile } from "fs/promises";
import { join } from "path";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const file = searchParams.get("file") ?? "default.png";
  const data = await readFile(join(process.cwd(), "avatars", file));
  return new Response(data);
}
""",
    "app/api/avatar-safe/route.ts": """
import { readFile } from "fs/promises";
import { basename, join } from "path";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const file = basename(searchParams.get("file") ?? "default.png");
  const data = await readFile(join(process.cwd(), "avatars", file));
  return new Response(data);
}
""",
    "app/api/preview/route.ts": """
import { NextResponse } from "next/server";

export async function POST(request: Request) {
  const { url } = await request.json();
  const res = await fetch(url);
  const html = await res.text();
  const title = html.match(/<title>(.*?)<\\/title>/)?.[1] ?? "";
  return NextResponse.json({ title });
}
""",
    "app/api/rates/route.ts": """
import { NextResponse } from "next/server";

const RATES_API = process.env.RATES_API!;

export async function GET(request: Request) {
  const base = new URL(request.url).searchParams.get("base") ?? "USD";
  const res = await fetch(`${RATES_API}/latest?base=${base}`);
  return NextResponse.json(await res.json());
}
""",
    "lib/calc.ts": """
import { z } from "zod";
export const calcSchema = z.object({ a: z.number(), b: z.number(), op: z.enum(["+", "-", "*"]) });
""",
    "app/api/calc/route.ts": """
import { NextResponse } from "next/server";
import { calcSchema } from "@/lib/calc";

export async function POST(request: Request) {
  const { a, b, op } = calcSchema.parse(await request.json());
  return NextResponse.json({ result: eval(`${a} ${op} ${b}`) });
}
""",
    "app/auth/callback/route.ts": """
import { NextResponse } from "next/server";

export async function GET(request: Request) {
  const next = new URL(request.url).searchParams.get("next") ?? "/";
  return NextResponse.redirect(new URL(next, request.url));
}
""",
    "app/auth/done/route.ts": """
import { NextResponse } from "next/server";

export async function GET(request: Request) {
  const tab = new URL(request.url).searchParams.get("tab") ?? "home";
  return NextResponse.redirect(new URL(`/dashboard/${tab}`, request.url));
}
""",
    "app/actions.ts": """
"use server";
import { exec } from "child_process";
import { redirect } from "next/navigation";

export async function runReport(name: string) {
  exec(`./bin/report ${name}`);
}

export async function goBack(path: string) {
  redirect(path);
}
""",
    "app/go/page.tsx": """
import { redirect } from "next/navigation";

export default async function GoPage({ searchParams }: { searchParams: Promise<{ to?: string }> }) {
  const { to } = await searchParams;
  redirect(to ?? "/");
}
""",
    "app/login/LoginForm.tsx": """
"use client";
import { useSearchParams } from "next/navigation";

export default function LoginForm() {
  const searchParams = useSearchParams();
  const next = searchParams.get("next");

  async function onSubmit() {
    await fetch("/api/login", { method: "POST" });
    if (next) {
      window.location.href = next;
    }
  }
  return <form action={onSubmit}><button>Sign in</button></form>;
}
""",
    "app/account/Back.tsx": """
"use client";
import { useRouter, useSearchParams } from "next/navigation";

export function Back() {
  const router = useRouter();
  const back = useSearchParams().get("back") ?? "/";
  const go = () => {
    if (back.startsWith("/") && !back.startsWith("//")) {
      router.push(back);
    }
  };
  return <button onClick={go}>Back</button>;
}
""",
}

C = {
    "package.json": json.dumps({"name": "express-mongo", "private": True,
                                "dependencies": {"express": "4.21.2", "mongoose": "8.9.0", "axios": "1.7.9"}},
                               indent=2),
    "models.js": """
const mongoose = require('mongoose');
const User = mongoose.model('User', new mongoose.Schema({ email: String, password: String, role: String }));
const Product = mongoose.model('Product', new mongoose.Schema({ name: String, price: Number }));
module.exports = { User, Product };
""",
    "auth.js": """
const jwt = require('jsonwebtoken');

function requireAdmin(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
  } catch (e) {
    return res.status(401).json({ error: 'login required' });
  }
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'admins only' });
  next();
}

module.exports = { requireAdmin };
""",
    "server.js": """
const express = require('express');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const axios = require('axios');
const { User, Product } = require('./models');
const { requireAdmin } = require('./auth');

const app = express();
app.use(express.json());

app.post('/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  if (!user) return res.status(401).json({ error: 'bad login' });
  res.json({ id: user._id });
});

app.post('/login-safe', async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email), password: String(req.body.password) });
  if (!user) return res.status(401).json({ error: 'bad login' });
  res.json({ id: user._id });
});

app.get('/users/:id', async (req, res) => {
  res.json(await User.findById(req.params.id));
});

app.get('/products', async (req, res) => {
  res.json(await Product.find({ $where: `this.price < ${req.query.max}` }));
});

app.get('/products/cheap', async (req, res) => {
  res.json(await Product.find({ $where: 'this.price < ' + Number(req.query.max) }));
});

app.get('/download', (req, res) => {
  res.download(path.join(__dirname, 'files', req.query.name));
});

app.get('/download-safe', (req, res) => {
  const name = req.query.name;
  if (name.includes('..') || name.includes('/')) return res.status(400).send('bad name');
  res.download(path.join(__dirname, 'files', name));
});

app.get('/logs/:file', (req, res) => {
  fs.createReadStream('logs/' + req.params.file).pipe(res);
});

app.get('/redirect', (req, res) => {
  res.redirect(req.query.url);
});

app.get('/redirect-weak', (req, res) => {
  const url = req.query.url;
  if (url.startsWith('/')) {
    return res.redirect(url);
  }
  res.redirect('/');
});

app.get('/redirect-ok', (req, res) => {
  const url = req.query.url;
  if (url.startsWith('/') && !url.startsWith('//')) {
    return res.redirect(url);
  }
  res.redirect('/');
});

app.post('/hooks/test', async (req, res) => {
  const r = await axios.post(req.body.callbackUrl, { ping: true });
  res.json({ status: r.status });
});

app.get('/stock', async (req, res) => {
  const r = await axios.get('https://stock.example.com/q/' + req.query.symbol);
  res.json(r.data);
});

app.post('/admin/eval', requireAdmin, (req, res) => {
  res.json({ result: vm.runInNewContext(req.body.code) });
});

app.listen(3000);
""",
}


def write(name: str, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = HERE / name / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")


if __name__ == "__main__":
    write("fastapi-tools", A)
    write("next-shop", B)
    write("express-mongo", C)
    print("wrote fastapi-tools, next-shop, express-mongo in", HERE)
