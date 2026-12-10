"""Writes the three fresh apps used to verify Feature 6 (see EXPECTED.md). Run: python make_apps.py"""
import json
import textwrap
from pathlib import Path

HERE = Path(__file__).parent

A = {
    "requirements.txt": "fastapi==0.115.0\nsqlmodel==0.0.22\n",
    "app/__init__.py": "",
    "app/routes/__init__.py": "",
    "app/main.py": """
from fastapi import FastAPI

from app.routes import admin, auth, notes, projects, tags

app = FastAPI(title="Notes")
app.include_router(notes.router)
app.include_router(tags.router)
app.include_router(projects.router)
app.include_router(auth.router)
app.include_router(admin.router)
""",
    "app/db.py": """
from sqlmodel import Session, create_engine

engine = create_engine("sqlite:///notes.db")


def get_session():
    with Session(engine) as session:
        yield session
""",
    "app/deps.py": """
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from sqlmodel import Session

from app.db import get_session
from app.models import User

oauth2 = OAuth2PasswordBearer(tokenUrl="/login")
SECRET = "change-me"

SessionDep = Annotated[Session, Depends(get_session)]


def get_current_user(session: SessionDep, token: str = Depends(oauth2)) -> User:
    try:
        payload = jwt.decode(token, SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")
    user = session.get(User, payload["sub"])
    if not user:
        raise HTTPException(status_code=401, detail="Unknown user")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def get_admin(current_user: CurrentUser) -> User:
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Admins only")
    return current_user
""",
    "app/models.py": """
from sqlmodel import Field, SQLModel


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str = Field(unique=True)
    hashed_password: str
    is_admin: bool = False


class UserSignup(SQLModel):
    email: str
    password: str
    is_admin: bool = False


class NoteBase(SQLModel):
    title: str
    body: str = ""


class NoteCreate(NoteBase):
    pass


class Note(NoteBase, table=True):
    id: int | None = Field(default=None, primary_key=True)
    owner_id: int = Field(foreign_key="user.id")


class ProjectCreate(SQLModel):
    name: str
    owner_id: int | None = None


class Project(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str
    owner_id: int = Field(foreign_key="user.id")


class Tag(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    label: str
""",
    "app/crud.py": """
from sqlmodel import Session

from app.models import Note


def delete_note(session: Session, note_id: int) -> None:
    note = session.get(Note, note_id)
    if note:
        session.delete(note)
        session.commit()
""",
    "app/routes/notes.py": """
import logging

from fastapi import APIRouter, HTTPException
from sqlmodel import select

from app import crud
from app.deps import CurrentUser, SessionDep
from app.models import Note, NoteCreate

log = logging.getLogger(__name__)
router = APIRouter(tags=["notes"])


@router.get("/notes/")
def list_notes(session: SessionDep, current_user: CurrentUser):
    return session.exec(select(Note).where(Note.owner_id == current_user.id)).all()


@router.get("/notes-export")
def export_notes(session: SessionDep, current_user: CurrentUser):
    return session.exec(select(Note)).all()


@router.get("/notes/{note_id}")
def read_note(note_id: int, session: SessionDep, current_user: CurrentUser):
    note = session.get(Note, note_id)
    if not note:
        raise HTTPException(status_code=404, detail="Note not found")
    return note


@router.put("/notes/{note_id}")
def update_note(note_id: int, note_in: NoteCreate, session: SessionDep, current_user: CurrentUser):
    note = session.get(Note, note_id)
    if not note:
        raise HTTPException(status_code=404, detail="Note not found")
    if note.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="Not your note")
    note.title, note.body = note_in.title, note_in.body
    session.add(note)
    session.commit()
    return note


@router.delete("/notes/{note_id}")
def delete_note(note_id: int, session: SessionDep, current_user: CurrentUser):
    crud.delete_note(session, note_id)
    return {"ok": True}


@router.get("/notes/{note_id}/history")
def note_history(note_id: int, session: SessionDep, current_user: CurrentUser):
    note = session.get(Note, note_id)
    if note.owner_id != current_user.id:
        log.warning("user %s opened note %s owned by someone else", current_user.id, note_id)
    return {"note": note, "history": []}
""",
    "app/routes/tags.py": """
from fastapi import APIRouter

from app.deps import CurrentUser, SessionDep
from app.models import Tag

router = APIRouter(prefix="/tags", tags=["tags"])


@router.get("/{tag_id}")
def read_tag(tag_id: int, session: SessionDep, current_user: CurrentUser):
    return session.get(Tag, tag_id)
""",
    "app/routes/projects.py": """
from fastapi import APIRouter
from sqlmodel import select

from app.deps import CurrentUser, SessionDep
from app.models import Project, ProjectCreate

router = APIRouter(prefix="/projects", tags=["projects"])


@router.post("/")
def create_project(project_in: ProjectCreate, session: SessionDep, current_user: CurrentUser):
    project = Project.model_validate(project_in)
    if project.owner_id is None:
        project.owner_id = current_user.id
    session.add(project)
    session.commit()
    return project


@router.get("/{project_id}")
def read_project(project_id: int, session: SessionDep, current_user: CurrentUser):
    stmt = select(Project).where(Project.id == project_id, Project.owner_id == current_user.id)
    return session.exec(stmt).first()
""",
    "app/routes/auth.py": """
from fastapi import APIRouter

from app.deps import SessionDep
from app.models import User, UserSignup

router = APIRouter(tags=["auth"])


def hash_password(p: str) -> str:
    return "hashed:" + p


@router.post("/signup")
def signup(user_in: UserSignup, session: SessionDep):
    data = user_in.model_dump(exclude={"password"})
    user = User(**user_in.model_dump(exclude={"password"}), hashed_password=hash_password(user_in.password))
    session.add(user)
    session.commit()
    return {"id": user.id, "email": data["email"]}
""",
    "app/routes/admin.py": """
from fastapi import APIRouter, Depends

from app.deps import SessionDep, get_admin
from app.models import Note

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(get_admin)])


@router.get("/notes/{note_id}")
def admin_read_note(note_id: int, session: SessionDep):
    return session.get(Note, note_id)
""",
}

AUTHJS = """
import NextAuth from "next-auth";
import GitHub from "next-auth/providers/github";

export const { handlers, auth, signIn, signOut } = NextAuth({ providers: [GitHub] });
"""

B = {
    "package.json": json.dumps({"name": "invoices", "dependencies": {
        "next": "15.3.2", "react": "19.0.0", "next-auth": "5.0.0-beta.25", "@prisma/client": "6.1.0"}}, indent=2),
    "tsconfig.json": '{ "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["./*"] } } }',
    "auth.ts": AUTHJS,
    "prisma/schema.prisma": """
generator client {
  provider = "prisma-client-js"
}

datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}

model User {
  id       String    @id @default(cuid())
  email    String    @unique
  name     String?
  role     String    @default("USER")
  invoices Invoice[]
}

model Invoice {
  id       String    @id @default(cuid())
  amount   Int
  paid     Boolean   @default(false)
  userId   String
  user     User      @relation(fields: [userId], references: [id])
  payments Payment[]
}

model Payment {
  id        String  @id @default(cuid())
  amount    Int
  invoiceId String
  invoice   Invoice @relation(fields: [invoiceId], references: [id])
}

model Plan {
  id    String @id
  name  String
  price Int
}
""",
    "lib/prisma.ts": """
import { PrismaClient } from "@prisma/client";

export const prisma = new PrismaClient();
""",
    "lib/data.ts": """
import { prisma } from "@/lib/prisma";

export async function deleteInvoice(invoiceId: string) {
  return prisma.invoice.delete({ where: { id: invoiceId } });
}
""",
    "app/api/auth/[...nextauth]/route.ts": 'export { GET, POST } from "@/auth";\n'.replace(
        'export { GET, POST } from "@/auth";', 'import { handlers } from "@/auth";\nexport const { GET, POST } = handlers;'),
    "app/api/invoices/route.ts": """
import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function GET() {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const invoices = await prisma.invoice.findMany({ where: { userId: session.user.id } });
  return NextResponse.json(invoices);
}
""",
    "app/api/invoices/[id]/route.ts": """
import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
import { deleteInvoice } from "@/lib/data";

type Ctx = { params: Promise<{ id: string }> };

export async function GET(_req: Request, { params }: Ctx) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  const invoice = await prisma.invoice.findUnique({ where: { id }, include: { payments: true } });
  if (!invoice) return NextResponse.json({ error: "Not found" }, { status: 404 });
  return NextResponse.json(invoice);
}

export async function PATCH(req: Request, { params }: Ctx) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  const existing = await prisma.invoice.findFirst({ where: { id, userId: session.user.id } });
  if (!existing) return NextResponse.json({ error: "Not found" }, { status: 404 });
  const { amount } = await req.json();
  const invoice = await prisma.invoice.update({ where: { id: existing.id }, data: { amount } });
  return NextResponse.json(invoice);
}

export async function DELETE(_req: Request, { params }: Ctx) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  await deleteInvoice(id);
  return new NextResponse(null, { status: 204 });
}
""",
    "app/api/payments/[id]/route.ts": """
import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  const payment = await prisma.payment.findUnique({ where: { id }, include: { invoice: true } });
  if (!payment || payment.invoice.userId !== session.user.id) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }
  return NextResponse.json(payment);
}
""",
    "app/api/plans/[id]/route.ts": """
import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  return NextResponse.json(await prisma.plan.findUnique({ where: { id } }));
}
""",
    "app/api/account/route.ts": """
import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const body = await req.json();
  const user = await prisma.user.update({ where: { id: session.user.id }, data: body });
  return NextResponse.json(user);
}
""",
    "app/api/admin/invoices/[id]/route.ts": """
import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  if (session.user.role !== "ADMIN") return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  const { id } = await params;
  return NextResponse.json(await prisma.invoice.findUnique({ where: { id } }));
}
""",
    "app/actions.ts": """
"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function markPaid(invoiceId: string) {
  const session = await auth();
  if (!session?.user) throw new Error("Unauthorized");
  await prisma.invoice.update({ where: { id: invoiceId }, data: { paid: true } });
  revalidatePath("/invoices");
}
""",
}

C = {
    "package.json": json.dumps({"name": "docs", "dependencies": {
        "next": "15.3.2", "react": "19.0.0", "@clerk/nextjs": "6.9.0", "drizzle-orm": "0.38.0"}}, indent=2),
    "tsconfig.json": '{ "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["./*"] } } }',
    "lib/db/schema.ts": """
import { pgTable, text, timestamp, uuid } from "drizzle-orm/pg-core";

export const users = pgTable("users", {
  id: text("id").primaryKey(),
  email: text("email").notNull(),
});

export const docs = pgTable("docs", {
  id: uuid("id").defaultRandom().primaryKey(),
  title: text("title").notNull(),
  body: text("body").default(""),
  ownerId: text("owner_id").notNull().references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
});

export const comments = pgTable("comments", {
  id: uuid("id").defaultRandom().primaryKey(),
  docId: uuid("doc_id").notNull().references(() => docs.id),
  body: text("body").notNull(),
});
""",
    "lib/db/index.ts": """
import { drizzle } from "drizzle-orm/node-postgres";
import * as schema from "./schema";

export const db = drizzle(process.env.DATABASE_URL!, { schema });
""",
    "lib/db/queries.ts": """
import { eq } from "drizzle-orm";
import { db } from "@/lib/db";
import { docs } from "@/lib/db/schema";

export async function getDocById(id: string) {
  const [doc] = await db.select().from(docs).where(eq(docs.id, id));
  return doc;
}
""",
    "app/api/docs/[id]/route.ts": """
import { auth } from "@clerk/nextjs/server";
import { and, eq } from "drizzle-orm";
import { db } from "@/lib/db";
import { docs } from "@/lib/db/schema";
import { getDocById } from "@/lib/db/queries";

type Ctx = { params: Promise<{ id: string }> };

export async function GET(_req: Request, { params }: Ctx) {
  const { userId } = await auth();
  if (!userId) return new Response("Unauthorized", { status: 401 });
  const { id } = await params;
  const [doc] = await db.select().from(docs).where(eq(docs.id, id));
  return Response.json(doc ?? null);
}

export async function PUT(req: Request, { params }: Ctx) {
  const { userId } = await auth();
  if (!userId) return new Response("Unauthorized", { status: 401 });
  const { id } = await params;
  const { title, body } = await req.json();
  await db.update(docs).set({ title, body }).where(and(eq(docs.id, id), eq(docs.ownerId, userId)));
  return new Response(null, { status: 204 });
}

export async function DELETE(_req: Request, { params }: Ctx) {
  const { userId } = await auth();
  if (!userId) return new Response("Unauthorized", { status: 401 });
  const { id } = await params;
  const doc = await getDocById(id);
  if (!doc || doc.ownerId !== userId) return new Response("Forbidden", { status: 403 });
  await db.delete(docs).where(eq(docs.id, id));
  return new Response(null, { status: 204 });
}
""",
    "app/api/comments/[id]/route.ts": """
import { auth } from "@clerk/nextjs/server";
import { eq } from "drizzle-orm";
import { db } from "@/lib/db";
import { comments } from "@/lib/db/schema";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { userId } = await auth();
  if (!userId) return new Response("Unauthorized", { status: 401 });
  const { id } = await params;
  const comment = await db.query.comments.findFirst({ where: eq(comments.id, id) });
  return Response.json(comment ?? null);
}
""",
    "app/docs/actions.ts": """
"use server";

import { auth } from "@clerk/nextjs/server";
import { eq } from "drizzle-orm";
import { db } from "@/lib/db";
import { docs } from "@/lib/db/schema";

export async function renameDoc(id: string, title: string) {
  const { userId } = await auth();
  if (!userId) throw new Error("Unauthorized");
  await db.update(docs).set({ title }).where(eq(docs.id, id));
}
""",
}


def write(name: str, files: dict[str, str]) -> None:
    for rel, text in files.items():
        p = HERE / name / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")


if __name__ == "__main__":
    write("fastapi-notes", A)
    write("next-prisma-invoices", B)
    write("next-drizzle-docs", C)
    print("wrote fastapi-notes, next-prisma-invoices, next-drizzle-docs")
