"""Feature 6: per-record access (IDOR). Each test is a tiny app: a schema, a route, and what it should report.

Schema shapes -> owned tables; JS (Next.js, Express) and Python (FastAPI) lookups -> verdicts; the three rules;
the map's ACCESS column. Answer keys on real apps live in test_answer_keys.py (network)."""

from __future__ import annotations

import json
import re
import textwrap
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from scanner.cli.main import app
from scanner.engine.access.schema import SCHEMA_PATH, norm, owned_tables
from scanner.engine.appmodel.build import build_app_model
from scanner.engine.checks.routes import check_routes
from scanner.engine.inventory.classify import language_of
from scanner.shared.appmodel import AppModel, DataAccess, Route
from scanner.shared.findings import Finding


def build(files: dict[str, str]) -> AppModel:
    src = {p: textwrap.dedent(t).lstrip("\n") for p, t in files.items()}
    schema = {p: t for p, t in src.items() if p.endswith((".prisma", ".sql")) or SCHEMA_PATH.search(p)}
    code = [(p, language_of(p)) for p in src if not p.endswith((".prisma", ".sql"))]
    nxt = ["."] if any((p.startswith("app/") and "/route." in p) or p.startswith("app/actions") for p in src) else []
    return build_app_model(code, src.get, ["."], next_roots=nxt, schema_texts=schema,
                           configs={"tsconfig.json": '{"compilerOptions":{"paths":{"@/*":["./*"]}}}'})


def access_findings(m: AppModel) -> list[Finding]:
    return [f for f in check_routes(m) if f.rule_id.startswith("access.")]


def rule_ids(m: AppModel) -> list[str]:
    return sorted(f.rule_id for f in access_findings(m))


def one(m: AppModel, rule: str) -> Finding:
    hits = [f for f in access_findings(m) if f.rule_id == rule]
    assert len(hits) == 1, [(f.rule_id, f.title) for f in access_findings(m)]
    return hits[0]


def r_of(m: AppModel, method: str, path: str) -> Route:
    hits = [r for r in m.routes if r.methods[0] == method and r.path == path]
    assert hits, [(r.methods[0], r.path) for r in m.routes]
    return hits[0]


def lookups(m: AppModel, method: str, path: str) -> list[DataAccess]:
    return r_of(m, method, path).data_access


# ================================================================================================ schemas
PRISMA = """
model User {
  id     String  @id
  email  String  @unique
  role   String  @default("USER")
  orders Order[]
}
model Order {
  id     String @id
  total  Int
  userId String
  user   User   @relation(fields: [userId], references: [id])
  items  OrderItem[]
}
model OrderItem {
  id      String @id
  orderId String
  order   Order  @relation(fields: [orderId], references: [id])
}
model Product {
  id    String @id
  name  String
}
"""


def test_prisma_owner_relation_and_public_tables() -> None:
    ot = owned_tables({"prisma/schema.prisma": PRISMA})
    assert ot["order"].owner_field == "userId" and ot["order"].source.line == 11   # PRISMA starts with a newline
    assert ot["orderitem"].owner_field == "order.userId" and ot["orderitem"].confidence == "medium"
    assert ot["user"].owner_field == "(self)" and ot["user"].privileged_fields == ["role"]
    assert "product" not in ot


def test_prisma_relation_to_user_with_odd_column_name() -> None:
    ot = owned_tables({"schema.prisma": """
model User { id String @id }
model Post {
  id      String @id
  writer  String
  owner   User   @relation(fields: [writer], references: [id])
}
"""})
    assert ot["post"].owner_field == "writer"


def test_drizzle_references_and_owner_names() -> None:
    ot = owned_tables({"lib/db/schema.ts": """
import { pgTable, uuid, text } from "drizzle-orm/pg-core";
export const user = pgTable("User", { id: uuid("id").primaryKey(), email: text("email") });
export const document = pgTable("Document", {
  id: uuid("id").primaryKey(),
  ownedBy: uuid("ownedBy").notNull().references(() => user.id),
  title: text("title"),
});
export const note = pgTable("Note", { id: uuid("id"), userId: uuid("userId") });
export const tag = pgTable("Tag", { id: uuid("id"), label: text("label") });
"""})
    assert ot["document"].owner_field == "ownedBy"
    assert ot["note"].owner_field == "userId"
    assert "tag" not in ot


def test_sqlmodel_foreign_key_and_inherited_table_flag() -> None:
    ot = owned_tables({"app/models.py": '''
import uuid
from sqlmodel import Field, SQLModel
class ItemBase(SQLModel):
    title: str
class Item(ItemBase, table=True):
    id: uuid.UUID = Field(primary_key=True)
    owner_id: uuid.UUID = Field(foreign_key="user.id")
class User(SQLModel, table=True):
    id: uuid.UUID = Field(primary_key=True)
    is_superuser: bool = False
'''})
    assert ot["item"].owner_field == "owner_id"
    assert ot["user"].privileged_fields == ["is_superuser"]


def test_sqlalchemy_tablename_and_foreign_key() -> None:
    ot = owned_tables({"models.py": '''
from sqlalchemy import Column, ForeignKey, Integer
class Invoice(Base):
    __tablename__ = "invoices"
    id = Column(Integer, primary_key=True)
    customer = Column(Integer, ForeignKey("accounts.id"))
'''})
    assert ot["invoice"].owner_field == "customer"


def test_mongoose_ref_to_user() -> None:
    ot = owned_tables({"models/note.js": """
const mongoose = require("mongoose");
const noteSchema = new mongoose.Schema({ body: String, writer: { type: mongoose.Schema.Types.ObjectId, ref: "User" } });
module.exports = mongoose.model("Note", noteSchema);
"""})
    assert ot["note"].owner_field == "writer"


def test_sequelize_class_and_define() -> None:
    ot = owned_tables({"models/basket.ts": """
class Basket extends Model { declare UserId: number; declare coupon: string }
""", "models/card.js": """
sequelize.define("Card", { fullName: { type: DataTypes.STRING }, UserId: { type: DataTypes.INTEGER } })
"""})
    assert ot["basket"].owner_field == "UserId"
    assert ot["card"].owner_field == "UserId"


def test_sql_migration_references_users() -> None:
    ot = owned_tables({"supabase/migrations/001.sql": """
create table public.subscriptions (
  id text primary key,
  user_id uuid references auth.users not null,
  status text
);
create table products (id text primary key, name text);
"""})
    assert ot["subscription"].owner_field == "user_id"
    assert "product" not in ot


def test_relation_by_column_name_when_undeclared() -> None:
    ot = owned_tables({"models/basketitem.ts": "class BasketItem extends Model { declare BasketId: number }",
                       "models/basket.ts": "class Basket extends Model { declare UserId: number }"})
    assert ot["basketitem"].owner_field == "BasketId.UserId"


@pytest.mark.parametrize("name,want", [("Orders", "order"), ("BasketModel", "basket"), ("categories", "category"),
                                       ('"public"."users"', "user"), ("reviewsCollection", "review"),
                                       ("address", "address")])
def test_table_names_normalise(name: str, want: str) -> None:
    assert norm(name) == want


# ================================================================================================ Next.js
AUTH = """
import NextAuth from "next-auth";
export const { handlers: { GET, POST }, auth } = NextAuth({ providers: [] });
"""
PRISMA_LIB = "export const prisma = new PrismaClient();\n"


def next_app(route_src: str, extra: dict[str, str] | None = None, schema: str | None = PRISMA) -> AppModel:
    files = {"auth.ts": AUTH, "lib/prisma.ts": PRISMA_LIB, "app/api/orders/[id]/route.ts": route_src, **(extra or {})}
    if schema:
        files["prisma/schema.prisma"] = schema
    return build(files)


HEAD = """
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session) return new Response("login", { status: 401 });
  const { id } = await params;
"""


def test_next_lookup_by_url_id_on_owned_table_blocks() -> None:
    m = next_app(HEAD + "  const order = await prisma.order.findUnique({ where: { id } });\n"
                        "  return Response.json(order);\n}\n")
    f = one(m, "access.idor")
    assert f.severity == "high" and not f.needs_triage
    assert "another user's order" in f.title
    assert "Order.userId (prisma/schema.prisma:10)" in f.evidence
    assert "Sign in as user A" in str(f.details["proof_plan"])
    a = lookups(m, "GET", "/api/orders/{id}")[0]
    assert (a.table, a.op, a.key_source, a.key_name, a.verdict) == ("order", "read", "path", "id", "unchecked")


def test_next_owner_in_the_query_is_safe() -> None:
    m = next_app(HEAD + "  const order = await prisma.order.findFirst({ where: { id, userId: session.user.id } });\n"
                        "  return Response.json(order);\n}\n")
    assert rule_ids(m) == []
    assert lookups(m, "GET", "/api/orders/{id}")[0].verdict == "scoped"


def test_next_prisma_include_user_key_is_not_scoping() -> None:
    m = next_app(HEAD + "  const order = await prisma.order.findUnique({ where: { id }, include: { user: true } });\n"
                        "  return Response.json(order);\n}\n")
    assert rule_ids(m) == ["access.idor"]


def test_next_compare_and_refuse_is_checked() -> None:
    m = next_app(HEAD + """  const order = await prisma.order.findUnique({ where: { id } });
  if (order.userId !== session.user.id) return new Response("no", { status: 404 });
  return Response.json(order);
}
""")
    assert rule_ids(m) == []
    assert lookups(m, "GET", "/api/orders/{id}")[0].verdict == "checked"


def test_next_reversed_compare_and_refuse_is_checked() -> None:
    m = next_app(HEAD + """  const order = await prisma.order.findUnique({ where: { id } });
  if (!order || session.user.id !== order.userId) return Response.json({ e: 1 }, { status: 403 });
  return Response.json(order);
}
""")
    assert rule_ids(m) == []


def test_next_compare_without_refusal_is_the_oopssec_bug() -> None:
    m = next_app(HEAD + """  const order = await prisma.order.findUnique({ where: { id } });
  const response: any = { ...order };
  if (order.userId !== session.user.id) { response.flag = "OSS{idor}"; }
  return Response.json(response);
}
""")
    f = one(m, "access.idor")
    assert f.confidence == "high" and "doesn't stop" in f.explanation
    assert "compares but doesn't refuse at line" in f.evidence


def test_next_role_gate_skips_the_lookup() -> None:
    m = next_app(HEAD + """  if (session.user.role !== "ADMIN") return new Response("no", { status: 403 });
  const order = await prisma.order.findUnique({ where: { id } });
  return Response.json(order);
}
""")
    assert rule_ids(m) == []
    assert lookups(m, "GET", "/api/orders/{id}")[0].verdict == "role_gated"


def test_next_delete_by_id_says_delete() -> None:
    m = next_app(HEAD.replace("GET", "DELETE") + "  await prisma.order.delete({ where: { id } });\n"
                                                 "  return new Response(null, { status: 204 });\n}\n")
    assert "can delete another user's order" in one(m, "access.idor").title


def test_next_helper_is_followed_and_unscoped() -> None:
    m = next_app(HEAD + "  return Response.json(await getOrder(id));\n}\n", {
        "lib/queries.ts": "import { prisma } from './prisma';\n"
                          "export async function getOrder(orderId: string) {\n"
                          "  return prisma.order.findUnique({ where: { id: orderId } });\n}\n"})
    m2 = next_app(HEAD.replace('import { prisma } from "@/lib/prisma";',
                               'import { getOrder } from "@/lib/queries";')
                  + "  return Response.json(await getOrder(id));\n}\n", {
                      "lib/queries.ts": "import { prisma } from './prisma';\n"
                                        "export async function getOrder(orderId: string) {\n"
                                        "  return prisma.order.findUnique({ where: { id: orderId } });\n}\n"})
    a = lookups(m2, "GET", "/api/orders/{id}")[0]
    assert (a.table, a.via, a.key_source) == ("order", "getOrder", "path")
    assert rule_ids(m2) == ["access.idor"]
    del m


def test_next_helper_receiving_the_caller_is_scoped() -> None:
    m = next_app(HEAD.replace('import { prisma } from "@/lib/prisma";', 'import { getOrderForUser } from "@/lib/q";')
                 + "  return Response.json(await getOrderForUser(id, session.user.id));\n}\n", {
                     "lib/q.ts": "import { prisma } from './prisma';\n"
                                 "export async function getOrderForUser(orderId: string, userId: string) {\n"
                                 "  return prisma.order.findFirst({ where: { id: orderId, userId } });\n}\n"})
    assert rule_ids(m) == []
    assert lookups(m, "GET", "/api/orders/{id}")[0].verdict == "scoped"


def test_next_helper_with_object_argument() -> None:
    m = next_app(HEAD.replace('import { prisma } from "@/lib/prisma";', 'import { getOrderById } from "@/lib/q";')
                 + "  return Response.json(await getOrderById({ id }));\n}\n", {
                     "lib/q.ts": "import { prisma } from './prisma';\n"
                                 "export async function getOrderById({ id }: { id: string }) {\n"
                                 "  return prisma.order.findUnique({ where: { id } });\n}\n"})
    assert rule_ids(m) == ["access.idor"]


DRIZZLE_SCHEMA = """
import { pgTable, uuid, text } from "drizzle-orm/pg-core";
export const user = pgTable("User", { id: uuid("id").primaryKey() });
export const document = pgTable("Document", { id: uuid("id"), userId: uuid("userId").references(() => user.id) });
"""


def test_next_drizzle_core_query() -> None:
    m = next_app(HEAD.replace('import { prisma } from "@/lib/prisma";', 'import { db } from "@/lib/db";')
                 + "  const [doc] = await db.select().from(document).where(eq(document.id, id));\n"
                   "  return Response.json(doc);\n}\n", {"lib/db/schema.ts": DRIZZLE_SCHEMA}, schema=None)
    a = lookups(m, "GET", "/api/orders/{id}")[0]
    assert (a.table, a.key_source) == ("document", "path")
    assert rule_ids(m) == ["access.idor"]


def test_next_drizzle_scoped_with_and() -> None:
    m = next_app(HEAD.replace('import { prisma } from "@/lib/prisma";', 'import { db } from "@/lib/db";')
                 + "  const [doc] = await db.select().from(document)\n"
                   "    .where(and(eq(document.id, id), eq(document.userId, session.user.id)));\n"
                   "  return Response.json(doc);\n}\n", {"lib/db/schema.ts": DRIZZLE_SCHEMA}, schema=None)
    assert rule_ids(m) == []


def test_next_drizzle_relational_query() -> None:
    m = next_app(HEAD.replace('import { prisma } from "@/lib/prisma";', 'import { db } from "@/lib/db";')
                 + "  const doc = await db.query.document.findFirst({ where: eq(document.id, id) });\n"
                   "  return Response.json(doc);\n}\n", {"lib/db/schema.ts": DRIZZLE_SCHEMA}, schema=None)
    assert rule_ids(m) == ["access.idor"]


SUPA_SQL = "create table notes (id uuid primary key, user_id uuid references auth.users, body text);\n"


def test_next_supabase_user_client_relies_on_rls() -> None:
    m = next_app("""
import { createClient } from "@/utils/supabase/server";
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("login", { status: 401 });
  const { data } = await supabase.from("notes").select("*").eq("id", params.id);
  return Response.json(data);
}
""", {"supabase/migrations/1.sql": SUPA_SQL}, schema=None)
    a = lookups(m, "GET", "/api/orders/{id}")[0]
    assert (a.table, a.verdict) == ("notes", "relies_on_rls")
    assert rule_ids(m) == []


def test_next_supabase_service_role_is_not_protected_by_rls() -> None:
    m = next_app("""
import { createClient } from "@supabase/supabase-js";
const supabaseAdmin = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  if (!session) return new Response("login", { status: 401 });
  const { data } = await supabaseAdmin.from("notes").select("*").eq("id", params.id);
  return Response.json(data);
}
""", {"supabase/migrations/1.sql": SUPA_SQL}, schema=None)
    assert lookups(m, "GET", "/api/orders/{id}")[0].verdict == "unchecked"
    assert rule_ids(m) == ["access.idor"]


def test_next_open_route_is_left_to_the_route_rules() -> None:
    m = next_app("""
import { prisma } from "@/lib/prisma";
export async function GET(req: Request, { params }: { params: { id: string } }) {
  return Response.json(await prisma.order.findUnique({ where: { id: params.id } }));
}
""")
    assert rule_ids(m) == []
    assert "routes.no_auth" in [f.rule_id for f in check_routes(m)]


def test_next_public_table_is_quiet() -> None:
    m = next_app(HEAD + "  return Response.json(await prisma.product.findUnique({ where: { id } }));\n}\n")
    assert rule_ids(m) == []
    assert lookups(m, "GET", "/api/orders/{id}")[0].verdict == "public_table"


def test_next_no_schema_and_no_evidence_is_quiet() -> None:
    m = next_app(HEAD + "  return Response.json(await prisma.order.findUnique({ where: { id } }));\n}\n", schema=None)
    assert rule_ids(m) == []


def test_next_sibling_scoping_is_medium_triage_without_schema() -> None:
    m = next_app(HEAD + "  return Response.json(await prisma.order.findUnique({ where: { id } }));\n}\n", {
        "app/api/orders/route.ts": """
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
export async function GET() {
  const session = await auth();
  if (!session) return new Response("login", { status: 401 });
  return Response.json(await prisma.order.findMany({ where: { userId: session.user.id } }));
}
"""}, schema=None)
    f = one(m, "access.idor")
    assert f.severity == "medium" and f.needs_triage and "other routes" in f.explanation


def test_next_server_action_arguments_are_request_input() -> None:
    m = build({"auth.ts": AUTH, "lib/prisma.ts": PRISMA_LIB, "prisma/schema.prisma": PRISMA, "app/actions.ts": """
"use server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
export async function cancelOrder(orderId: string) {
  const session = await auth();
  if (!session) throw new Error("login");
  await prisma.order.update({ where: { id: orderId }, data: { total: 0 } });
}
"""})
    f = one(m, "access.idor")
    assert "cancelOrder" in f.title and "change another user's order" in f.title
    assert f.details["key_source"] == "action_arg"


def test_next_list_without_owner_filter_needs_triage() -> None:
    m = next_app(HEAD + "  return Response.json(await prisma.order.findMany({ orderBy: { total: 'desc' } }));\n}\n")
    f = one(m, "access.idor_list")
    assert f.needs_triage and f.severity == "high"


def test_next_list_scoped_to_caller_is_fine() -> None:
    m = next_app(HEAD + "  return Response.json(await prisma.order.findMany({ where: { userId: session.user.id } }));"
                        "\n}\n")
    assert rule_ids(m) == []


SIGNUP = """
import { prisma } from "@/lib/prisma";
export async function POST(request: Request) {
  const body = await request.json();
  const { email, password } = body;
  const userData: { email: string; password: string; role?: string } = { email, password };
  if (body.role) { userData.role = body.role; }
  const user = await prisma.user.create({ data: userData });
  return Response.json({ id: user.id });
}
"""


def test_signup_role_from_body_blocks_even_on_open_route() -> None:
    m = build({"lib/prisma.ts": PRISMA_LIB, "prisma/schema.prisma": PRISMA, "app/api/signup/route.ts": SIGNUP})
    f = one(m, "access.owner_from_request")
    assert f.severity == "high" and not f.needs_triage and "'role'" in f.title


def test_whole_body_into_table_with_role_column() -> None:
    m = build({"lib/prisma.ts": PRISMA_LIB, "prisma/schema.prisma": PRISMA, "app/api/signup/route.ts": """
import { prisma } from "@/lib/prisma";
export async function POST(request: Request) {
  const body = await request.json();
  return Response.json(await prisma.user.create({ data: body }));
}
"""})
    f = one(m, "access.owner_from_request")
    assert "whole request body" in f.title and "'role'" in f.title


def test_fields_listed_one_by_one_are_fine() -> None:
    m = build({"lib/prisma.ts": PRISMA_LIB, "prisma/schema.prisma": PRISMA, "app/api/signup/route.ts": """
import { prisma } from "@/lib/prisma";
export async function POST(request: Request) {
  const body = await request.json();
  const user = await prisma.user.create({ data: { email: body.email, role: "USER" } });
  return Response.json(user);
}
"""})
    assert rule_ids(m) == []


def test_owner_id_from_body_on_owned_table() -> None:
    m = next_app(HEAD.replace("GET", "POST") + """  const body = await req.json();
  return Response.json(await prisma.order.create({ data: { total: body.total, userId: body.userId } }));
}
""")
    f = one(m, "access.owner_from_request")
    assert "'userId'" in f.title


def test_credential_lookup_is_not_an_idor() -> None:
    m = next_app(HEAD.replace("GET", "POST") + """  const body = await req.json();
  return Response.json(await prisma.user.findUnique({ where: { email: body.email } }));
}
""")
    assert rule_ids(m) == []


def test_update_of_user_account_by_id_blocks() -> None:
    m = next_app(HEAD.replace("GET", "PATCH") + """  const body = await req.json();
  await prisma.user.update({ where: { id }, data: { email: body.email } });
  return new Response(null);
}
""")
    assert "change another user's user account" in one(m, "access.idor").title


# ================================================================================================ Express
SEQ_MODELS = {"models/basket.ts": "class Basket extends Model { declare UserId: number }"}


def express_app(handler: str, mw: str = "requireLogin", extra: dict[str, str] | None = None) -> AppModel:
    return build({"server.js": f"""
const express = require("express");
const app = express();
function requireLogin(req, res, next) {{ if (!req.user) return res.status(401).end(); next(); }}
app.get("/rest/basket/:id", {mw}, {handler});
app.listen(3000);
""", **SEQ_MODELS, **(extra or {})})


def test_express_find_by_params_id() -> None:
    m = express_app("(req, res) => { BasketModel.findOne({ where: { id: req.params.id } }).then(b => res.json(b)); }")
    a = lookups(m, "GET", "/rest/basket/:id")[0]
    assert (a.table, a.key_source, a.key_name) == ("BasketModel", "path", "id")
    assert "another user's basket" in one(m, "access.idor").title


def test_express_owner_from_req_user_is_scoped() -> None:
    m = express_app("(req, res) => { BasketModel.findOne({ where: { id: req.params.id, UserId: req.user.id } })"
                    ".then(b => res.json(b)); }")
    assert rule_ids(m) == []


def test_express_middleware_setting_body_user_id_is_trusted() -> None:
    m = build({"server.js": """
const express = require("express");
const app = express();
function requireLogin(req, res, next) { if (!req.user) return res.status(401).end(); next(); }
const appendUserId = () => (req, res, next) => { req.body.UserId = tokenMap[req.headers.authorization].id; next(); };
app.get("/rest/basket/:id", requireLogin, appendUserId(), (req, res) => {
  BasketModel.findOne({ where: { id: req.params.id, UserId: req.body.UserId } }).then(b => res.json(b));
});
app.listen(3000);
""", **SEQ_MODELS})
    assert rule_ids(m) == []
    assert lookups(m, "GET", "/rest/basket/:id")[0].verdict == "scoped"


def test_express_dao_with_owner_id_in_the_url() -> None:
    m = build({"server.js": """
const express = require("express");
const AllocationsDAO = require("./dao").AllocationsDAO;
const app = express();
const dao = new AllocationsDAO();
function isLoggedIn(req, res, next) { if (!req.session.userId) return res.redirect("/login"); next(); }
app.get("/allocations/:userId", isLoggedIn, (req, res) => {
  const { userId } = req.params;
  dao.getByUserId(userId, (err, rows) => res.json(rows));
});
app.listen(3000);
""", "dao.js": """
function AllocationsDAO() {
  this.getByUserId = (userId, callback) => {
    allocationsCol.find({ userId: parseInt(userId) }).toArray(callback);
  };
}
module.exports = { AllocationsDAO };
"""})
    f = one(m, "access.idor")
    assert "list another user's allocation" in f.title and not f.needs_triage
    assert "owner id itself" in f.explanation


def test_express_role_gated_route_is_skipped() -> None:
    m = build({"server.js": """
const express = require("express");
const app = express();
function isAdmin(req, res, next) { if (req.user?.role !== "admin") return res.status(403).end(); next(); }
app.delete("/rest/basket/:id", isAdmin, (req, res) => { BasketModel.destroy({ where: { id: req.params.id } }); });
app.listen(3000);
""", **SEQ_MODELS})
    assert rule_ids(m) == []


def test_express_callback_arguments_are_not_keys() -> None:
    m = express_app("(req, res) => { const id = req.params.id; "
                    "loadThing(42, (err, x) => res.json({ id, x })); }")
    assert lookups(m, "GET", "/rest/basket/:id") == []


# ================================================================================================ FastAPI
DEPS_PY = '''
from typing import Annotated
from fastapi import Depends, HTTPException
from sqlmodel import Session

def get_current_user(token: str = Depends(oauth2)):
    user = decode(token)
    if not user:
        raise HTTPException(status_code=401)
    return user

def get_superuser(user = Depends(get_current_user)):
    if not user.is_superuser:
        raise HTTPException(status_code=403)
    return user

CurrentUser = Annotated["User", Depends(get_current_user)]
SessionDep = Annotated[Session, Depends(get_db)]
'''
MODELS_PY = '''
import uuid
from sqlmodel import Field, SQLModel

class User(SQLModel, table=True):
    id: uuid.UUID = Field(primary_key=True)
    email: str
    is_superuser: bool = False

class ItemBase(SQLModel):
    title: str

class ItemCreate(ItemBase):
    owner_id: uuid.UUID | None = None

class Item(ItemBase, table=True):
    id: uuid.UUID = Field(primary_key=True)
    owner_id: uuid.UUID = Field(foreign_key="user.id")

class UserRegister(SQLModel):
    email: str
    password: str

class UserCreate(SQLModel):
    email: str
    is_superuser: bool = False
'''


def fastapi_app(routes: str, extra: dict[str, str] | None = None) -> AppModel:
    return build({"app/deps.py": DEPS_PY, "app/models.py": MODELS_PY, "app/main.py": '''
from fastapi import FastAPI
from app.items import router
app = FastAPI()
app.include_router(router)
''', "app/items.py": '''
import uuid
from fastapi import APIRouter, HTTPException
from sqlmodel import select
from app.deps import CurrentUser, SessionDep
from app.models import Item, ItemCreate, User, UserCreate, UserRegister
from app import crud
router = APIRouter(prefix="/items")
''' + textwrap.dedent(routes), **(extra or {})})


def test_fastapi_session_get_without_check() -> None:
    m = fastapi_app('''
@router.get("/{id}")
def read_item(session: SessionDep, current_user: CurrentUser, id: uuid.UUID):
    return session.get(Item, id)
''')
    a = lookups(m, "GET", "/items/{id}")[0]
    assert (a.table, a.key_source, a.key_name) == ("Item", "path", "id")
    f = one(m, "access.idor")
    assert "owner_id" in f.evidence and "HTTPException(status_code=404)" in f.fix


def test_fastapi_template_check_is_safe() -> None:
    m = fastapi_app('''
@router.get("/{id}")
def read_item(session: SessionDep, current_user: CurrentUser, id: uuid.UUID):
    item = session.get(Item, id)
    if not item:
        raise HTTPException(status_code=404)
    if not current_user.is_superuser and (item.owner_id != current_user.id):
        raise HTTPException(status_code=403, detail="Not enough permissions")
    return item
''')
    assert rule_ids(m) == []
    assert lookups(m, "GET", "/items/{id}")[0].verdict == "checked"


def test_fastapi_compare_without_refusal() -> None:
    m = fastapi_app('''
@router.get("/{id}")
def read_item(session: SessionDep, current_user: CurrentUser, id: uuid.UUID):
    item = session.get(Item, id)
    if item.owner_id != current_user.id:
        print("someone else's item")
    return item
''')
    assert "doesn't stop" in one(m, "access.idor").explanation


def test_fastapi_select_where_owner_is_scoped() -> None:
    m = fastapi_app('''
@router.get("/{id}")
def read_item(session: SessionDep, current_user: CurrentUser, id: uuid.UUID):
    return session.exec(select(Item).where(Item.id == id, Item.owner_id == current_user.id)).first()
''')
    assert rule_ids(m) == []
    assert lookups(m, "GET", "/items/{id}")[0].verdict == "scoped"


def test_fastapi_superuser_branch_list_is_not_idor_list() -> None:
    m = fastapi_app('''
@router.get("/")
def read_items(session: SessionDep, current_user: CurrentUser):
    if current_user.is_superuser:
        return session.exec(select(Item)).all()
    return session.exec(select(Item).where(Item.owner_id == current_user.id)).all()
''')
    assert rule_ids(m) == []


def test_fastapi_list_everything_needs_triage() -> None:
    m = fastapi_app('''
@router.get("/")
def read_items(session: SessionDep, current_user: CurrentUser):
    return session.exec(select(Item)).all()
''')
    assert one(m, "access.idor_list").needs_triage


def test_fastapi_crud_helper_is_followed() -> None:
    m = fastapi_app('''
@router.delete("/{id}")
def delete_item(session: SessionDep, current_user: CurrentUser, id: uuid.UUID):
    crud.remove_item(session=session, item_id=id)
''', {"app/crud.py": '''
from app.models import Item
def remove_item(*, session, item_id):
    item = session.get(Item, item_id)
    session.delete(item)
    session.commit()
'''})
    f = one(m, "access.idor")
    assert "delete another user's item" in f.title and f.details["via"] == "remove_item"


def test_fastapi_sqlalchemy_query_filter() -> None:
    m = fastapi_app('''
@router.get("/{id}")
def read_item(db: SessionDep, current_user: CurrentUser, id: int):
    return db.query(Item).filter(Item.id == id).first()
''')
    assert rule_ids(m) == ["access.idor"]


def test_fastapi_role_gated_route_is_skipped() -> None:
    m = fastapi_app('''
from app.deps import get_superuser
from fastapi import Depends
@router.delete("/{id}", dependencies=[Depends(get_superuser)])
def delete_item(session: SessionDep, id: uuid.UUID):
    session.delete(session.get(Item, id))
''')
    assert rule_ids(m) == []


def test_fastapi_body_model_with_owner_field_saved_whole() -> None:
    m = fastapi_app('''
@router.post("/")
def create_item(session: SessionDep, current_user: CurrentUser, item_in: ItemCreate):
    item = Item.model_validate(item_in)
    session.add(item)
''')
    f = one(m, "access.owner_from_request")
    assert "'owner_id'" in f.title and "owner_id=current_user.id" in f.fix


def test_fastapi_owner_set_on_the_server_is_fine() -> None:
    m = fastapi_app('''
@router.post("/")
def create_item(session: SessionDep, current_user: CurrentUser, item_in: ItemCreate):
    item = Item.model_validate(item_in, update={"owner_id": current_user.id})
    session.add(item)
''')
    assert rule_ids(m) == []


def test_fastapi_signup_without_privileged_fields_is_fine() -> None:
    m = fastapi_app('''
@router.post("/signup")
def signup(session: SessionDep, user_in: UserRegister):
    user = User.model_validate(user_in)
    session.add(user)
''')
    assert rule_ids(m) == []


def test_fastapi_signup_with_superuser_flag_in_body() -> None:
    m = fastapi_app('''
@router.post("/signup")
def signup(session: SessionDep, user_in: UserCreate):
    user = User(**user_in.model_dump())
    session.add(user)
''')
    assert "'is_superuser'" in one(m, "access.owner_from_request").title


# ================================================================================================ map + json
def write(root: Path, files: dict[str, str]) -> None:
    for p, t in files.items():
        f = root / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(textwrap.dedent(t).lstrip("\n"), encoding="utf-8")


def test_map_access_column_and_json(tmp_path: Path) -> None:
    write(tmp_path, {"package.json": '{"dependencies": {"next": "15.3.0"}}', "auth.ts": AUTH, "lib/prisma.ts": PRISMA_LIB,
                     "prisma/schema.prisma": PRISMA, "tsconfig.json": '{"compilerOptions":{"paths":{"@/*":["./*"]}}}',
                     "app/api/orders/[id]/route.ts": HEAD + "  return Response.json(await prisma.order.findUnique("
                                                           "{ where: { id } }));\n}\n",
                     "app/api/mine/[id]/route.ts": HEAD + "  return Response.json(await prisma.order.findFirst("
                                                         "{ where: { id, userId: session.user.id } }));\n}\n"})
    res = CliRunner().invoke(app, ["map", str(tmp_path), "--no-cache"])
    out = res.output
    assert "ACCESS" in out and "ANY USER = another user's records are reachable" in out
    assert re.search(r"/api/orders/\{id\}\s+login\s+ANY USER", out), out
    assert re.search(r"/api/mine/\{id\}\s+login\s+own-only", out), out
    assert "OTHER USERS' records reachable by id" in out
    res = CliRunner().invoke(app, ["map", str(tmp_path), "--no-cache", "--json"])
    data = json.loads(res.output)
    assert data["owned_tables"]["order"]["owner_field"] == "userId"
    r = next(x for x in data["routes"] if x["path"] == "/api/orders/{id}")
    assert r["data_access"][0]["verdict"] == "unchecked"


def test_scan_blocks_on_idor(tmp_path: Path) -> None:
    write(tmp_path, {"package.json": '{"dependencies": {"next": "15.3.0"}}', "auth.ts": AUTH, "lib/prisma.ts": PRISMA_LIB,
                     "prisma/schema.prisma": PRISMA, "tsconfig.json": '{"compilerOptions":{"paths":{"@/*":["./*"]}}}',
                     "app/api/orders/[id]/route.ts": HEAD + "  return Response.json(await prisma.order.findUnique("
                                                           "{ where: { id } }));\n}\n"})
    res = CliRunner().invoke(app, ["scan", str(tmp_path), "--no-cache"])
    assert res.exit_code == 1, res.output
    assert re.search(r"! HIGH\s+routes\s+GET /api/orders/\{id\}: any signed-in use", res.output), res.output


# ================================================================================================ speed
def test_access_pass_is_fast_on_many_routes() -> None:
    files = {"auth.ts": AUTH, "lib/prisma.ts": PRISMA_LIB, "prisma/schema.prisma": PRISMA}
    for i in range(150):
        files[f"app/api/r{i}/[id]/route.ts"] = HEAD + (
            "  const o = await prisma.order.findUnique({ where: { id } });\n"
            "  if (o.userId !== session.user.id) return new Response('no', { status: 404 });\n"
            "  return Response.json(o);\n}\n")
    start = time.perf_counter()
    m = build(files)
    took = time.perf_counter() - start
    assert len(m.routes) == 150 and rule_ids(m) == []
    assert took < 10, took


# ================================================================================================ found while verifying
@pytest.mark.parametrize("path,want", [
    ("app/api/docs/[id]/route.ts", True),          # /api/docs/{id}: a URL segment, not documentation
    ("app/docs/actions.ts", True),
    ("src/routes/docs/index.js", True),
    ("docs/conf.py", False),                       # a real documentation folder
    ("packages/web/docs/guide/page.tsx", False),
    ("vendor/x/app/docs/a.js", False),            # vendored code stays out
])
def test_docs_folder_inside_routing_folder_is_app_code(path: str, want: bool) -> None:
    from scanner.engine.inventory.classify import in_app_code
    assert in_app_code(path) is want


CUSTOMER_MODELS = '''
from sqlmodel import Field, SQLModel

class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str

class Order(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    customer_id: int = Field(foreign_key="user.id")
    total: int
'''


@pytest.mark.parametrize("check, flagged", [
    ("    if not order or order.customer_id != current_user.id:\n        raise HTTPException(status_code=404)\n", False),
    ("    if order.customer_id != current_user.id:\n        raise HTTPException(status_code=403)\n", False),
    ("    if current_user.id != order.customer_id:\n        raise HTTPException(status_code=403)\n", False),
    ("    if not order:\n        raise HTTPException(status_code=404)\n", True),
])
def test_fastapi_customer_id_owner_check(check: str, flagged: bool) -> None:
    """VulnCart v2: `customer_id` is an owner column on both sides (schema and compare), not only `owner_id`."""
    m = build({"app/deps.py": DEPS_PY, "app/models.py": CUSTOMER_MODELS, "app/main.py": '''
from fastapi import FastAPI
from app.orders import router
app = FastAPI()
app.include_router(router)
''', "app/orders.py": '''
from fastapi import APIRouter, HTTPException
from app.deps import CurrentUser, SessionDep
from app.models import Order
router = APIRouter(prefix="/orders")

@router.get("/{order_id}")
def get_order(order_id: int, session: SessionDep, current_user: CurrentUser):
    order = session.get(Order, order_id)
''' + check + "    return order\n"})
    assert ("access.idor" in rule_ids(m)) is flagged


def test_next_customer_id_compare_is_checked() -> None:
    schema = PRISMA.replace("userId", "customerId").replace("user ", "customer ").replace("fields: [userId]",
                                                                                           "fields: [customerId]")
    m = next_app(HEAD + """  const order = await prisma.order.findUnique({ where: { id } });
  if (!order || order.customerId !== session.user.id) return Response.json({ e: 1 }, { status: 404 });
  return Response.json(order);
}
""", schema=schema)
    assert rule_ids(m) == []


def test_next_customer_id_without_check_is_flagged() -> None:
    schema = PRISMA.replace("userId", "customerId").replace("user ", "customer ")
    m = next_app(HEAD + """  const order = await prisma.order.findUnique({ where: { id } });
  return Response.json(order);
}
""", schema=schema)
    assert "access.idor" in rule_ids(m)
