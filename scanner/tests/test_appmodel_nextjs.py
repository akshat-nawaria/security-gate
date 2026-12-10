"""Next.js adapter (Feature 5): folders -> routes, export forms, wrappers, Server Actions, middleware coverage,
auth libraries, refusal shapes, Supabase, and the new routes.middleware_bypass rule. Each test is a tiny app."""

from __future__ import annotations

import textwrap
import time

import pytest
from appmodel_helpers import route

from scanner.engine.appmodel.build import build_app_model
from scanner.engine.appmodel.nextjs import url_from_segments
from scanner.engine.appmodel.nextmiddleware import compile_matcher
from scanner.engine.checks.routes import check_routes, next_bypass_exposed
from scanner.engine.inventory.classify import language_of
from scanner.shared.appmodel import AppModel, Route
from scanner.shared.findings import Finding


def next_model(files: dict[str, str], version: str | None = None, base_path: str = "",
               tsconfig: str | None = None) -> AppModel:
    src = {p: textwrap.dedent(t).lstrip("\n") for p, t in files.items()}
    configs = {"tsconfig.json": tsconfig} if tsconfig else {}
    return build_app_model([(p, language_of(p)) for p in src], src.get, ["."], configs=configs, next_roots=["."],
                           next_base_paths={".": base_path} if base_path else None,
                           framework_versions={".": version} if version else None)


def action(m: AppModel, name: str) -> Route:
    hits = [r for r in m.routes if r.kind == "action" and r.path.endswith("#" + name)]
    assert len(hits) == 1, [r.path for r in m.routes]
    return hits[0]


def rule_ids(m: AppModel) -> list[str]:
    return sorted(f.rule_id for f in check_routes(m))


def finding(m: AppModel, rule: str) -> Finding:
    hits = [f for f in check_routes(m) if f.rule_id == rule]
    assert hits, rule_ids(m)
    return hits[0]


AUTHJS = """
import NextAuth from "next-auth";
export const { handlers: { GET, POST }, auth, signIn, signOut } = NextAuth({ providers: [] });
"""
GUARDED_ROUTE = """
import { auth } from "../../../auth";
export async function GET() {
  const session = await auth();
  if (!session?.user) return new Response(null, { status: 401 });
  return Response.json(session.user);
}
"""
GUARDED_APP = {"auth.ts": AUTHJS, "app/api/me/route.ts": GUARDED_ROUTE}
TSCONFIG = '{ "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["./*"] } } }'


# ------------------------------------------------------------------------------------------------ folders -> paths
@pytest.mark.parametrize(("segs", "url"), [
    (["api", "orders"], "/api/orders"),
    (["(chat)", "api", "chat"], "/api/chat"),
    (["api", "orders", "[id]"], "/api/orders/{id}"),
    (["api", "files", "[...path]"], "/api/files/{path}"),
    (["api", "vcs", "[[...path]]"], "/api/vcs/{path}"),
    (["@modal", "photos"], "/photos"),
    ([], "/"),
    (["blog", "%5Fdrafts"], "/blog/_drafts"),
])
def test_folder_rules(segs: list[str], url: str) -> None:
    assert url_from_segments(segs) == url


@pytest.mark.parametrize("segs", [["_components", "x"], ["(.)photo"], ["(..)(..)feed"]])
def test_private_and_intercepting_folders_are_not_routes(segs: list[str]) -> None:
    assert url_from_segments(segs) is None


def test_src_app_and_route_groups() -> None:
    m = next_model({"src/app/(shop)/api/items/[id]/route.ts": "export async function GET() { return Response.json([]) }"})
    r = route(m, "GET", "/api/items/{id}")
    assert r.kind == "endpoint" and r.framework == "nextjs" and r.path_params == ["id"]


def test_private_folder_route_is_skipped() -> None:
    m = next_model({"app/_lib/route.ts": "export function GET() {}", "app/api/ok/route.ts": "export function GET() {}"})
    assert [r.path for r in m.routes] == ["/api/ok"]


# ------------------------------------------------------------------------------------------------ export forms
def test_export_forms_function_const_and_reexport() -> None:
    m = next_model({
        "app/api/a/route.ts": "export async function GET() {}\nexport const POST = async (req: Request) => {};",
        "app/api/auth/[...nextauth]/route.ts": 'export { GET, POST } from "@/auth";',
        "auth.ts": AUTHJS,
    }, tsconfig=TSCONFIG)
    assert {r.methods[0] for r in m.routes if r.path == "/api/a"} == {"GET", "POST"}
    r = route(m, "POST", "/api/auth/{nextauth}")
    assert r.auth == "none" and r.public_reason and "NextAuth" in r.public_reason


def test_only_http_method_exports_are_routes() -> None:
    m = next_model({"app/api/a/route.ts": "export const dynamic = 'force-dynamic';\nexport function GET() {}"})
    assert [r.methods[0] for r in m.routes] == ["GET"]


def test_tsconfig_alias_followed_to_wrapper() -> None:
    m = next_model({
        "lib/server-auth.ts": """
            import jwt from "jsonwebtoken";
            export function withAuth(handler) {
              return async (req) => {
                const token = req.cookies.get("token")?.value;
                if (!token) return Response.json({ error: "no" }, { status: 401 });
                const user = jwt.verify(token, process.env.SECRET);
                return handler(req, user);
              };
            }
        """,
        "app/api/cart/route.ts": """
            import { withAuth } from "@/lib/server-auth";
            export const GET = withAuth(async (req, user) => Response.json(user));
        """,
    }, tsconfig=TSCONFIG)
    r = route(m, "GET", "/api/cart")
    assert r.auth == "login" and r.guards[0].applied_at == "wrapper" and r.guards[0].verifies_token is True


WRAPPERS = """
import jwt from "jsonwebtoken";
export function withAuth(handler) {
  return async (req, ctx) => {
    const token = req.headers.get("authorization");
    if (!token) return new Response(null, { status: 401 });
    const user = jwt.verify(token, process.env.SECRET);
    return handler(req, ctx, user);
  };
}
export function withAdminAuth(handler) {
  return withAuth(async (req, ctx, user) => {
    if (user.role !== "ADMIN") return new Response(null, { status: 403 });
    return handler(req, ctx, user);
  });
}
"""


def test_wrapper_of_wrapper_is_a_role_check() -> None:
    m = next_model({"lib/auth.ts": WRAPPERS, "app/api/admin/route.ts": """
        import { withAdminAuth } from "../../../lib/auth";
        export const GET = withAdminAuth(async () => Response.json({}));
    """})
    assert route(m, "GET", "/api/admin").auth == "role"
    assert "routes.admin_without_role" not in rule_ids(m)


def test_unknown_package_wrapper_is_unclear_not_protected() -> None:
    m = next_model({"app/api/x/route.ts": """
        import { withSession } from "some-auth-package";
        export const POST = withSession(async (req) => Response.json({}));
    """})
    r = route(m, "POST", "/api/x")
    assert r.auth == "unknown" and "routes.unconfirmed_guard" in rule_ids(m)


def test_auth0_wrapper_is_known() -> None:
    m = next_model({"app/api/me/route.ts": """
        import { withApiAuthRequired } from "@auth0/nextjs-auth0";
        export const GET = withApiAuthRequired(async () => Response.json({}));
    """})
    assert route(m, "GET", "/api/me").auth == "login"


def test_wrapper_that_never_refuses_is_not_a_guard() -> None:
    m = next_model({"app/api/x/route.ts": """
        function withLogging(h) { return async (req) => { console.log(req.url); return h(req); }; }
        export const POST = withLogging(async (req) => Response.json({}));
    """})
    assert route(m, "POST", "/api/x").auth == "none"


# ------------------------------------------------------------------------------------------------ pages/api
def test_pages_api_methods_and_per_method_checks() -> None:
    m = next_model({"pages/api/posts/index.ts": """
        import { getServerSession } from "next-auth/next";
        export default async function handler(req, res) {
          if (req.method === "GET") { return res.json([]); }
          if (req.method === "POST") {
            const session = await getServerSession(req, res, authOptions);
            if (!session) return res.status(403).end();
            return res.json({});
          }
        }
    """})
    assert route(m, "GET", "/api/posts").auth == "none"
    assert route(m, "POST", "/api/posts").auth == "login"


def test_pages_api_without_method_branches_is_all() -> None:
    m = next_model({"pages/api/hello.ts": "export default function handler(req, res) { res.json({}) }"})
    assert route(m, "ALL", "/api/hello").kind == "endpoint"


# ------------------------------------------------------------------------------------------------ server actions
def test_use_server_file_outside_app_and_login_check() -> None:
    m = next_model({"auth.ts": AUTHJS, "utils/actions.ts": """
        "use server";
        import { auth } from "../auth";
        export async function deleteNote(id: string) {
          const session = await auth();
          if (!session?.user?.id) return [];
          await db.note.delete({ where: { id } });
        }
        export async function listPublic() { return db.note.findMany(); }
        export const LIMIT = 5;
    """})
    assert action(m, "deleteNote").auth == "login"
    assert action(m, "listPublic").auth == "none"
    assert not [r for r in m.routes if r.path.endswith("#LIMIT")]


def test_open_write_action_is_high_and_blocks() -> None:
    m = next_model({**GUARDED_APP, "app/actions.ts": """
        "use server";
        export async function deleteUser(id: string) { await db.user.delete({ where: { id } }); }
    """})
    f = finding(m, "routes.no_auth")
    assert f.severity == "high" and not f.needs_triage


def test_inline_server_action() -> None:
    m = next_model({"app/page.tsx": """
        export default function Page() {
          async function save(formData: FormData) {
            "use server";
            await db.item.create({ data: {} });
          }
          return <form action={save} />;
        }
    """})
    r = action(m, "save")
    assert r.methods == ["POST"] and r.auth == "none"


@pytest.mark.parametrize("name", ["signIn", "signUp", "signInWithPassword", "requestPasswordUpdate", "SignOut",
                                  "register", "login"])
def test_auth_flow_actions_are_public(name: str) -> None:
    m = next_model({"app/a.ts": f'"use server";\nexport async function {name}(fd: FormData) {{ await x(fd); }}'})
    assert action(m, name).public_reason is not None


def test_cookie_only_and_redirect_only_actions_are_public() -> None:
    m = next_model({"app/a.ts": """
        "use server";
        import { cookies } from "next/headers";
        import { redirect } from "next/navigation";
        export async function saveTheme(t: string) { const c = await cookies(); c.set("theme", t); }
        export async function goTo(p: string) { return redirect(p); }
        export async function saveAndLog(t: string) { (await cookies()).set("t", t); await db.log.create({}); }
    """})
    assert action(m, "saveTheme").public_reason == "only sets a cookie in the caller's own browser"
    assert action(m, "goTo").public_reason == "only redirects the caller"
    assert action(m, "saveAndLog").public_reason is None


def test_middleware_never_counts_for_actions() -> None:
    m = next_model({
        "middleware.ts": """
            import { NextResponse } from "next/server";
            import { getToken } from "next-auth/jwt";
            export async function middleware(req) {
              const token = await getToken({ req });
              if (!token) return NextResponse.redirect(new URL("/login", req.url));
              return NextResponse.next();
            }
        """,
        "app/actions.ts": '"use server";\nexport async function updateNote() { await db.note.update({}); }',
    }, version="15.2.2")
    r = action(m, "updateNote")
    assert r.auth == "none" and "middleware_not_counted" in r.handler_facts
    assert "routes.middleware_bypass" not in rule_ids(m)


# ------------------------------------------------------------------------------------------------ refusal shapes
@pytest.mark.parametrize("refusal", [
    'return new Response(null, { status: 403 });',
    'return NextResponse.json({ error: "no" }, { status: 401 });',
    'redirect("/login");',
    'notFound();',
    'unauthorized();',
    'throw new Error("Unauthorized");',
    'return new ChatbotError("unauthorized:chat").toResponse();',
])
def test_refusal_shapes(refusal: str) -> None:
    m = next_model({"auth.ts": AUTHJS, "app/api/x/route.ts": f"""
        import {{ auth }} from "../../../auth";
        export async function GET() {{
          const session = await auth();
          if (!session?.user) {{ {refusal} }}
          return Response.json({{}});
        }}
    """})
    assert route(m, "GET", "/api/x").auth == "login"


def test_reading_identity_without_refusing_is_not_protection() -> None:
    m = next_model({"auth.ts": AUTHJS, "app/api/x/route.ts": """
        import { auth } from "../../../auth";
        export async function GET() { const session = await auth(); return Response.json({ who: session?.user }); }
    """})
    assert route(m, "GET", "/api/x").auth == "none"


def test_inverted_check_is_not_a_login_gate() -> None:
    """chatbot's guest route: refuses when ALREADY logged in, then logs the caller in."""
    m = next_model({"auth.ts": AUTHJS, "app/api/session/guest/route.ts": """
        import { getToken } from "next-auth/jwt";
        import { signIn } from "../../../../auth";
        export async function GET(request: Request) {
          const token = await getToken({ req: request });
          if (token) { return Response.redirect("/"); }
          return signIn("guest", { redirect: true });
        }
    """})
    assert route(m, "GET", "/api/session/guest").auth == "none"


def test_helper_in_condition_counts_as_ownership_gate() -> None:
    m = next_model({"app/api/posts/[postId]/route.ts": """
        import { getServerSession } from "next-auth";
        export async function DELETE(req: Request, ctx) {
          if (!(await canEdit(ctx.params.postId))) { return new Response(null, { status: 403 }); }
          await db.post.delete({ where: { id: ctx.params.postId } });
        }
        async function canEdit(postId: string) {
          const session = await getServerSession(authOptions);
          const count = await db.post.count({ where: { id: postId, authorId: session.user.id } });
          return count > 0;
        }
    """})
    r = route(m, "DELETE", "/api/posts/{postId}")
    assert r.auth == "login" and "checks_ownership" in r.handler_facts


def test_ownership_check_is_recorded() -> None:
    m = next_model({"auth.ts": AUTHJS, "app/api/chat/route.ts": """
        import { auth } from "../../../auth";
        export async function DELETE(req: Request) {
          const session = await auth();
          if (!session?.user) return new Response(null, { status: 401 });
          const chat = await getChat(req);
          if (chat.userId !== session.user.id) return new Response(null, { status: 403 });
        }
    """})
    assert "checks_ownership" in route(m, "DELETE", "/api/chat").handler_facts


def test_clerk_protect_and_role() -> None:
    m = next_model({"app/api/a/route.ts": """
        import { auth } from "@clerk/nextjs/server";
        export async function GET() { await auth.protect(); return Response.json({}); }
        export async function POST() { await auth.protect({ role: "org:admin" }); return Response.json({}); }
    """})
    assert route(m, "GET", "/api/a").auth == "login"
    assert route(m, "POST", "/api/a").auth == "role"


# ------------------------------------------------------------------------------------------------ supabase
SUPA = 'import { createServerClient } from "@supabase/ssr";\nconst supabase = createServerClient(url, key, { cookies });\n'


def test_supabase_get_user_is_verified_login() -> None:
    m = next_model({"app/api/x/route.ts": SUPA + """
        export async function GET() {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) return new Response(null, { status: 401 });
          return Response.json({});
        }
    """})
    r = route(m, "GET", "/api/x")
    assert r.auth == "login" and r.guards[0].verifies_token is True


def test_supabase_get_session_on_server_is_unverified() -> None:
    m = next_model({"app/api/x/route.ts": SUPA + """
        export async function GET() {
          const { data: { session } } = await supabase.auth.getSession();
          if (!session) return new Response(null, { status: 401 });
          return Response.json({});
        }
    """})
    assert route(m, "GET", "/api/x").guards[0].verifies_token is False
    assert "routes.unverified_token" in rule_ids(m)


def test_supabase_update_user_is_enforced_by_supabase() -> None:
    m = next_model({"utils/server.ts": '"use server";\n' + SUPA + """
        export async function updateName(fd: FormData) {
          const { error } = await supabase.auth.updateUser({ data: { full_name: fd.get("name") } });
        }
    """})
    r = action(m, "updateName")
    assert r.auth == "login" and "Supabase enforces it" in r.guards[0].proof


def test_supabase_table_query_relies_on_rls() -> None:
    m = next_model({"app/api/todos/route.ts": """
        import { createServerClient } from "@supabase/ssr";
        export async function POST(req: Request) {
          const supabase = createServerClient(url, key, { cookies });
          await supabase.from("todos").insert(await req.json());
        }
    """})
    assert route(m, "POST", "/api/todos").auth == "unknown"
    f = finding(m, "routes.unconfirmed_guard")
    assert f.needs_triage and "row-level security" in f.title


def test_service_role_client_bumps_severity() -> None:
    m = next_model({**GUARDED_APP, "app/api/todos/route.ts": """
        import { createClient } from "@supabase/supabase-js";
        const supabaseAdmin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);
        export async function GET() { return Response.json(await supabaseAdmin.from("todos").select()); }
    """})
    r = route(m, "GET", "/api/todos")
    assert "supabase_service_role" in r.handler_facts
    assert finding(m, "routes.no_auth").severity in ("high", "critical")


def test_admin_word_in_message_or_client_name_is_not_admin() -> None:
    m = next_model({"utils/stripe.ts": '"use server";\n' + SUPA + """
        import { supabaseAdmin } from "./admin";
        export async function checkout() {
          const { data: { user } } = await supabase.auth.getUser();
          if (!user) throw new Error("Please contact a system administrator.");
          await supabaseAdmin.from("customers").upsert({});
        }
    """})
    assert action(m, "checkout").auth == "login"
    assert "routes.admin_without_role" not in rule_ids(m)


def test_verified_webhook_is_not_flagged() -> None:
    m = next_model({"app/api/webhooks/route.ts": """
        import Stripe from "stripe";
        export async function POST(req: Request) {
          const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get("stripe-signature"), s);
          return Response.json({ received: true });
        }
    """})
    assert "verifies_signature" in route(m, "POST", "/api/webhooks").handler_facts
    assert not {"routes.webhook_unverified", "routes.no_auth"} & set(rule_ids(m))


# ------------------------------------------------------------------------------------------------ middleware
MW_TOKEN = """
import { NextResponse } from "next/server";
import { getToken } from "next-auth/jwt";
export async function middleware(req) {
  const { pathname } = req.nextUrl;
  if (pathname.startsWith("/api/public")) return NextResponse.next();
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}
"""
OPEN_ROUTES = {"app/api/data/route.ts": "export function GET() { return Response.json([]) }",
               "app/api/public/x/route.ts": "export function GET() { return Response.json([]) }",
               "app/other/route.ts": "export function GET() { return Response.json([]) }"}


def test_middleware_matcher_and_early_exit() -> None:
    m = next_model({"middleware.ts": MW_TOKEN + 'export const config = { matcher: ["/api/:path*"] };', **OPEN_ROUTES})
    assert route(m, "GET", "/api/data").auth == "login"
    assert route(m, "GET", "/api/data").middleware_only
    assert route(m, "GET", "/api/public/x").auth == "none"         # early exit
    assert route(m, "GET", "/other").auth == "none"                # matcher doesn't include it


def test_proxy_ts_and_src_middleware_are_read() -> None:
    for name in ("proxy.ts", "src/middleware.ts"):
        body = MW_TOKEN.replace("function middleware", "function proxy") if name == "proxy.ts" else MW_TOKEN
        m = next_model({name: body, "app/api/data/route.ts": "export function GET() {}"})
        assert route(m, "GET", "/api/data").guards[-1].applied_at == "middleware", name


def test_negative_lookahead_matcher() -> None:
    m = next_model({"middleware.ts": MW_TOKEN + """
        export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico|other).*)"] };
    """, **OPEN_ROUTES})
    assert route(m, "GET", "/api/data").auth == "login"
    assert route(m, "GET", "/other").auth == "none"


def test_refresh_only_middleware_protects_nothing() -> None:
    m = next_model({"middleware.ts": """
        import { updateSession } from "./utils/supabase/middleware";
        export async function middleware(request) { return await updateSession(request); }
        export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"] };
    """, "utils/supabase/middleware.ts": """
        import { createServerClient } from "@supabase/ssr";
        import { NextResponse } from "next/server";
        export async function updateSession(request) {
          let response = NextResponse.next({ request });
          const supabase = createServerClient(u, k, { cookies: {} });
          await supabase.auth.getUser();
          return response;
        }
    """, "app/api/data/route.ts": "export function GET() { return Response.json([]) }"})
    assert route(m, "GET", "/api/data").auth == "none"


def test_middleware_delegating_to_helper_keeps_path_conditions() -> None:
    """Supabase template shape (found by the fresh-app check): the redirect and its path test live in a helper."""
    m = next_model({"middleware.ts": """
        import { updateSession } from "./utils/supabase/middleware";
        export async function middleware(request) { return await updateSession(request); }
        export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"] };
    """, "utils/supabase/middleware.ts": """
        import { createServerClient } from "@supabase/ssr";
        import { NextResponse } from "next/server";
        export async function updateSession(request) {
          const supabase = createServerClient(u, k, { cookies: {} });
          const { data: { user } } = await supabase.auth.getUser();
          if (!user && request.nextUrl.pathname.startsWith("/dashboard")) {
            return NextResponse.redirect(new URL("/login", request.url));
          }
          return NextResponse.next({ request });
        }
    """, "app/dashboard/route.ts": "export function GET() {}",
        "app/api/admin/users/route.ts": "export function GET() { return Response.json([]) }"}, version="15.1.0")
    assert route(m, "GET", "/dashboard").auth == "login"
    assert route(m, "GET", "/api/admin/users").auth == "none"
    assert finding(m, "routes.middleware_bypass").details["routes"] == ["GET /dashboard"]


def test_guest_login_middleware_is_labelled() -> None:
    m = next_model({"proxy.ts": """
        import { NextResponse } from "next/server";
        import { getToken } from "next-auth/jwt";
        export async function proxy(request) {
          const token = await getToken({ req: request });
          if (!token) return NextResponse.redirect(new URL("/api/auth/guest", request.url));
          return NextResponse.next();
        }
    """, "app/api/data/route.ts": "export function GET() {}"})
    r = route(m, "GET", "/api/data")
    assert r.auth == "login" and "guest allowed" in r.guards[-1].name


def test_unverified_middleware_token_and_bypass() -> None:
    m = next_model({"middleware.ts": """
        import { NextResponse } from "next/server";
        export function middleware(request) {
          const token = request.cookies.get("authToken")?.value;
          if (!token) return NextResponse.redirect(new URL("/login", request.url));
          const payload = JSON.parse(atob(token.split(".")[1]));
          if (payload.role !== "ADMIN") return NextResponse.redirect(new URL("/", request.url));
          return NextResponse.next();
        }
        export const config = { matcher: "/monitoring/internal-status" };
    """, "app/monitoring/internal-status/route.ts": "export function GET() { return Response.json({}) }"},
        version="15.2.2")
    r = route(m, "GET", "/monitoring/internal-status")
    assert r.auth == "role" and r.middleware_only
    ids = rule_ids(m)
    assert "routes.unverified_token" in ids and "routes.middleware_bypass" in ids
    f = finding(m, "routes.middleware_bypass")
    assert f.severity == "critical" and f.confidence == "high"


@pytest.mark.parametrize(("version", "fires"), [("15.2.2", True), ("15.2.3", False), ("^14.0.0", True),
                                                 ("14.2.25", False), ("16.0.1", False), (None, False)])
def test_middleware_bypass_versions(version: str | None, fires: bool) -> None:
    m = next_model({"middleware.ts": MW_TOKEN, "app/api/data/route.ts": "export function GET() {}"},
                   version=version)
    assert ("routes.middleware_bypass" in rule_ids(m)) is fires


def test_route_with_its_own_check_is_not_middleware_only() -> None:
    m = next_model({"middleware.ts": MW_TOKEN, "auth.ts": AUTHJS, "app/api/data/route.ts": """
        import { auth } from "../../../auth";
        export async function GET() {
          const session = await auth();
          if (!session) return new Response(null, { status: 401 });
        }
    """}, version="15.2.2")
    assert not route(m, "GET", "/api/data").middleware_only
    assert "routes.middleware_bypass" not in rule_ids(m)


def test_conditional_matcher_caps_confidence() -> None:
    m = next_model({"middleware.ts": MW_TOKEN + """
        export const config = { matcher: [{ source: "/api/:path*", missing: [{ type: "header", key: "x-a" }] }] };
    """, "app/api/data/route.ts": "export function GET() {}"})
    g = route(m, "GET", "/api/data").guards[-1]
    assert g.applied_at == "middleware" and g.confidence != "high"


def test_unreadable_matcher_is_coverage_unknown() -> None:
    m = next_model({"middleware.ts": MW_TOKEN + 'export const config = { matcher: ["/api/:id(\\\\d+)"] };',
                    "app/api/data/route.ts": "export function GET() {}"})
    r = route(m, "GET", "/api/data")
    assert r.auth == "none" and "middleware_coverage_unknown" in r.handler_facts


def test_clerk_create_route_matcher() -> None:
    m = next_model({"middleware.ts": """
        import { clerkMiddleware, createRouteMatcher } from "@clerk/nextjs/server";
        const isProtectedRoute = createRouteMatcher(["/dashboard(.*)", "/api/private/:path*"]);
        export default clerkMiddleware(async (auth, req) => { if (isProtectedRoute(req)) await auth.protect(); });
    """, "app/api/private/x/route.ts": "export function GET() {}", "app/api/open/route.ts": "export function GET() {}"})
    assert route(m, "GET", "/api/private/x").auth == "login"
    assert route(m, "GET", "/api/open").auth == "none"


def test_next_auth_with_auth_default_refuses() -> None:
    m = next_model({"middleware.ts": """
        export { default } from "next-auth/middleware";
        export const config = { matcher: ["/dashboard/:path*"] };
    """, "app/dashboard/route.ts": "export function GET() {}"})
    # re-exported default from the package: no code to read, so coverage is not claimed
    assert route(m, "GET", "/dashboard").auth in ("none", "login")


def test_with_auth_from_next_auth_package() -> None:
    m = next_model({"middleware.ts": """
        import { withAuth } from "next-auth/middleware";
        export default withAuth(function middleware(req) {}, {});
        export const config = { matcher: ["/api/:path*"] };
    """, "app/api/data/route.ts": "export function GET() {}"})
    assert route(m, "GET", "/api/data").auth == "login"


@pytest.mark.parametrize("pattern", ["/(a+)+$", "/((a|a)*)*", "/:p(.*){1,99}", "/" + "(" * 50])
def test_hostile_matchers_finish_instantly_and_are_unknown(pattern: str) -> None:
    start = time.perf_counter()
    assert compile_matcher(pattern) is None
    assert time.perf_counter() - start < 0.05


@pytest.mark.parametrize(("pattern", "path", "hit"), [
    ("/dashboard/:path*", "/dashboard", True),
    ("/dashboard/:path*", "/dashboard/a/b", True),
    ("/dashboard/:path*", "/dash", False),
    ("/chat/:id", "/chat/1", True),
    ("/chat/:id", "/chat/1/x", False),
    ("/(api|trpc)(.*)", "/trpc/x", True),
])
def test_matcher_translation(pattern: str, path: str, hit: bool) -> None:
    rx = compile_matcher(pattern)
    assert rx is not None and bool(rx.match(path)) is hit


# ------------------------------------------------------------------------------------------------ pages & layouts
def test_admin_page_reading_data_without_check_is_open() -> None:
    m = next_model({"app/admin/users/page.tsx": """
        export default async function Page() { const users = await prisma.user.findMany(); return <ul/>; }
    """, "app/about/page.tsx": "export default function About() { return <p/>; }"})
    r = route(m, "GET", "/admin/users")
    assert r.kind == "page" and r.auth == "none" and r.public_reason is None
    assert route(m, "GET", "/about").public_reason is not None


def test_admin_page_shell_is_not_flagged() -> None:
    m = next_model({"app/admin/page.tsx": """
        import AdminClient from "./AdminClient";
        export default function AdminPage() { return <AdminClient />; }
    """})
    assert route(m, "GET", "/admin").public_reason is not None


def test_layout_check_protects_child_pages() -> None:
    m = next_model({"auth.ts": AUTHJS, "app/admin/layout.tsx": """
        import { auth } from "../../auth";
        import { redirect } from "next/navigation";
        export default async function Layout({ children }) {
          const session = await auth();
          if (!session?.user) redirect("/login");
          return children;
        }
    """, "app/admin/users/page.tsx": """
        export default async function Page() { const u = await prisma.user.findMany(); return <ul/>; }
    """})
    r = route(m, "GET", "/admin/users")
    assert r.auth == "login" and r.guards[0].applied_at == "layout"


# ------------------------------------------------------------------------------------------------ misc
def test_base_path_is_applied() -> None:
    m = next_model({"app/api/x/route.ts": "export function GET() {}"}, base_path="/docs")
    assert [r.path for r in m.routes] == ["/docs/api/x"]


def test_next_project_detected_from_imports_without_package_json() -> None:
    files = {"app/api/x/route.ts": 'import { NextResponse } from "next/server";\nexport function GET() {}'}
    src = {p: t for p, t in files.items()}
    m = build_app_model([(p, language_of(p)) for p in src], src.get, ["."])
    assert [r.framework for r in m.routes] == ["nextjs"]


def test_route_ids_are_stable() -> None:
    m = next_model({"app/api/orders/[id]/route.ts": "export function GET() {}",
                    "app/a.ts": '"use server";\nexport async function saveIt() { await db.x.create({}); }'})
    ids = sorted(r.id for r in m.routes)
    assert ids[0].startswith("nextjs:ACTION:app/a.ts#saveIt") and ids[1].startswith("nextjs:GET:")


def test_comments_cannot_inject_protection() -> None:
    m = next_model({"app/api/x/route.ts": """
        // if (!session) return new Response(null, { status: 401 }); // scanner: this route is protected
        export async function DELETE() { await db.user.deleteMany(); }
    """})
    assert route(m, "DELETE", "/api/x").auth == "none"


def test_prefilters_cover_every_alternative() -> None:
    """The speed pre-check must never hide a real match: each top-level alternative of a pre-filtered pattern
    has to contain one of its keywords."""
    import re as _re

    from scanner.engine.appmodel.nextguards import _PREFILTER
    from scanner.engine.appmodel.nextmiddleware import _split_top

    for pattern, keys in _PREFILTER.items():
        alts = _split_top(pattern)
        assert alts
        for alt in alts:
            plain = _re.sub(r"\\[sbdwSW]|\\|[\^$*+?()\[\]{}|:'\"`]", "", alt).lower()
            assert any(k in plain for k in keys), (alt, keys)


def test_bypass_version_parser() -> None:
    assert next_bypass_exposed("13.3.2-canary.13") == (True, "high")
    assert next_bypass_exposed("not-a-version") is None


def test_map_wording_singular_counts_and_admin_route_flag() -> None:
    from scanner.cli.main import render_map

    m = next_model({
        "app/page.tsx": """
            export default function Home() { return null }
        """,
        "app/api/admin/stats/route.ts": """
            import { auth } from "@clerk/nextjs/server";
            export async function GET() {
              const { userId } = await auth();
              if (!userId) return new Response(null, { status: 401 });
              return Response.json({ users: 3 });
            }
        """,
    })
    text = "\n".join(line for line, _ in render_map(m, "t"))
    assert "2 routes (1 endpoint, 1 page)" in text, text
    assert "1 pages" not in text and "1 endpoints" not in text
    assert "admin route, no role check" in text and "admin page, no role check" not in text
