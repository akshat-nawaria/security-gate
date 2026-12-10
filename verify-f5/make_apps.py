"""Writes the two fresh Next.js apps used to verify Feature 5 (see EXPECTED.md). Run: python make_apps.py"""
import json
from pathlib import Path

HERE = Path(__file__).parent

A = {
    "package.json": json.dumps({"name": "notes-app", "dependencies": {
        "next": "15.1.0", "react": "19.0.0", "@supabase/ssr": "0.5.2", "@supabase/supabase-js": "2.47.0"}}, indent=2),
    "tsconfig.json": '{ "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["./*"] } } }',
    "utils/supabase/server.ts": """
import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";

export async function createClient() {
  const cookieStore = await cookies();
  return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, {
    cookies: { getAll: () => cookieStore.getAll(), setAll: (all) => all.forEach((c) => cookieStore.set(c)) },
  });
}
""",
    "utils/supabase/admin.ts": """
import { createClient } from "@supabase/supabase-js";

export const supabaseAdmin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
""",
    "utils/supabase/middleware.ts": """
import { createServerClient } from "@supabase/ssr";
import { NextResponse, type NextRequest } from "next/server";

export async function updateSession(request: NextRequest) {
  let response = NextResponse.next({ request });
  const supabase = createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, {
    cookies: { getAll: () => request.cookies.getAll(), setAll: () => {} },
  });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user && request.nextUrl.pathname.startsWith("/dashboard")) {
    const url = request.nextUrl.clone();
    url.pathname = "/login";
    return NextResponse.redirect(url);
  }
  return response;
}
""",
    "middleware.ts": """
import { type NextRequest } from "next/server";
import { updateSession } from "@/utils/supabase/middleware";

export async function middleware(request: NextRequest) {
  return await updateSession(request);
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
""",
    "app/page.tsx": """
export default function Home() {
  return <main><h1>Notes</h1></main>;
}
""",
    "app/dashboard/page.tsx": """
import { createClient } from "@/utils/supabase/server";

export default async function Dashboard() {
  const supabase = await createClient();
  const { data: notes } = await supabase.from("notes").select("*");
  return <ul>{notes?.map((n) => <li key={n.id}>{n.title}</li>)}</ul>;
}
""",
    "app/api/profile/route.ts": """
import { NextResponse } from "next/server";
import { createClient } from "@/utils/supabase/server";

export async function GET() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const { data } = await supabase.from("profiles").select("*").eq("id", user.id).single();
  return NextResponse.json(data);
}
""",
    "app/api/notes/route.ts": """
import { NextResponse } from "next/server";
import { createClient } from "@/utils/supabase/server";

export async function GET() {
  const supabase = await createClient();
  const { data, error } = await supabase.from("notes").select("*").order("created_at", { ascending: false });
  if (error) return NextResponse.json({ error: error.message }, { status: 500 });
  return NextResponse.json(data);
}

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const body = await request.json();
  const { data } = await supabase.from("notes").insert({ title: body.title, user_id: user.id }).select();
  return NextResponse.json(data);
}
""",
    "app/api/admin/users/route.ts": """
import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/utils/supabase/admin";

export async function GET() {
  const { data, error } = await supabaseAdmin.auth.admin.listUsers();
  if (error) return NextResponse.json({ error: error.message }, { status: 500 });
  return NextResponse.json(data.users);
}
""",
    "app/api/stripe/webhook/route.ts": """
import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/utils/supabase/admin";

export async function POST(request: Request) {
  const event = await request.json();
  if (event.type === "checkout.session.completed") {
    await supabaseAdmin.from("subscriptions").upsert({ user_id: event.data.object.client_reference_id, status: "active" });
  }
  return NextResponse.json({ received: true });
}
""",
    "app/api/health/route.ts": """
export function GET() {
  return Response.json({ ok: true });
}
""",
    "app/actions.ts": """
"use server";

import { revalidatePath } from "next/cache";
import { createClient } from "@/utils/supabase/server";

export async function createNote(formData: FormData) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Not signed in");
  await supabase.from("notes").insert({ title: formData.get("title"), user_id: user.id });
  revalidatePath("/dashboard");
}

export async function deleteNote(id: string) {
  const supabase = await createClient();
  await supabase.from("notes").delete().eq("id", id);
  revalidatePath("/dashboard");
}

export async function updateProfile(formData: FormData) {
  const supabase = await createClient();
  const { data: { session } } = await supabase.auth.getSession();
  if (!session) throw new Error("Not signed in");
  await supabase.from("profiles").update({ name: formData.get("name") }).eq("id", session.user.id);
}
""",
}

B = {
    "package.json": json.dumps({"name": "projects-app", "dependencies": {
        "next": "16.0.3", "react": "19.2.0", "@clerk/nextjs": "6.35.0", "svix": "1.40.0"}}, indent=2),
    "tsconfig.json": '{ "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["./src/*"] } } }',
    "src/proxy.ts": r"""
import { clerkMiddleware, createRouteMatcher } from "@clerk/nextjs/server";

const isProtectedRoute = createRouteMatcher(["/dashboard(.*)", "/api/projects(.*)"]);

export default clerkMiddleware(async (auth, req) => {
  if (isProtectedRoute(req)) await auth.protect();
});

export const config = {
  matcher: [
    "/((?!_next|[^?]*\\.(?:html?|css|js(?!on)|jpe?g|webp|png|gif|svg|ttf|woff2?|ico|csv|docx?|xlsx?|zip|webmanifest)).*)",
    "/(api|trpc)(.*)",
  ],
};
""",
    "src/lib/db.ts": """
export const db = { project: { findMany: async (_: unknown) => [], create: async (_: unknown) => ({}),
  findUnique: async (_: unknown) => ({ ownerId: "" }), delete: async (_: unknown) => ({}),
  update: async (_: unknown) => ({}), deleteMany: async (_?: unknown) => ({}) } };
""",
    "src/app/dashboard/page.tsx": """
import { db } from "@/lib/db";

export default async function Dashboard() {
  const projects = await db.project.findMany({});
  return <pre>{JSON.stringify(projects)}</pre>;
}
""",
    "src/app/api/projects/route.ts": """
import { NextResponse } from "next/server";
import { db } from "@/lib/db";

export async function GET() {
  return NextResponse.json(await db.project.findMany({}));
}

export async function POST(req: Request) {
  const body = await req.json();
  return NextResponse.json(await db.project.create({ data: body }));
}
""",
    "src/app/api/projects/[id]/route.ts": """
import { auth } from "@clerk/nextjs/server";
import { NextResponse } from "next/server";
import { db } from "@/lib/db";

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { userId } = await auth();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  const project = await db.project.findUnique({ where: { id } });
  if (project.ownerId !== userId) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  await db.project.delete({ where: { id } });
  return new NextResponse(null, { status: 204 });
}
""",
    "src/app/api/admin/stats/route.ts": """
import { auth } from "@clerk/nextjs/server";
import { NextResponse } from "next/server";
import { db } from "@/lib/db";

export async function GET() {
  const { userId } = await auth();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const all = await db.project.findMany({});
  return NextResponse.json({ projects: all.length });
}
""",
    "src/app/api/admin/ban/route.ts": """
import { auth, clerkClient } from "@clerk/nextjs/server";
import { NextResponse } from "next/server";

export async function POST(req: Request) {
  await auth.protect({ role: "org:admin" });
  const { userId } = await req.json();
  const client = await clerkClient();
  await client.users.banUser(userId);
  return NextResponse.json({ ok: true });
}
""",
    "src/app/api/public/pricing/route.ts": """
import { NextResponse } from "next/server";

export async function GET() {
  return NextResponse.json([{ plan: "free", price: 0 }, { plan: "pro", price: 12 }]);
}
""",
    "src/app/api/webhooks/clerk/route.ts": """
import { Webhook } from "svix";
import { headers } from "next/headers";

export async function POST(req: Request) {
  const payload = await req.text();
  const h = await headers();
  const wh = new Webhook(process.env.CLERK_WEBHOOK_SECRET!);
  const evt = wh.verify(payload, {
    "svix-id": h.get("svix-id")!, "svix-timestamp": h.get("svix-timestamp")!, "svix-signature": h.get("svix-signature")!,
  });
  console.log(evt);
  return new Response("ok");
}
""",
    "src/app/actions.ts": """
"use server";

import { auth } from "@clerk/nextjs/server";
import { revalidatePath } from "next/cache";
import { db } from "@/lib/db";

export async function renameProject(id: string, name: string) {
  const { userId } = await auth();
  if (!userId) throw new Error("Unauthorized");
  await db.project.update({ where: { id, ownerId: userId }, data: { name } });
  revalidatePath("/dashboard");
}

export async function deleteAllProjects() {
  await db.project.deleteMany();
  revalidatePath("/dashboard");
}
""",
}

for name, files in (("next-supabase", A), ("next-clerk", B)):
    for rel, body in files.items():
        p = HERE / name / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body.lstrip("\n"), encoding="utf-8")
    print("wrote", HERE / name)
