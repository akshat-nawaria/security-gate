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
