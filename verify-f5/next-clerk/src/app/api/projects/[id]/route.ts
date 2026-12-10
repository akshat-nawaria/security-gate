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
