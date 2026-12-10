import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function POST(request: Request) {
  const ip = request.headers.get("x-forwarded-for") ?? "0.0.0.0";
  await prisma.$executeRawUnsafe(`INSERT INTO "Visit" (ip) VALUES ('${ip}')`);
  return NextResponse.json({ ok: true });
}
