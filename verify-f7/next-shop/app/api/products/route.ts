import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams.get("q") ?? "";
  const rows = await prisma.$queryRaw`SELECT id, name FROM "Product" WHERE name ILIKE ${"%" + q + "%"}`;
  return NextResponse.json(rows);
}
