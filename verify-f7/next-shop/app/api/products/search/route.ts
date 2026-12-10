import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams.get("q") ?? "";
  const rows = await prisma.$queryRawUnsafe(
    `SELECT id, name, price FROM "Product" WHERE name ILIKE '%${q}%' LIMIT 20`
  );
  return NextResponse.json(rows);
}
