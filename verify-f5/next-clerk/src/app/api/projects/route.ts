import { NextResponse } from "next/server";
import { db } from "@/lib/db";

export async function GET() {
  return NextResponse.json(await db.project.findMany({}));
}

export async function POST(req: Request) {
  const body = await req.json();
  return NextResponse.json(await db.project.create({ data: body }));
}
