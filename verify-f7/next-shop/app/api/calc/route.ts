import { NextResponse } from "next/server";
import { calcSchema } from "@/lib/calc";

export async function POST(request: Request) {
  const { a, b, op } = calcSchema.parse(await request.json());
  return NextResponse.json({ result: eval(`${a} ${op} ${b}`) });
}
