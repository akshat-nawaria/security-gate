import { NextResponse } from "next/server";

const RATES_API = process.env.RATES_API!;

export async function GET(request: Request) {
  const base = new URL(request.url).searchParams.get("base") ?? "USD";
  const res = await fetch(`${RATES_API}/latest?base=${base}`);
  return NextResponse.json(await res.json());
}
