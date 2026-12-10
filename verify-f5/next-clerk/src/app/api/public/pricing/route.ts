import { NextResponse } from "next/server";

export async function GET() {
  return NextResponse.json([{ plan: "free", price: 0 }, { plan: "pro", price: 12 }]);
}
