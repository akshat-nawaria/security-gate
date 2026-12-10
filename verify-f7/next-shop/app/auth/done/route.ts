import { NextResponse } from "next/server";

export async function GET(request: Request) {
  const tab = new URL(request.url).searchParams.get("tab") ?? "home";
  return NextResponse.redirect(new URL(`/dashboard/${tab}`, request.url));
}
