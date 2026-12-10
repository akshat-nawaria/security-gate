import { NextResponse } from "next/server";

export async function POST(request: Request) {
  const { url } = await request.json();
  const res = await fetch(url);
  const html = await res.text();
  const title = html.match(/<title>(.*?)<\/title>/)?.[1] ?? "";
  return NextResponse.json({ title });
}
