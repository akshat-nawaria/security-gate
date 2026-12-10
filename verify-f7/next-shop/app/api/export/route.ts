import { NextResponse } from "next/server";
import { exec } from "child_process";

export async function POST(request: Request) {
  const body = await request.json();
  exec(`zip -r /tmp/export.zip ./exports/${body.folder}`);
  return NextResponse.json({ started: true });
}
