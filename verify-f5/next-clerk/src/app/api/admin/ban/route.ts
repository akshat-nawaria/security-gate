import { auth, clerkClient } from "@clerk/nextjs/server";
import { NextResponse } from "next/server";

export async function POST(req: Request) {
  await auth.protect({ role: "org:admin" });
  const { userId } = await req.json();
  const client = await clerkClient();
  await client.users.banUser(userId);
  return NextResponse.json({ ok: true });
}
