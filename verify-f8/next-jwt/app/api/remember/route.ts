import { cookies } from "next/headers";

export async function POST() {
  const t = crypto.randomUUID();
  (await cookies()).set("remember_token", t, { secure: true, maxAge: 60 * 60 * 24 * 30 });
  return Response.json({ ok: true });
}
