import bcrypt from "bcryptjs";
import { prisma } from "@/lib/prisma";
import { logger } from "@/lib/logger";
import { createSession } from "@/lib/session";

export async function POST(request: Request) {
  const { email, password } = await request.json();
  logger.info({ email, password }, "login attempt");
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    return Response.json({ error: "invalid" }, { status: 401 });
  }
  await createSession(user.id);
  return Response.json({ ok: true });
}
