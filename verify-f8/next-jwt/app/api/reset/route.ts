import { prisma } from "@/lib/prisma";

export async function POST(request: Request) {
  const { email } = await request.json();
  const token = crypto.randomUUID();
  await prisma.resetToken.create({ data: { email, token } });
  return Response.json({ sent: true });
}
