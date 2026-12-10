import jwt from "jsonwebtoken";

const PARTNER_PUBLIC_KEY = process.env.PARTNER_PUBLIC_KEY!;

export async function POST(request: Request) {
  const { token } = await request.json();
  const claims = jwt.verify(token, PARTNER_PUBLIC_KEY);
  return Response.json({ claims });
}
