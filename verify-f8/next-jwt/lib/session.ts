import { SignJWT, jwtVerify } from "jose";
import { cookies } from "next/headers";

const secretKey = new TextEncoder().encode(process.env.SESSION_SECRET ?? "dev-session-secret");

export async function createSession(userId: string) {
  const token = await new SignJWT({ userId }).setProtectedHeader({ alg: "HS256" }).setExpirationTime("7d")
    .sign(secretKey);
  (await cookies()).set("session", token, { httpOnly: true, secure: true, sameSite: "lax", path: "/" });
}

export async function readSession(token: string) {
  const { payload } = await jwtVerify(token, secretKey, { algorithms: ["HS256"] });
  return payload;
}
