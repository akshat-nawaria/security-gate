import { eq } from "drizzle-orm";
import { db } from "@/lib/db";
import { docs } from "@/lib/db/schema";

export async function getDocById(id: string) {
  const [doc] = await db.select().from(docs).where(eq(docs.id, id));
  return doc;
}
