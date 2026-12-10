"use server";

import { auth } from "@clerk/nextjs/server";
import { eq } from "drizzle-orm";
import { db } from "@/lib/db";
import { docs } from "@/lib/db/schema";

export async function renameDoc(id: string, title: string) {
  const { userId } = await auth();
  if (!userId) throw new Error("Unauthorized");
  await db.update(docs).set({ title }).where(eq(docs.id, id));
}
