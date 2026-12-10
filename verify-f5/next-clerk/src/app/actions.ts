"use server";

import { auth } from "@clerk/nextjs/server";
import { revalidatePath } from "next/cache";
import { db } from "@/lib/db";

export async function renameProject(id: string, name: string) {
  const { userId } = await auth();
  if (!userId) throw new Error("Unauthorized");
  await db.project.update({ where: { id, ownerId: userId }, data: { name } });
  revalidatePath("/dashboard");
}

export async function deleteAllProjects() {
  await db.project.deleteMany();
  revalidatePath("/dashboard");
}
