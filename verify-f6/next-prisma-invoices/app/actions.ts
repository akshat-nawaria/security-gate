"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function markPaid(invoiceId: string) {
  const session = await auth();
  if (!session?.user) throw new Error("Unauthorized");
  await prisma.invoice.update({ where: { id: invoiceId }, data: { paid: true } });
  revalidatePath("/invoices");
}
