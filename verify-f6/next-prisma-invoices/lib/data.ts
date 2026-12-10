import { prisma } from "@/lib/prisma";

export async function deleteInvoice(invoiceId: string) {
  return prisma.invoice.delete({ where: { id: invoiceId } });
}
