import { redirect } from "next/navigation";

export default async function GoPage({ searchParams }: { searchParams: Promise<{ to?: string }> }) {
  const { to } = await searchParams;
  redirect(to ?? "/");
}
