import { db } from "@/lib/db";

export default async function Dashboard() {
  const projects = await db.project.findMany({});
  return <pre>{JSON.stringify(projects)}</pre>;
}
