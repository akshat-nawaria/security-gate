import { createClient } from "@/utils/supabase/server";

export default async function Dashboard() {
  const supabase = await createClient();
  const { data: notes } = await supabase.from("notes").select("*");
  return <ul>{notes?.map((n) => <li key={n.id}>{n.title}</li>)}</ul>;
}
