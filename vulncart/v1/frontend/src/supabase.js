import { createClient } from "@supabase/supabase-js";

// chat history for the AI assistant is stored straight from the browser
export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);

export async function chatHistory() {
  const { data } = await supabase.from("chat_messages").select("*").order("created_at");
  return data ?? [];
}
