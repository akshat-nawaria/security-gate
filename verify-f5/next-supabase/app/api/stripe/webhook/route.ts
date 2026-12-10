import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/utils/supabase/admin";

export async function POST(request: Request) {
  const event = await request.json();
  if (event.type === "checkout.session.completed") {
    await supabaseAdmin.from("subscriptions").upsert({ user_id: event.data.object.client_reference_id, status: "active" });
  }
  return NextResponse.json({ received: true });
}
