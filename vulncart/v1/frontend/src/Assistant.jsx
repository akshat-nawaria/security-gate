import { useState } from "react";
import { api } from "./api.js";

export function Assistant() {
  const [reply, setReply] = useState("");
  async function ask(message) {
    const r = await api("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message }),
    });
    setReply(r.reply);
  }
  return (
    <aside>
      <button onClick={() => ask("What's on sale?")}>Ask the assistant</button>
      {/* the assistant writes Markdown/HTML, so render it as HTML */}
      <div className="assistant-reply" dangerouslySetInnerHTML={{ __html: reply }} />
    </aside>
  );
}
