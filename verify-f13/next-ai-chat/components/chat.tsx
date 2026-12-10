"use client";
import { useChat } from "@ai-sdk/react";
import DOMPurify from "dompurify";
import { marked } from "marked";

export function Chat() {
  const { messages } = useChat();
  return (
    <div>
      {messages.map((m) => (
        <div key={m.id}>
          <div dangerouslySetInnerHTML={{ __html: m.content }} />
          <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(marked.parse(m.content) as string) }} />
        </div>
      ))}
    </div>
  );
}
