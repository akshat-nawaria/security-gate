"use client";
import { useSearchParams } from "next/navigation";

export default function LoginForm() {
  const searchParams = useSearchParams();
  const next = searchParams.get("next");

  async function onSubmit() {
    await fetch("/api/login", { method: "POST" });
    if (next) {
      window.location.href = next;
    }
  }
  return <form action={onSubmit}><button>Sign in</button></form>;
}
