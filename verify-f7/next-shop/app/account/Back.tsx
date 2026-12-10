"use client";
import { useRouter, useSearchParams } from "next/navigation";

export function Back() {
  const router = useRouter();
  const back = useSearchParams().get("back") ?? "/";
  const go = () => {
    if (back.startsWith("/") && !back.startsWith("//")) {
      router.push(back);
    }
  };
  return <button onClick={go}>Back</button>;
}
