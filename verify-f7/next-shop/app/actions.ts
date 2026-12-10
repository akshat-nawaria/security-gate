"use server";
import { exec } from "child_process";
import { redirect } from "next/navigation";

export async function runReport(name: string) {
  exec(`./bin/report ${name}`);
}

export async function goBack(path: string) {
  redirect(path);
}
