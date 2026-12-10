import { readFile } from "fs/promises";
import { basename, join } from "path";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const file = basename(searchParams.get("file") ?? "default.png");
  const data = await readFile(join(process.cwd(), "avatars", file));
  return new Response(data);
}
