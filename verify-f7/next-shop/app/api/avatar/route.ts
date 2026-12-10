import { readFile } from "fs/promises";
import { join } from "path";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const file = searchParams.get("file") ?? "default.png";
  const data = await readFile(join(process.cwd(), "avatars", file));
  return new Response(data);
}
