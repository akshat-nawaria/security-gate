export async function GET() {
  return Response.json({ versions: process.versions, env: process.env });
}
