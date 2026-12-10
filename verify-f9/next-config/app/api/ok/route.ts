export async function GET() {
  try {
    return Response.json({ ok: await ping() });
  } catch (e) {
    console.error((e as Error).stack);
    return Response.json({ error: "failed" }, { status: 500 });
  }
}

async function ping() {
  return true;
}
