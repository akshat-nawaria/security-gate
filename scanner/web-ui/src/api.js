// Small fetch helpers. Errors carry the API's own message ("detail") so the UI can show it as is.

async function call(path, options = {}) {
  let res;
  const method = (options.method || "GET").toUpperCase();
  // every state-changing call carries the same-site header the server requires (Feature 15, CSRF)
  const headers = method === "GET" ? options.headers : { ...(options.headers || {}), "X-Requested-With": "security-gate" };
  try {
    res = await fetch(path, { ...options, headers, credentials: "same-origin" });
  } catch {
    throw new Error("Can't reach the server. Check your connection and try again.");
  }
  let body = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }
  if (!res.ok) {
    const detail = body && typeof body.detail === "string" ? body.detail : `Request failed (${res.status}).`;
    const err = new Error(detail);
    err.status = res.status;
    throw err;
  }
  return body;
}

export const getInfo = () => call("/api/info");
export const getDemos = () => call("/api/demos");
export const getScan = (id) => call(`/api/scans/${encodeURIComponent(id)}`);

export const explainFinding = (id, idx) =>
  call(`/api/scans/${encodeURIComponent(id)}/findings/${idx}/ai`, { method: "POST" });

export const scanRepo = (repo, ref) =>
  call("/api/scans", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ repo, ref: ref || null }),
  });

export const scanDemo = (demo) =>
  call("/api/scans", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ demo }),
  });

export const scanZip = (file) => {
  const form = new FormData();
  form.append("file", file);
  return call("/api/scans/upload", { method: "POST", body: form });
};

const json = (method, body) => ({
  method,
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body || {}),
});

export const getMe = () => call("/api/auth/me");
export const signUp = (email, password) => call("/api/auth/signup", json("POST", { email, password }));
export const logIn = (email, password) => call("/api/auth/login", json("POST", { email, password }));
export const logOut = () => call("/api/auth/logout", json("POST"));
export const getDashboard = () => call("/api/dashboard");
export const getMyScans = () => call("/api/my/scans");
