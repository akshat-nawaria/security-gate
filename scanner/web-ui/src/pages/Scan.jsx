import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { getScan } from "../api.js";
import Report from "../components/Report.jsx";

const STEP_LABEL = {
  download: "Download the code from GitHub",
  unpack: "Unpack the zip",
  load: "Load the demo app",
  secrets: "Look for secrets",
  deps: "Check packages (OSV, npm, PyPI)",
  map: "Build the app map: routes, login checks, data access",
  routes: "Route rules: login, other users' data, injection",
  auth: "Login & session",
  config: "Configuration",
  database: "Database access rules (Supabase, Firebase)",
  ai: "AI-app risks (prompts, model output, agents)",
  verdict: "Score every finding (CVSS) and decide",
};

const STATE_TEXT = { waiting: "waiting", running: "running", done: "done", skipped: "not needed", failed: "failed" };

export default function Scan({ info, user }) {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let stop = false;
    let timer = null;
    async function poll() {
      try {
        const s = await getScan(id);
        if (stop) return;
        setScan(s);
        setError("");
        if (s.status === "queued" || s.status === "running") timer = setTimeout(poll, 1000);
      } catch (e) {
        if (stop) return;
        setError(e.message);
        if (e.message.startsWith("Can't reach")) timer = setTimeout(poll, 3000);
      }
    }
    poll();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [id]);

  if (error && !scan) {
    return (
      <section className="card narrow">
        <h1>Scan not found</h1>
        <p>{error}</p>
        <p><Link to={user ? "/new" : "/"}>Start a new scan</Link></p>
      </section>
    );
  }
  if (!scan) return <p className="muted center">Loading…</p>;

  const running = scan.status === "queued" || scan.status === "running";
  return (
    <>
      <div className="scan-head">
        <div>
          <p className="eyebrow">{scan.kind === "github" ? "GitHub repository" : scan.kind === "zip" ? "Uploaded zip" : "Demo app"}</p>
          <h1 className="source">{scan.label}</h1>
        </div>
        <Link to={user ? "/new" : "/"} className="button">New scan</Link>
      </div>

      {(running || scan.status === "error") && (
        <section className="card" aria-live="polite">
          <h2>{running ? "Scanning…" : "The scan stopped"}</h2>
          <ol className="timeline">
            {scan.steps.map((s) => (
              <li key={s.name} className={`step ${s.state}`}>
                <span className="dot" aria-hidden="true" />
                <span className="step-name">{STEP_LABEL[s.name] || s.name}</span>
                <span className="step-state">
                  {STATE_TEXT[s.state] || s.state}
                  {s.seconds != null && s.state === "done" ? ` · ${s.seconds.toFixed(1)} s` : ""}
                </span>
              </li>
            ))}
          </ol>
          {scan.status === "error" && <p className="error" role="alert">{scan.error}</p>}
          {error && <p className="error">{error}</p>}
        </section>
      )}

      {scan.status === "done" && scan.report && <Report scan={scan} stepLabels={STEP_LABEL} ai={!!info?.ai} />}
    </>
  );
}
