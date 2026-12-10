import { Link } from "react-router-dom";

// Short step names for the live pipeline on the dashboard (the scan page has the long ones).
export const STEP_SHORT = {
  download: "Download",
  unpack: "Unpack",
  load: "Load",
  secrets: "Secrets",
  deps: "Packages",
  map: "App map",
  routes: "Routes",
  auth: "Login",
  config: "Config",
  database: "Database",
  ai: "AI risks",
  verdict: "Verdict",
};

export function ago(ts) {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(ts * 1000).toLocaleDateString();
}

export function VerdictTag({ scan }) {
  if (scan.status === "queued") return <span className="tag tag-wait">Waiting</span>;
  if (scan.status === "running") return <span className="tag tag-run">Scanning</span>;
  if (scan.status === "error") return <span className="tag tag-error">Failed</span>;
  const v = scan.verdict;
  return <span className={`tag tag-${v}`}>{v === "block" ? "Blocked" : v === "pass" ? "Passed" : "Incomplete"}</span>;
}

// One running or waiting scan as a row of its real steps.
export default function Pipeline({ scan }) {
  const current = scan.steps.find((s) => s.state === "running");
  const done = scan.steps.filter((s) => s.state === "done" || s.state === "skipped").length;
  return (
    <article className="pipe">
      <header className="pipe-head">
        <div>
          <Link to={`/scan/${scan.id}`} className="pipe-title">{scan.label}</Link>
          <p className="muted small">
            {scan.status === "queued"
              ? `Waiting for a free scanner${scan.queue_position ? ` · #${scan.queue_position} in line` : ""}`
              : `${current ? STEP_SHORT[current.name] || current.name : "Finishing"} · step ${Math.min(done + 1, scan.steps.length)} of ${scan.steps.length}`}
          </p>
        </div>
        <VerdictTag scan={scan} />
      </header>
      <ol className="pipe-steps" aria-label="Steps">
        {scan.steps.map((s) => (
          <li key={s.name} className={`pipe-step ${s.state}`} title={`${STEP_SHORT[s.name] || s.name}: ${s.state}`}>
            <span className="pipe-dot" aria-hidden="true" />
            <span className="pipe-name">{STEP_SHORT[s.name] || s.name}</span>
            <span className="pipe-time">{s.seconds != null ? `${s.seconds.toFixed(1)} s` : s.state === "running" ? "…" : ""}</span>
          </li>
        ))}
      </ol>
    </article>
  );
}
