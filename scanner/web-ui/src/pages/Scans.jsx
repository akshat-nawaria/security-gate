import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { getMyScans } from "../api.js";
import { VerdictTag, ago } from "../components/Pipeline.jsx";

const FILTERS = [["all", "All"], ["block", "Blocked"], ["pass", "Passed"], ["other", "Other"]];

export default function Scans() {
  const [scans, setScans] = useState(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("all");

  useEffect(() => {
    getMyScans().then(setScans).catch((e) => setError(e.message));
  }, []);

  if (error) return <p className="error">{error}</p>;
  if (!scans) return <p className="muted center">Loading…</p>;

  const shown = scans.filter((s) =>
    filter === "all" ? true : filter === "other" ? !(s.status === "done" && ["block", "pass"].includes(s.verdict))
      : s.status === "done" && s.verdict === filter);

  return (
    <>
      <div className="dash-head">
        <div>
          <p className="eyebrow">History</p>
          <h1 className="dash-title">Your scans</h1>
        </div>
        <Link to="/new" className="button primary">New scan</Link>
      </div>
      <div className="seg" role="group" aria-label="Filter by verdict">
        {FILTERS.map(([k, label]) => (
          <button key={k} type="button" className={filter === k ? "on" : ""} aria-pressed={filter === k}
            onClick={() => setFilter(k)}>{label}</button>
        ))}
      </div>
      <section className="panel">
        {shown.length === 0 ? (
          <p className="empty">{scans.length === 0 ? <>No scans yet. <Link to="/new">Start one</Link>.</> : "Nothing matches this filter."}</p>
        ) : (
          <ul className="rows">
            {shown.map((s) => (
              <li key={s.id}>
                <Link to={`/scan/${s.id}`} className="row-link">
                  <span className="row-main">
                    <span className="row-title">{s.label}</span>
                    <span className="muted small">
                      {s.kind === "github" ? "GitHub" : s.kind === "zip" ? "Zip upload" : "Demo"} · {ago(s.created)}
                      {s.seconds != null ? ` · ${s.seconds.toFixed(1)} s` : ""}
                    </span>
                  </span>
                  <span className="row-counts small muted">
                    {s.status === "done"
                      ? ["critical", "high", "medium", "low"].map((k) => `${s.counts[k] || 0} ${k}`).join(" · ")
                      : s.status === "error" ? s.error : ""}
                  </span>
                  <VerdictTag scan={s} />
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}
