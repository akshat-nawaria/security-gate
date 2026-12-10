import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { getDashboard } from "../api.js";
import Pipeline, { VerdictTag, ago } from "../components/Pipeline.jsx";

function greeting() {
  const h = new Date().getHours();
  return h < 12 ? "Good morning" : h < 17 ? "Good afternoon" : "Good evening";
}

export default function Dashboard({ onSignedOut }) {
  const navigate = useNavigate();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  // refresh every 2 s while something is running or waiting, every 5 s otherwise
  useEffect(() => {
    let stop = false;
    let timer = null;
    async function load() {
      try {
        const d = await getDashboard();
        if (stop) return;
        setData(d);
        setError("");
        timer = setTimeout(load, d.active.length || d.activity.running || d.activity.waiting ? 2000 : 5000);
      } catch (e) {
        if (stop) return;
        if (e.status === 401) {
          onSignedOut();
          navigate("/login?next=/dashboard", { replace: true });
          return;
        }
        setError(e.message);
        timer = setTimeout(load, 5000);
      }
    }
    load();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [navigate, onSignedOut]);

  if (!data) return error ? <p className="error">{error}</p> : <p className="muted center">Loading your dashboard…</p>;

  const { stats, active, recent, projects, activity } = data;
  const name = data.user.email.split("@")[0];

  return (
    <>
      <div className="dash-head">
        <div>
          <p className="eyebrow">Dashboard</p>
          <h1 className="dash-title">{greeting()}, {name}</h1>
        </div>
        <Link to="/new" className="button primary">New scan</Link>
      </div>
      {error && <p className="error">{error}</p>}

      <section className="stat-row" aria-label="Your numbers">
        <div className="stat"><span className="stat-n">{stats.scans}</span><span className="stat-l">scans run</span></div>
        <div className="stat"><span className="stat-n tone-block">{stats.blocked}</span><span className="stat-l">blocked</span></div>
        <div className="stat"><span className="stat-n tone-pass">{stats.passed}</span><span className="stat-l">passed</span></div>
        <div className="stat">
          <span className="stat-n">{stats.open_blocking}</span>
          <span className="stat-l">blocking issues in your latest scans</span>
        </div>
      </section>

      <section className="panel" aria-labelledby="pipe-title">
        <div className="panel-head">
          <h2 id="pipe-title">Pipeline</h2>
          <span className="live">
            <span className={`live-dot ${activity.running ? "on" : ""}`} aria-hidden="true" />
            Scanner: {activity.running} of {activity.workers} busy{activity.waiting ? ` · ${activity.waiting} waiting` : ""}
          </span>
        </div>
        {active.length === 0 ? (
          <p className="empty">Nothing running right now. <Link to="/new">Start a scan</Link> and watch each step here.</p>
        ) : (
          <div className="pipes">{active.map((s) => <Pipeline key={s.id} scan={s} />)}</div>
        )}
      </section>

      <div className="dash-grid">
        <section className="panel" aria-labelledby="recent-title">
          <div className="panel-head">
            <h2 id="recent-title">Recent scans</h2>
            {recent.length > 0 && <Link to="/scans" className="small">See all</Link>}
          </div>
          {recent.length === 0 ? (
            <p className="empty">No scans yet. Your first one will appear here.</p>
          ) : (
            <ul className="rows">
              {recent.map((s) => (
                <li key={s.id}>
                  <Link to={`/scan/${s.id}`} className="row-link">
                    <span className="row-main">
                      <span className="row-title">{s.label}</span>
                      <span className="muted small">{ago(s.created)}{s.seconds != null ? ` · ${s.seconds.toFixed(1)} s` : ""}</span>
                    </span>
                    <span className="row-counts small muted">
                      {s.status === "done" ? `${s.counts.blocking || 0} blocking · ${(s.counts.critical || 0) + (s.counts.high || 0)} critical/high` : ""}
                    </span>
                    <VerdictTag scan={s} />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="panel" aria-labelledby="proj-title">
          <div className="panel-head"><h2 id="proj-title">Projects</h2></div>
          {projects.length === 0 ? (
            <p className="empty">Each repository you scan becomes a project, so you can see if it's getting safer.</p>
          ) : (
            <ul className="rows">
              {projects.map((p) => (
                <li key={p.name}>
                  <Link to={`/scan/${p.last_id}`} className="row-link">
                    <span className="row-main">
                      <span className="row-title">{p.name}</span>
                      <span className="muted small">{p.scans} scan{p.scans === 1 ? "" : "s"} · last {ago(p.last)}</span>
                    </span>
                    <span className={`trend trend-${p.trend || "new"}`}>
                      {p.trend === "better" ? "↓ fewer issues" : p.trend === "worse" ? "↑ more issues" : p.trend === "same" ? "no change" : "first scan"}
                    </span>
                    <span className={`tag tag-${p.verdict}`}>{p.blocking} blocking</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  );
}
