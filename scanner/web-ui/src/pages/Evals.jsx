import { useEffect, useState } from "react";

// The numbers come from /evals.json, written by scanner/scripts/make_evals.py (never typed by hand).
export default function Evals() {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    fetch("/evals.json")
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then(setData)
      .catch(() => setError("The measured results couldn't be loaded."));
  }, []);

  if (error) return <section className="card narrow"><p>{error}</p></section>;
  if (!data) return <section className="card narrow"><p className="muted">Loading the measured results...</p></section>;
  const s = data.summary;
  const pct = s.answer_key_routes ? ((100 * s.answer_key_correct) / s.answer_key_routes).toFixed(1) : "0";

  return (
    <section className="prose">
      <h1>How well it works</h1>
      <p>
        Measured by running this version (v{data.version}) against apps whose right answers were written down
        <strong> before</strong> the scanner first looked at them. Generated {data.generated_at} by
        {" "}<code>scripts/make_evals.py</code>; nothing on this page is typed by hand.
      </p>

      <div className="totals evals-totals">
        <div className="total"><span className="total-n">{pct}%</span>
          <span className="total-l">routes right ({s.answer_key_correct}/{s.answer_key_routes})</span></div>
        <div className="total"><span className="total-n">{s.fresh_apps_matching}/{s.fresh_apps}</span>
          <span className="total-l">fresh apps exact</span></div>
        <div className="total"><span className="total-n">{s.vulncart_matching}/{s.vulncart}</span>
          <span className="total-l">demo verdicts right</span></div>
      </div>

      <h2>Real open-source apps: who can call each route</h2>
      <p>
        Routes in seven public repositories were labelled by hand from their code (login, admin, open, ...) at a
        pinned commit. The scanner's route map must give the same answer.
      </p>
      <div className="table-wrap">
        <table className="plain">
          <thead><tr><th>Repository</th><th>Commit</th><th>Labelled routes</th><th>Right</th><th>Misses</th></tr></thead>
          <tbody>
            {data.answer_keys.map((k) => (
              <tr key={k.repo}>
                <td>{k.repo}</td><td><code>{k.ref}</code></td><td>{k.routes}</td><td>{k.correct}</td>
                <td>{k.misses.length === 0 ? <span className="muted">none</span> :
                  <ul className="tight">{k.misses.map((m) => <li key={m}><code>{m}</code></li>)}</ul>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h2>Fresh apps written with planted bugs and safe look-alikes</h2>
      <p>Each must give exactly the expected findings: every planted bug found, nothing on the safe controls.</p>
      <div className="table-wrap">
        <table className="plain">
          <thead><tr><th>App</th><th>Check</th><th>Expected</th><th>Found</th><th>Result</th></tr></thead>
          <tbody>
            {data.fresh_apps.map((a) => (
              <tr key={a.app}>
                <td><code>{a.app}</code></td><td>{a.checks.join(", ")}</td><td>{a.expected}</td><td>{a.found}</td>
                <td>{a.match ? "exact" : `missed: ${a.missed.join(", ") || "-"}; extra: ${a.extra.join(", ") || "-"}`}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h2>The demo app</h2>
      <div className="table-wrap">
        <table className="plain">
          <thead><tr><th>App</th><th>Expected</th><th>Got</th><th>Result</th></tr></thead>
          <tbody>
            {data.vulncart.map((v) => (
              <tr key={v.app}>
                <td><code>{v.app}</code></td>
                <td>{v.expected_verdict.toUpperCase()}{v.expected_blocking ? `, ${v.expected_blocking} blocking` : ""}</td>
                <td>{v.verdict.toUpperCase()}{v.blocking ? `, ${v.blocking} blocking` : ""} ({v.findings} findings)</td>
                <td>{v.match ? "right" : "WRONG"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h2>What this doesn't show</h2>
      <ul>
        <li>Static analysis can't see everything: logic bugs, checks done in another service, and code paths built at
          run time can be missed. A PASS means none of these rules fired, not that the app is safe.</li>
        <li>The labelled apps are small samples; a miss is listed above rather than hidden.</li>
      </ul>
    </section>
  );
}
