import { useMemo, useState } from "react";
import { explainFinding } from "../api.js";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const CHECK_LABEL = {
  secrets: "Secrets",
  deps: "Dependencies",
  routes: "Routes & data",
  auth: "Login & session",
  config: "Configuration",
  database: "Database rules",
  ai: "AI-app risks",
};
const AUTH_TEXT = {
  login: "login",
  role: "admin / role",
  none: "OPEN",
  unknown: "unclear",
  api_key: "API key",
  deny_all: "denied to all",
};

function authText(r) {
  if (r.auth === "none" && r.public_reason) return "public";
  return AUTH_TEXT[r.auth] || r.auth;
}

function countBy(items, key) {
  const out = {};
  for (const it of items) out[it[key]] = (out[it[key]] || 0) + 1;
  return out;
}

function where(loc) {
  return loc.line ? `${loc.path}:${loc.line}` : loc.path;
}

export default function Report({ scan, ai = false }) {
  const r = scan.report;
  const [tab, setTab] = useState("findings");
  const routes = r.app_model?.routes || [];
  const blocking = r.findings.filter((f) => f.blocking).length;
  const totals = countBy(r.findings, "severity");

  return (
    <>
      <section className={`verdict ${r.verdict}`} aria-live="polite">
        <div className="v-icon" aria-hidden="true">{r.verdict === "pass" ? "✓" : r.verdict === "block" ? "!" : "?"}</div>
        <div className="verdict-text">
          <span className="verdict-word">{r.verdict === "block" ? "BLOCK" : r.verdict === "pass" ? "PASS" : "INCOMPLETE"}</span>
          {r.verdict === "block" && (
            <>
              <h2>Not ready to ship: {blocking} issue{blocking === 1 ? "" : "s"} should be fixed first</h2>
              <p className="muted">{blocking} finding{blocking === 1 ? "" : "s"} at or above <strong>{r.fail_on}</strong> block{blocking === 1 ? "s" : ""} this deploy.</p>
            </>
          )}
          {r.verdict === "pass" && (
            <>
              <h2>Ready to ship: nothing blocks this deploy</h2>
              <p className="muted">Nothing at or above <strong>{r.fail_on}</strong> was found.
                {r.findings.length > 0 ? " Lower-severity findings are listed below." : ""}</p>
            </>
          )}
          {r.verdict === "incomplete" && (
            <>
              <h2>Not fully checked, so this is not a pass</h2>
              <p className="muted">A check couldn't finish. See the checks below.</p>
            </>
          )}
          <p className="muted small">
            {r.files_scanned.toLocaleString()} files{scan.seconds != null ? ` · ${scan.seconds.toFixed(1)} s` : ""} ·
            policy: {r.policy?.path ? r.policy.path : "none (no .security-gate.yml)"}, fail-on {r.fail_on} from {r.policy?.fail_on_source || "default"}
          </p>
        </div>
        <div className="downloads">
          <a className="button" href={`/api/scans/${scan.id}/report.json`} download>JSON</a>
          <a className="button" href={`/api/scans/${scan.id}/report.sarif`} download>SARIF</a>
        </div>
      </section>

      <section className="totals" aria-label="Findings by severity">
        {SEVERITIES.map((s) => (
          <div key={s} className={`total sev-${s}`}>
            <span className="total-n">{totals[s] || 0}</span>
            <span className="total-l">{s}</span>
          </div>
        ))}
      </section>

      <section className="checks-row" aria-label="Checks">
        {r.checks.map((c) => (
          <span key={c.name} className={`check-pill ${c.status}`} title={c.message || c.status}>
            {CHECK_LABEL[c.name] || c.name}: {c.status === "ok" ? "done" : c.status}
          </span>
        ))}
      </section>

      <div className="tabs" role="tablist">
        <button role="tab" aria-selected={tab === "findings"} className={tab === "findings" ? "on" : ""}
          onClick={() => setTab("findings")}>Findings ({r.findings.length})</button>
        {routes.length > 0 && (
          <button role="tab" aria-selected={tab === "routes"} className={tab === "routes" ? "on" : ""}
            onClick={() => setTab("routes")}>Route map ({routes.length})</button>
        )}
      </div>

      {tab === "findings" ? <Findings findings={r.findings} scanId={scan.id} ai={ai} /> : <RouteMap routes={routes} findings={r.findings} />}
    </>
  );
}

function Findings({ findings, scanId, ai }) {
  const [check, setCheck] = useState("all");
  const [sev, setSev] = useState("all");
  const [onlyBlocking, setOnlyBlocking] = useState(false);
  const [showInfo, setShowInfo] = useState(false);
  const [q, setQ] = useState("");

  const checks = useMemo(() => [...new Set(findings.map((f) => f.check))], [findings]);
  const shown = findings.filter((f) =>
    (check === "all" || f.check === check) &&
    (sev === "all" ? showInfo || f.severity !== "info" : f.severity === sev) &&
    (!onlyBlocking || f.blocking) &&
    (!q || `${f.title} ${f.location.path} ${f.rule_id}`.toLowerCase().includes(q.toLowerCase())));
  const infoHidden = sev === "all" && !showInfo ? findings.filter((f) => f.severity === "info").length : 0;

  if (findings.length === 0) return <p className="card">No findings.</p>;
  return (
    <section>
      <div className="filters">
        <label>Check
          <select value={check} onChange={(e) => setCheck(e.target.value)}>
            <option value="all">All</option>
            {checks.map((c) => <option key={c} value={c}>{CHECK_LABEL[c] || c}</option>)}
          </select>
        </label>
        <label>Severity
          <select value={sev} onChange={(e) => setSev(e.target.value)}>
            <option value="all">All</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <label className="check"><input type="checkbox" checked={onlyBlocking}
          onChange={(e) => setOnlyBlocking(e.target.checked)} /> Blocking only</label>
        <label className="grow">Search
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="title, file or rule" />
        </label>
      </div>
      <p className="muted small">
        Showing {shown.length} of {findings.length}.
        {infoHidden > 0 && <> {infoHidden} info finding{infoHidden === 1 ? "" : "s"} hidden ·{" "}
          <button className="link" onClick={() => setShowInfo(true)}>show</button></>}
      </p>
      <ul className="findings">
        {shown.map((f) => <FindingItem key={`${f.fingerprint}-${f.rule_id}`} f={f} idx={findings.indexOf(f)}
          scanId={scanId} ai={ai} />)}
      </ul>
    </section>
  );
}

function FindingItem({ f, idx, scanId, ai }) {
  const d = f.details || {};
  return (
    <li className={`finding sev-${f.severity}`}>
      <details>
        <summary>
          <span className={`badge sev-${f.severity}`}>{f.severity}</span>
          {f.blocking ? <span className="badge block" title="Blocks the deploy">blocks</span> :
            f.needs_triage ? <span className="badge triage" title="A person should confirm; never blocks">check</span> : null}
          <span className="f-title">{f.title}</span>
          <span className="f-meta">
            {f.cvss_score != null && <span className="cvss" title={f.cvss_vector || ""}>CVSS {f.cvss_score.toFixed(1)}</span>}
            <code className="f-where">{where(f.location)}</code>
          </span>
        </summary>
        <div className="f-body">
          {f.explanation && <p>{f.explanation}</p>}
          {f.evidence && (<><h4>Evidence</h4><pre className="evidence">{f.evidence}</pre></>)}
          {Array.isArray(d.flow_path) && d.flow_path.length > 0 && (
            <><h4>How the value gets there</h4><p className="mono">{d.flow_path.join("  →  ")}</p></>
          )}
          {f.fix && (<><h4>Fix</h4><p>{f.fix}</p></>)}
          {typeof d.proof_plan === "string" && (<><h4>How to prove it (on your own test copy)</h4><p>{d.proof_plan}</p></>)}
          <dl className="facts">
            <dt>Where</dt><dd><code>{where(f.location)}</code>
              {f.also_in?.length > 0 && <> and {f.occurrences - 1 || f.also_in.length} more: {f.also_in.slice(0, 5).map(where).join(", ")}</>}</dd>
            <dt>Rule</dt><dd><code>{f.rule_id}</code> · confidence {f.confidence}</dd>
            {f.cvss_vector && (<><dt>CVSS 3.1</dt><dd>{f.cvss_score?.toFixed(1)} <code className="vector">{f.cvss_vector}</code></dd></>)}
            {(f.cwe?.length > 0 || f.owasp?.length > 0) && (<><dt>Standards</dt><dd>{[...f.cwe, ...f.owasp].join(" · ")}</dd></>)}
            {f.policy && (<><dt>Policy</dt><dd>{f.policy}</dd></>)}
          </dl>
          <AiPanel scanId={scanId} idx={idx} ai={ai} />
        </div>
      </details>
    </li>
  );
}

// Feature 14: optional AI explanation. Rendered as plain text only (React escapes it); never changes the verdict.
function AiPanel({ scanId, idx, ai }) {
  const [state, setState] = useState({ phase: "idle" });
  if (!ai) return <p className="muted small ai-off">AI explanations: off on this site.</p>;
  const ask = () => {
    setState({ phase: "loading" });
    explainFinding(scanId, idx)
      .then((res) => setState(res.status === "ok" && res.advice ? { phase: "done", advice: res.advice }
        : { phase: "failed", message: res.message || "The AI explanation failed." }))
      .catch((e) => setState({ phase: "failed", message: e.message }));
  };
  if (state.phase === "done") {
    const a = state.advice;
    return (
      <div className="ai-box">
        <h4>AI suggestion <span className="muted small">(check it before you use it)</span></h4>
        <p>{a.explanation}</p>
        {a.fix_steps?.length > 0 && <ol>{a.fix_steps.map((s, i) => <li key={i}>{s}</li>)}</ol>}
        {a.example_fix && <pre className="evidence">{a.example_fix}</pre>}
        {a.caveats && <p className="muted small">{a.caveats}</p>}
      </div>
    );
  }
  return (
    <div className="ai-box">
      <button onClick={ask} disabled={state.phase === "loading"}>
        {state.phase === "loading" ? "Asking the AI..." : "Explain with AI"}</button>
      {state.phase === "failed" && <p className="muted small" role="status">{state.message}</p>}
    </div>
  );
}

function routeFindings(route, findings) {
  const key = `${route.methods[0]} ${route.path}`;
  return findings.filter((f) => {
    const d = f.details || {};
    return d.route_id === route.id || (Array.isArray(d.routes) && d.routes.includes(key));
  });
}

function RouteMap({ routes, findings }) {
  const [onlyFlagged, setOnlyFlagged] = useState(false);
  const rows = routes.map((r) => ({ r, fs: routeFindings(r, findings) }));
  const shown = onlyFlagged ? rows.filter((x) => x.fs.length) : rows;
  return (
    <section>
      <div className="filters">
        <label className="check"><input type="checkbox" checked={onlyFlagged}
          onChange={(e) => setOnlyFlagged(e.target.checked)} /> Only routes with findings</label>
      </div>
      <div className="table-wrap">
        <table className="routes">
          <thead>
            <tr><th>Method</th><th>Path</th><th>Kind</th><th>Who can call it</th><th>Findings</th><th>Handler</th></tr>
          </thead>
          <tbody>
            {shown.map(({ r, fs }) => (
              <tr key={r.id} className={fs.some((f) => f.blocking) ? "flagged" : ""}>
                <td><code>{r.methods.join(", ")}</code></td>
                <td><code>{r.path}</code></td>
                <td>{r.kind}</td>
                <td className={r.auth === "none" && !r.public_reason ? "open" : ""}>{authText(r)}
                  {r.public_reason ? <span className="muted small"> · {r.public_reason}</span> : null}</td>
                <td>{fs.length === 0 ? <span className="muted">-</span> :
                  [...new Set(fs.map((f) => f.rule_id))].map((id) => {
                    const worst = fs.filter((f) => f.rule_id === id)[0];
                    return <span key={id} className={`badge sev-${worst.severity}`} title={worst.title}>{id.split(".").pop()}</span>;
                  })}</td>
                <td><code className="small">{r.handler?.path}{r.handler?.line ? `:${r.handler.line}` : ""}</code></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
