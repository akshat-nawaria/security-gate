import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { getDemos, scanDemo, scanRepo, scanZip } from "../api.js";

// The "start a scan" card: on the landing page and on New scan (Feature 15). Signed out, only the demo runs;
// the repository bar and zip upload send the visitor to log in first.
export default function StartScan({ info, user }) {
  const navigate = useNavigate();
  const [repo, setRepo] = useState("");
  const [ref, setRef] = useState("");
  const [showRef, setShowRef] = useState(false);
  const [demos, setDemos] = useState([]);
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState("");
  const fileInput = useRef(null);

  useEffect(() => {
    getDemos().then(setDemos).catch(() => setDemos([]));
  }, []);

  async function start(kind, run) {
    setError("");
    setBusy(kind);
    try {
      const { id } = await run();
      navigate(`/scan/${id}`);
    } catch (e) {
      setError(e.message);
      setBusy(null);
    }
  }

  function onRepo(e) {
    e.preventDefault();
    if (!repo.trim()) {
      setError("Enter a public GitHub repository, for example OWASP/NodeGoat.");
      return;
    }
    if (!user) {
      navigate("/login?next=/new", { state: { note: "Log in or create a free account to scan your own code." } });
      return;
    }
    start("repo", () => scanRepo(repo.trim(), ref.trim()));
  }

  function pickZip() {
    if (!user) {
      navigate("/login?next=/new", { state: { note: "Log in or create a free account to scan your own code." } });
      return;
    }
    fileInput.current?.click();
  }

  function onFile(e) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".zip")) {
      setError("Choose a .zip file.");
      return;
    }
    const limit = (info?.limits?.upload_mb || 50) * 1024 * 1024;
    if (file.size > limit) {
      setError(`That zip is larger than ${info?.limits?.upload_mb || 50} MB.`);
      return;
    }
    start("zip", () => scanZip(file));
  }

  return (
    <>
      <section className="card start" aria-labelledby="start-title">
        <h2 id="start-title" className="visually-hidden">Start a scan</h2>
        <form onSubmit={onRepo}>
          <div className="search-bar">
            <input
              value={repo}
              onChange={(e) => setRepo(e.target.value)}
              placeholder="Paste a public GitHub repository, e.g. OWASP/NodeGoat"
              aria-label="Public GitHub repository"
              autoComplete="off"
              spellCheck="false"
              disabled={!!busy}
            />
            <button type="submit" className="primary" disabled={!!busy}>
              {busy === "repo" ? "Starting…" : "Scan repository"}
            </button>
          </div>
          {showRef ? (
            <label className="ref-row">
              <span>Branch or tag</span>
              <input value={ref} onChange={(e) => setRef(e.target.value)} placeholder="default branch"
                autoComplete="off" spellCheck="false" disabled={!!busy} autoFocus />
            </label>
          ) : (
            <p className="hint">
              Scans the default branch ·
              <button type="button" className="link" onClick={() => setShowRef(true)}>choose a branch or tag</button>
            </p>
          )}
        </form>
        <div className="or-row">
          <div className="or-block">
            <h3>Upload a zip</h3>
            <p className="muted">An export from an AI app builder, or any project folder zipped
              (up to {info?.limits?.upload_mb || 50} MB).</p>
            <input ref={fileInput} type="file" accept=".zip,application/zip" onChange={onFile} hidden />
            <button type="button" onClick={pickZip} disabled={!!busy}>
              {busy === "zip" ? "Uploading…" : "Choose a .zip"}
            </button>
          </div>
          {demos.length > 0 && (
            <div className="or-block">
              <h3>Try the demo app</h3>
              <p className="muted">VulnCart, a shop written the way a fast AI builder writes apps.</p>
              <div className="demo-buttons">
                {demos.map((d) => (
                  <button key={d.name} type="button" title={d.description} disabled={!!busy}
                    className={d.name.endsWith("v1") ? "primary" : ""}
                    onClick={() => start(d.name, () => scanDemo(d.name))}>
                    {busy === d.name ? "Starting…" : d.name.endsWith("v1") ? "Scan VulnCart v1 (buggy)" : "Scan VulnCart v2 (fixed)"}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
        {error && <p className="error" role="alert">{error}</p>}
      </section>
      {info?.limits && (
        <p className="small-print">
          Your code is read, never run · public repositories up to {info.limits.repo_mb} MB ·
          {" "}{info.limits.scans_per_10_min} scans per 10 minutes · anyone with a report's link can read it
        </p>
      )}

    </>
  );
}
