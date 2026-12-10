import { useState } from "react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { logIn, signUp } from "../api.js";

// Only paths on this site are followed after logging in (never an outside address).
function safeNext(raw) {
  return raw && raw.startsWith("/") && !raw.startsWith("//") && !raw.startsWith("/\\") ? raw : "/dashboard";
}

export default function Auth({ mode, onUser }) {
  const isSignup = mode === "signup";
  const navigate = useNavigate();
  const location = useLocation();
  const [params] = useSearchParams();
  const next = safeNext(params.get("next"));
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const note = location.state?.note;

  async function submit(e) {
    e.preventDefault();
    setError("");
    if (!email.trim() || !password) {
      setError("Enter your email and password.");
      return;
    }
    if (isSignup && password.length < 10) {
      setError("Use a password of at least 10 characters.");
      return;
    }
    if (isSignup && password !== confirm) {
      setError("The two passwords don't match.");
      return;
    }
    setBusy(true);
    try {
      const { user } = await (isSignup ? signUp(email.trim(), password) : logIn(email.trim(), password));
      onUser(user);
      navigate(next, { replace: true });
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  const other = `${isSignup ? "/login" : "/signup"}${params.get("next") ? `?next=${encodeURIComponent(next)}` : ""}`;

  return (
    <section className="auth-wrap">
      <div className="card auth-card">
        <h1>{isSignup ? "Create your account" : "Welcome back"}</h1>
        <p className="muted">
          {isSignup
            ? "Scan your own repositories, keep a history and watch the pipeline on your dashboard."
            : "Log in to see your dashboard and scans."}
        </p>
        {note && <p className="notice">{note}</p>}
        <form onSubmit={submit} noValidate>
          <label className="field">
            <span>Email</span>
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email"
              autoFocus disabled={busy} maxLength={254} />
          </label>
          <label className="field">
            <span>Password{isSignup ? " (at least 10 characters)" : ""}</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)}
              autoComplete={isSignup ? "new-password" : "current-password"} disabled={busy} maxLength={200} />
          </label>
          {isSignup && (
            <label className="field">
              <span>Confirm password</span>
              <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)}
                autoComplete="new-password" disabled={busy} maxLength={200} />
            </label>
          )}
          {error && <p className="error" role="alert">{error}</p>}
          <button type="submit" className="primary wide" disabled={busy}>
            {busy ? (isSignup ? "Creating…" : "Logging in…") : isSignup ? "Create account" : "Log in"}
          </button>
        </form>
        <p className="muted small center">
          {isSignup ? "Already have an account? " : "New here? "}
          <Link to={other}>{isSignup ? "Log in" : "Create an account"}</Link>
        </p>
      </div>
      <p className="small-print">
        No account needed to try it: <Link to="/">scan the VulnCart demo</Link>. There is no password reset yet,
        so keep your password somewhere safe.
      </p>
    </section>
  );
}
