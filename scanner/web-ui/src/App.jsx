import { useCallback, useEffect, useState } from "react";
import { Link, Navigate, NavLink, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { getInfo, getMe, logOut } from "./api.js";
import StartScan from "./components/StartScan.jsx";
import About from "./pages/About.jsx";
import Auth from "./pages/Auth.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import Evals from "./pages/Evals.jsx";
import Home from "./pages/Home.jsx";
import Scan from "./pages/Scan.jsx";
import Scans from "./pages/Scans.jsx";

function Mark() {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" className="brand-mark">
      <path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" />
      <path d="m11 16 4 4 7-8" className="tick" />
    </svg>
  );
}

export default function App() {
  const [info, setInfo] = useState(null);
  const [user, setUser] = useState(undefined);              // undefined: still checking; null: signed out
  const [menu, setMenu] = useState(false);
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    getInfo().then(setInfo).catch(() => setInfo(null));
    getMe().then((r) => setUser(r.user)).catch(() => setUser(null));
  }, []);

  useEffect(() => {
    if (info?.name) document.title = info.name;
  }, [info]);

  useEffect(() => setMenu(false), [location.pathname]);

  const signedOut = useCallback(() => setUser(null), []);

  async function onLogOut() {
    try {
      await logOut();
    } finally {
      setUser(null);
      navigate("/", { replace: true });
    }
  }

  const name = info?.name || "Security Gate";
  const authed = !!user;

  // pages that need an account wait for the session check, then send signed-out visitors to log in
  const need = (el) => {
    if (user === undefined) return <p className="muted center">Loading…</p>;
    if (!user) return <Navigate to={`/login?next=${encodeURIComponent(location.pathname)}`} replace />;
    return el;
  };
  const guestOnly = (el) => (user ? <Navigate to="/dashboard" replace /> : el);

  const routes = (
    <Routes>
      <Route path="/" element={user ? <Navigate to="/dashboard" replace /> : <Home info={info} user={user} />} />
      <Route path="/login" element={guestOnly(<Auth mode="login" onUser={setUser} />)} />
      <Route path="/signup" element={guestOnly(<Auth mode="signup" onUser={setUser} />)} />
      <Route path="/dashboard" element={need(<Dashboard onSignedOut={signedOut} />)} />
      <Route path="/new" element={need(<NewScan info={info} user={user} />)} />
      <Route path="/scans" element={need(<Scans />)} />
      <Route path="/scan/:id" element={<Scan info={info} user={user} />} />
      <Route path="/about" element={<About info={info} />} />
      <Route path="/evals" element={<Evals />} />
      <Route path="*" element={<NotFound user={user} />} />
    </Routes>
  );

  if (authed) {
    return (
      <div className="app">
        <aside className={`sidebar ${menu ? "open" : ""}`}>
          <div className="side-top">
            <Link to="/dashboard" className="brand" aria-label={`${name} dashboard`}><Mark /><span>{name}</span></Link>
            <button type="button" className="menu-btn" aria-expanded={menu} aria-label="Menu"
              onClick={() => setMenu((m) => !m)}>{menu ? "Close" : "Menu"}</button>
          </div>
          <nav className="side-nav">
            <NavLink to="/dashboard">Dashboard</NavLink>
            <NavLink to="/new">New scan</NavLink>
            <NavLink to="/scans">Scans</NavLink>
            <span className="side-sep" />
            <NavLink to="/about">What it checks</NavLink>
            <NavLink to="/evals">How well it works</NavLink>
          </nav>
          <div className="side-user">
            <span className="avatar" aria-hidden="true">{user.email[0].toUpperCase()}</span>
            <span className="side-email" title={user.email}>{user.email}</span>
            <button type="button" className="link" onClick={onLogOut}>Log out</button>
          </div>
        </aside>
        <main className="app-main">{routes}</main>
      </div>
    );
  }

  return (
    <div className="shell">
      <header className="topbar">
        <Link to="/" className="brand" aria-label={`${name} home`}><Mark /><span>{name}</span></Link>
        <nav>
          <NavLink to="/" end>Scan</NavLink>
          <NavLink to="/about">What it checks</NavLink>
          <NavLink to="/evals">How well it works</NavLink>
          {user === null && (
            <>
              <NavLink to="/login" className="nav-login">Log in</NavLink>
              <Link to="/signup" className="button primary nav-signup">Sign up</Link>
            </>
          )}
        </nav>
      </header>
      <main className="page">{routes}</main>
      <footer className="footer">
        <span>{name} {info?.version ? `v${info.version}` : ""}</span>
        <span>Reads code only. Never runs it, never probes live sites.</span>
      </footer>
    </div>
  );
}

function NewScan({ info, user }) {
  return (
    <>
      <div className="dash-head">
        <div>
          <p className="eyebrow">New scan</p>
          <h1 className="dash-title">What should we check?</h1>
        </div>
      </div>
      <StartScan info={info} user={user} />
    </>
  );
}

function NotFound({ user }) {
  return (
    <section className="card narrow">
      <h1>Page not found</h1>
      <p><Link to={user ? "/dashboard" : "/"}>{user ? "Back to your dashboard" : "Start a scan"}</Link></p>
    </section>
  );
}
