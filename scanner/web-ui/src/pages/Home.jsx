import StartScan from "../components/StartScan.jsx";

const CHECKS = [
  ["Secrets", "API keys and passwords in the code, keys shipped to the browser, committed .env files"],
  ["Dependencies", "Packages with known vulnerabilities, and package names an AI made up"],
  ["Login checks", "Routes anyone can call without logging in, admin pages without a role check"],
  ["Other users' data", "One customer reading or changing another customer's records by changing an id"],
  ["Injection", "Request data reaching SQL, the shell, eval, file paths, outbound requests, redirects"],
  ["Login & session", "Weak password hashing, forgeable tokens, unsafe cookies, guessable reset codes"],
  ["Configuration", "Open CORS, missing security headers, debug mode, containers running as root"],
  ["Database rules", "Supabase tables without row-level security, policies open to everyone, open Firebase rules"],
  ["AI-app risks", "Model output run as code or shown as HTML, secrets in prompts, open AI endpoints, agents taking tools from strangers"],
  ["Scores & policy", "A CVSS score for every finding, and a policy file the repo controls"],
];

export default function Home({ info, user }) {
  return (
    <>
      <section className="hero">
        <h1>Is your app safe to ship?</h1>
        <p className="lead">
          Paste a link to the code. It reads every route, finds the security mistakes AI app builders tend to make,
          and tells you plainly what to fix before you deploy.
        </p>
      </section>

      <StartScan info={info} user={user} />

      <section aria-labelledby="checks-title">
        <h2 id="checks-title" className="section-title">What it checks</h2>
        <div className="check-grid">
          {CHECKS.map(([title, text]) => (
            <div className="check-tile" key={title}>
              <h3>{title}</h3>
              <p>{text}</p>
            </div>
          ))}
        </div>
      </section>
    </>
  );
}
