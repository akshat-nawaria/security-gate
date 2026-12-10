export default function About({ info }) {
  const lim = info?.limits;
  return (
    <section className="prose">
      <h1>What it checks, and how</h1>
      <p>
        It reads the code of a web app (Next.js, Express or FastAPI) and builds a map of every route: who must be
        logged in, which records each route can reach, and where request data ends up. The rules run on that map,
        not on keywords, so a route counts as protected only when the code actually refuses someone.
      </p>

      <h2>The checks</h2>
      <table className="plain">
        <thead><tr><th>Check</th><th>Finds</th></tr></thead>
        <tbody>
          <tr><td>Secrets</td><td>53 provider key formats plus a careful generic rule; keys in browser bundles and <code>NEXT_PUBLIC_</code> / <code>VITE_</code> variables; committed <code>.env</code> and key files. Values are always masked.</td></tr>
          <tr><td>Dependencies</td><td>Known-vulnerable npm and PyPI packages (OSV.dev); package names that don't exist, look like typos of popular ones, or were published days ago.</td></tr>
          <tr><td>Routes</td><td>No login check; admin routes without a role check; tokens read without being verified; webhooks without a signature check; Next.js middleware that can be skipped (CVE-2025-29927).</td></tr>
          <tr><td>Other users' data</td><td>Records loaded by an id from the request with nothing tying them to the caller (IDOR); lists of every user's rows; the client setting its own role or owner.</td></tr>
          <tr><td>Injection</td><td>Request data reaching SQL, NoSQL, the shell, <code>eval</code>, file paths, outbound requests (SSRF), redirects, or XML entity parsing.</td></tr>
          <tr><td>Login &amp; session</td><td>Fast or missing password hashing, passwords in logs, forgeable JWTs, cookie flags, session fixation, CSRF, guessable tokens.</td></tr>
          <tr><td>AI-app risks</td><td>Follows the OWASP Top 10 for LLM apps: model output run as code, SQL or a shell command, or shown as raw HTML; secrets in system prompts; request values in the system prompt; agents loading tools from a server the visitor names; tool limits written only in the prompt; LLM SDKs in the browser; AI endpoints anyone can call without a limit; hidden instructions in AI coding-assistant rules files.</td></tr>
          <tr><td>Database rules</td><td>Supabase tables in the public schema without row-level security, policies whose condition is always <code>true</code>, and Firebase / Firestore / Storage rules that let anyone read or write (including the console's "test mode" rule). It also shows where the browser gets the public key.</td></tr>
          <tr><td>Configuration</td><td>CORS, security headers, debug mode, error details in responses, Dockerfiles running as root or holding secrets, files served that should be private.</td></tr>
        </tbody>
      </table>

      <h2>The verdict</h2>
      <p>
        Every finding gets a severity and a CVSS 3.1 score computed from its vector. The scan <strong>blocks</strong> when
        a finding at or above the fail-on level (default: high) doesn't need a person to confirm it. A repository can
        change this with a <code>.security-gate.yml</code> file: its own fail-on level, rules turned off or re-rated,
        paths ignored, and accepted risks with a reason and an expiry date.
      </p>

      <h2>What it never does</h2>
      <ul>
        <li>It never runs the code it scans, and never sends requests to the scanned app.</li>
        <li>It only scans public GitHub repositories, uploaded zips, and the built-in demo app.</li>
        <li>Secret values are masked before they are stored or shown.</li>
      </ul>

      {lim && (
        <>
          <h2>Limits on this site</h2>
          <p>
            Repositories up to {lim.repo_mb} MB and {lim.files.toLocaleString()} files, zips up to {lim.upload_mb} MB,
            {" "}{lim.scans_per_10_min} scans per 10 minutes from one address. A report is readable by anyone who has its
            link. AI explanations ("Explain with AI" on each finding: a plain explanation and a suggested fix, never
            part of the verdict): {info.ai ? "on" : "off on this site"}.
          </p>
        </>
      )}
    </section>
  );
}
