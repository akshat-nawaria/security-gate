"""The website: a small JSON API around the scanner, plus the built React UI.

Run locally:   .venv/Scripts/python.exe -m uvicorn scanner.web.app:app --port 8000
Settings (environment variables, all optional):
  SCANNER_DATA_DIR     where scans.db, the snapshot cache and uploads live (default: <cache root>/web)
  SCANNER_DEMO_DIR     the folder holding the demo apps (default: <project>/../vulncart)
  GITHUB_TOKEN         raises GitHub's download rate limit (never shown or logged)
  TRUST_PROXY_HOPS     1 behind one reverse proxy (Render): the client address is then the last X-Forwarded-For hop
  CLIENT_IP_HEADER     a header the host's proxy sets itself (Railway: x-real-ip); wins over TRUST_PROXY_HOPS
  ANTHROPIC_API_KEY    turns on "Explain with AI" (Feature 14); without it the site says "AI: off"
  AI_DAILY_LIMIT       AI explanations per rolling 24 hours for the whole site (default 100)
"""

from __future__ import annotations

import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from scanner import PRODUCT_NAME, __version__
from scanner.ingest.cache import default_cache_root
from scanner.ingest.errors import BadInput
from scanner.report.sarif import to_sarif
from scanner.shared.findings import Finding, ScanReport
from scanner.web.accounts import SESSION_DAYS, Accounts, AuthError, TooManyTries, User
from scanner.web.ai_gate import AiBusy, AiGate, AiLimits
from scanner.web.jobs import Busy, Scanner, WebLimits

STATIC = Path(__file__).parent / "static"
PROJECT = Path(__file__).resolve().parents[3]          # .../scanner (the project folder)
DEMO_INFO = {
    "vulncart-v1": "VulnCart v1: a shop CRM written the way a fast AI builder writes apps (planted bugs)",
    "vulncart-v2": "VulnCart v2: the same app with every fix applied (should PASS)",
}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                               "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
                               "form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def find_demos(root: Path) -> dict[str, Path]:
    """Only the fixed demo names, and only folders that exist (`vulncart/v1` -> `vulncart-v1`)."""
    out = {}
    for name in DEMO_INFO:
        folder = root / name.split("-", 1)[1]
        if folder.is_dir():
            out[name] = folder
    return out


SESSION_COOKIE = "sg_session"
CSRF_HEADER_VALUE = "security-gate"


class Credentials(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=400)


class RepoScan(BaseModel):
    repo: str | None = Field(default=None, max_length=300)
    ref: str | None = Field(default=None, max_length=255)
    demo: str | None = Field(default=None, max_length=40)


_PROXY_HEADERS = ("x-forwarded-for", "x-forwarded-proto", "x-real-ip", "x-envoy-external-address", "forwarded",
                  "cf-connecting-ip", "true-client-ip", "fastly-client-ip")


def client_ip(request: Request, hops: int, header: str = "") -> str:
    """The visitor's address for rate limits. `header` (CLIENT_IP_HEADER): a header the hosting proxy always sets
    itself, overwriting what the client sent. Railway sets X-Real-IP that way; its X-Forwarded-For ends with Railway's
    own edge server, so "last hop" gave a different address per edge node and the per-address limit could be
    dodged (found on the live site, 10 Dec)."""
    if header and (v := request.headers.get(header, "").split(",")[0].strip()):
        return v
    if hops > 0:
        xff = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if len(xff) >= hops:
            return xff[-hops]                                 # the address our own proxy saw, not one the client wrote
    return request.client.host if request.client else "unknown"


def current_user(request: Request) -> User | None:
    """The signed-in user from the session cookie, or None."""
    accounts: Accounts = request.app.state.accounts
    return accounts.user_for(request.cookies.get(SESSION_COOKIE))


def need_user(request: Request) -> User:
    """FastAPI dependency for pages that need an account: 401 when not logged in."""
    user = current_user(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Log in to continue.")
    return user


def writable_or(path: Path, fallback: Path) -> Path:
    """The volume if the app can write to it, else the ordinary data folder: a permissions mistake on the host must
    never stop the site from starting (accounts then last until the next redeploy, and the log says so)."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return path
    except OSError as e:
        logging.getLogger("uvicorn.error").warning("state dir %s is not writable (%s); using %s", path, e, fallback)
        return fallback


def create_app(data_dir: Path | None = None, demo_dir: Path | None = None, limits: WebLimits | None = None,
               extra: dict[str, object] | None = None, offline: bool | None = None,
               ai_limits: AiLimits | None = None, ai_client: Any = None) -> FastAPI:
    data = data_dir or Path(os.environ.get("SCANNER_DATA_DIR") or default_cache_root() / "web")
    demos_root = demo_dir or Path(os.environ.get("SCANNER_DEMO_DIR") or PROJECT.parent / "vulncart")
    hops = int(os.environ.get("TRUST_PROXY_HOPS", "0") or 0)
    ip_header = (os.environ.get("CLIENT_IP_HEADER") or "").strip().lower()
    no_network = offline if offline is not None else os.environ.get("SCANNER_OFFLINE") == "1"
    state_root = writable_or(Path(os.environ.get("SCANNER_STATE_DIR") or data), data)  # the Railway volume (F15)
    state: dict[str, Scanner] = {}
    acct: dict[str, Accounts] = {}
    ai_state: dict[str, AiGate] = {}
    if ai_limits is None:
        ai_limits = AiLimits(per_day=int(os.environ.get("AI_DAILY_LIMIT", "100") or 100))

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        state["s"] = Scanner(data, find_demos(demos_root), limits, token=os.environ.get("GITHUB_TOKEN") or None,
                             extra=extra, offline=no_network, state_dir=state_root)
        acct["a"] = Accounts(state_root / "accounts.db")
        app.state.accounts = acct["a"]
        ai_state["g"] = AiGate(data / "scans.db", lambda: (os.environ.get("ANTHROPIC_API_KEY") or "").strip() or None,
                               ai_limits, ai_client)
        yield
        state["s"].shutdown()

    app = FastAPI(title=PRODUCT_NAME, version=__version__, lifespan=lifespan, docs_url="/api/docs",
                  redoc_url=None, openapi_url="/api/openapi.json")

    @app.middleware("http")
    async def headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            if k == "Content-Security-Policy" and request.url.path.startswith("/api/docs"):
                continue                                      # the API docs page loads its own CDN scripts
            response.headers.setdefault(k, v)
        return response

    @app.middleware("http")
    async def same_site_only(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        """Every state-changing API call must carry a header that only this site's own pages send: a page on another
        site can't add it without the browser asking first (and we never allow that), so it can't act for a
        logged-in user (CSRF)."""
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.url.path.startswith("/api/") \
                and request.headers.get("x-requested-with") != CSRF_HEADER_VALUE:
            return JSONResponse({"detail": "Missing the X-Requested-With header."}, status_code=403)
        return await call_next(request)

    def scanner() -> Scanner:
        return state["s"]

    def accounts() -> Accounts:
        return acct["a"]

    def set_session(request: Request, response: Response, user: User) -> None:
        old = request.cookies.get(SESSION_COOKIE)
        accounts().end_session(old)                            # a new token at every login
        secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").startswith("https")
        response.set_cookie(SESSION_COOKIE, accounts().new_session(user), max_age=SESSION_DAYS * 86400,
                            httponly=True, secure=secure, samesite="lax", path="/")

    # ------------------------------------------------------------------ accounts (Feature 15)
    @app.post("/api/auth/signup")
    def signup(body: Credentials, request: Request, response: Response) -> dict[str, Any]:
        try:
            user = accounts().sign_up(client_ip(request, hops, ip_header), body.email, body.password)
        except AuthError as e:
            raise HTTPException(400, str(e)) from None
        except TooManyTries as e:
            raise HTTPException(429, str(e)) from None
        set_session(request, response, user)
        return {"user": {"email": user.email}}

    @app.post("/api/auth/login")
    def login(body: Credentials, request: Request, response: Response) -> dict[str, Any]:
        try:
            user = accounts().check_password(client_ip(request, hops, ip_header), body.email, body.password)
        except AuthError as e:
            raise HTTPException(401, str(e)) from None
        except TooManyTries as e:
            raise HTTPException(429, str(e)) from None
        set_session(request, response, user)
        return {"user": {"email": user.email}}

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response) -> dict[str, bool]:
        accounts().end_session(request.cookies.get(SESSION_COOKIE))
        response.delete_cookie(SESSION_COOKIE, path="/")
        return {"ok": True}

    @app.get("/api/auth/me")
    def me(request: Request) -> dict[str, Any]:
        user = current_user(request)
        return {"user": {"email": user.email, "since": user.created} if user else None}

    @app.get("/api/my/scans")
    def my_scans(user: User = Depends(need_user)) -> list[dict[str, Any]]:  # noqa: B008
        return scanner().store.list_for(user.id)

    @app.get("/api/dashboard")
    def dashboard(user: User = Depends(need_user)) -> dict[str, Any]:  # noqa: B008
        scans = scanner().store.list_for(user.id)
        done = [x for x in scans if x["status"] == "done"]
        projects: dict[str, list[dict[str, Any]]] = {}
        for x in done:                                         # newest first, so [0] is the latest
            projects.setdefault(x["label"].split(" @ ")[0], []).append(x)
        proj = []
        for name, runs in projects.items():
            latest, prev = runs[0], (runs[1] if len(runs) > 1 else None)
            now_b, before_b = latest["counts"].get("blocking", 0), (prev["counts"].get("blocking", 0) if prev else None)
            trend = None if before_b is None else ("better" if now_b < before_b else "worse" if now_b > before_b
                                                   else "same")
            proj.append({"name": name, "kind": latest["kind"], "scans": len(runs), "verdict": latest["verdict"],
                         "blocking": now_b, "trend": trend, "last_id": latest["id"], "last": latest["created"]})
        return {
            "user": {"email": user.email},
            "stats": {"scans": len(scans),
                      "blocked": sum(1 for x in done if x["verdict"] == "block"),
                      "passed": sum(1 for x in done if x["verdict"] == "pass"),
                      "open_blocking": sum(p["blocking"] for p in proj)},
            "active": [x for x in scans if x["status"] in ("queued", "running")],
            "recent": scans[:8],
            "projects": sorted(proj, key=lambda p: -p["last"])[:12],
            "activity": {**scanner().store.activity(), "workers": scanner().limits.max_running},
        }

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/info")
    def info() -> dict[str, Any]:
        lim = scanner().limits
        return {"name": PRODUCT_NAME, "version": __version__,
                "ai": ai_state["g"].enabled,
                "limits": {"repo_mb": lim.ingest.max_download_bytes // 2**20, "upload_mb": lim.upload_bytes // 2**20,
                           "scans_per_10_min": lim.per_ip, "files": lim.ingest.max_files,
                           "seconds": lim.ingest.total_seconds}}

    @app.get("/api/demos")
    def demos() -> list[dict[str, str]]:
        return [{"name": n, "description": DEMO_INFO[n]} for n in scanner().demos]

    @app.post("/api/scans", status_code=202)
    def start(body: RepoScan, request: Request) -> dict[str, str]:
        ip = client_ip(request, hops, ip_header)
        logging.getLogger("uvicorn.error").info(
            "scan request: client=%s peer=%s %s", ip, request.client.host if request.client else "-",
            " ".join(f"{h}={request.headers[h]!r}" for h in _PROXY_HEADERS if h in request.headers))
        try:
            if body.demo:
                if body.repo:
                    raise HTTPException(400, "Give either a repository or a demo, not both.")
                user = current_user(request)
                return {"id": scanner().submit_demo(ip, body.demo, user.id if user else None)}
            user = need_user(request)
            if not body.repo or not body.repo.strip():
                raise HTTPException(400, "Give a public GitHub repository, e.g. OWASP/NodeGoat.")
            return {"id": scanner().submit_github(ip, body.repo.strip(), (body.ref or "").strip() or None, user.id)}
        except KeyError:
            raise HTTPException(404, "Unknown demo app.") from None
        except BadInput as e:
            raise HTTPException(400, str(e)) from None
        except Busy as e:
            raise HTTPException(429, str(e)) from None

    @app.post("/api/scans/upload", status_code=202)
    async def upload(request: Request, file: UploadFile = File(...),  # noqa: B008
                     user: User = Depends(need_user)) -> dict[str, str]:  # noqa: B008
        limit = scanner().limits.upload_bytes
        data = bytearray()
        while chunk := await file.read(1024 * 1024):
            data += chunk
            if len(data) > limit:
                raise HTTPException(413, f"The zip is larger than {limit // 2**20} MB.")
        if not data.startswith(b"PK"):
            raise HTTPException(400, "That file isn't a .zip archive.")
        name = Path(file.filename or "upload.zip").name[:120] or "upload.zip"
        try:
            return {"id": scanner().submit_zip(client_ip(request, hops, ip_header), name, bytes(data), user.id)}
        except Busy as e:
            raise HTTPException(429, str(e)) from None

    def _row(sid: str, request: Request) -> dict[str, Any]:
        if not sid.isalnum() or len(sid) != 32:
            raise HTTPException(404, "No such scan.")
        row = scanner().store.get(sid)
        if row is None:
            raise HTTPException(404, "No such scan.")
        if row["owner"] is not None:                           # a user's scans are theirs alone (Feature 15)
            user = current_user(request)
            if user is None or user.id != row["owner"]:
                raise HTTPException(404, "No such scan.")      # the same answer as a wrong id
        row["mine"] = row.pop("owner") is not None
        return row

    @app.get("/api/scans/{sid}")
    def status(sid: str, request: Request) -> dict[str, Any]:
        row = _row(sid, request)
        for s in row["steps"]:
            s.pop("started", None)
        return row

    @app.get("/api/scans/{sid}/report.json")
    def report_json(sid: str, request: Request) -> JSONResponse:
        row = _row(sid, request)
        if row["report"] is None:
            raise HTTPException(409, "The scan hasn't finished.")
        name = f"scan-{sid[:8]}.json"
        return JSONResponse(row["report"], headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/scans/{sid}/report.sarif")
    def report_sarif(sid: str, request: Request) -> JSONResponse:
        row = _row(sid, request)
        if row["report"] is None:
            raise HTTPException(409, "The scan hasn't finished.")
        sarif = to_sarif(ScanReport.model_validate(row["report"]))
        return JSONResponse(sarif, media_type="application/sarif+json",
                            headers={"Content-Disposition": f'attachment; filename="scan-{sid[:8]}.sarif"'})

    @app.post("/api/scans/{sid}/findings/{idx}/ai")
    def ai_explain(sid: str, idx: int, request: Request) -> dict[str, Any]:
        """Feature 14: an optional AI explanation of one finding. Never changes the report or the verdict."""
        row = _row(sid, request)
        if row["report"] is None:
            raise HTTPException(409, "The scan hasn't finished.")
        findings = row["report"].get("findings") or []
        if not 0 <= idx < len(findings):
            raise HTTPException(404, "No such finding.")
        try:
            return ai_state["g"].advise(client_ip(request, hops, ip_header), sid, idx,
                                        Finding.model_validate(findings[idx]))
        except AiBusy as e:
            raise HTTPException(429, str(e)) from None

    @app.get("/api/{rest:path}")
    def api_404(rest: str) -> None:
        raise HTTPException(404, "No such API endpoint.")

    # ------------------------------------------------------------------ the UI (built by `npm run build`)
    @app.get("/{path:path}", include_in_schema=False)
    def ui(path: str) -> Response:
        if STATIC.is_dir():
            target = (STATIC / path).resolve()
            if path and target.is_file() and target.is_relative_to(STATIC.resolve()):
                return FileResponse(target)
            index = STATIC / "index.html"
            if index.is_file():
                return FileResponse(index, headers={"Cache-Control": "no-cache"})
        return Response("The web UI isn't built. Run `npm run build` in scanner/web-ui.", media_type="text/plain",
                        status_code=503)

    return app


app = create_app()
