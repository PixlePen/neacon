"""Neacon Server – Web-App und API. Start: ``uvicorn app.server.app:app``.

Prüfungen laufen NICHT hier, sondern im separaten Worker (``python -m app.server.worker``).
"""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from ..config import APP_VERSION
from . import authz, db
from .config import get_settings
from .web.common import LoginRequired, MfaStep, error_page, get_ctx, load_session, page, page_head

log = logging.getLogger("neacon.server")
STATIC = Path(__file__).resolve().parent.parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.basicConfig(level=os.environ.get("NEACON_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    get_settings()  # Konfigurationsfehler sofort und verständlich melden
    applied = db.migrate()
    if applied:
        log.info("Migrationen eingespielt: %s", applied)
    yield
    db.close_pool()


app = FastAPI(title="Neacon Server", version=APP_VERSION, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


def _host_of(value: str) -> str:
    value = (value or "").strip().lower()
    if value.startswith("["):
        return value.split("]")[0] + "]"
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


@app.middleware("http")
async def security(request: Request, call_next):
    st = get_settings()
    path = request.url.path
    if path not in ("/healthz", "/readyz") and _host_of(request.headers.get("host", "")) not in st.allowed_hosts:
        return PlainTextResponse("Ungültiger Host-Header.", status_code=400)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin and origin != "null" and _host_of(urlsplit(origin).netloc) not in st.allowed_hosts:
            return PlainTextResponse("Anfrage von fremder Herkunft abgelehnt.", status_code=403)
    response = await call_next(request)
    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "no-referrer")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    h.setdefault("Content-Security-Policy",
                 "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                 "connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
    if st.cookie_secure:
        h.setdefault("Strict-Transport-Security", "max-age=31536000")
    if path.startswith(("/api/", "/o/")) or path in ("/login", "/account"):
        h.setdefault("Cache-Control", "no-store")
    return response


def _wants_json(request: Request) -> bool:
    p = request.url.path
    return p.startswith("/api/") or "/api/" in p or "application/json" in request.headers.get("accept", "") \
        or bool(request.headers.get("x-csrf-token"))


@app.exception_handler(LoginRequired)
async def login_required(request: Request, exc: LoginRequired):
    if _wants_json(request):
        return JSONResponse({"detail": "Nicht angemeldet."}, status_code=401)
    nxt = request.url.path if request.method == "GET" else "/"
    return RedirectResponse(f"/login?next={quote(nxt)}", status_code=303)


@app.exception_handler(MfaStep)
async def mfa_step(request: Request, exc: MfaStep):
    if _wants_json(request):
        return JSONResponse({"detail": "Zwei-Faktor-Anmeldung erforderlich."}, status_code=401)
    return RedirectResponse(exc.target, status_code=303)


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    if _wants_json(request):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    loaded = None
    try:
        loaded = load_session(request)
    except Exception:
        pass
    ctx = None
    if loaded:
        from .web.common import Ctx
        ctx = Ctx(user=loaded[1], session=loaded[0], request=request)
    titles = {403: "Keine Berechtigung", 404: "Nicht gefunden"}
    return error_page(ctx, exc.status_code, titles.get(exc.status_code, "Fehler"), str(exc.detail))


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    if _wants_json(request):
        return JSONResponse({"detail": "Ungültige Anfrage."}, status_code=422)
    return error_page(None, 404, "Nicht gefunden", "Diese Seite gibt es nicht.")


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("Unbehandelter Fehler bei %s %s", request.method, request.url.path)
    if _wants_json(request):
        return JSONResponse({"detail": "Interner Fehler. Details stehen im Server-Log."}, status_code=500)
    return error_page(None, 500, "Interner Fehler", "Es ist ein unerwarteter Fehler aufgetreten. Details stehen im Server-Log.")


@app.get("/healthz")
def healthz():
    return {"status": "ok", "app": "Neacon Server", "version": APP_VERSION}


@app.get("/readyz")
def readyz():
    try:
        version = db.schema_version()
    except Exception:
        return JSONResponse({"status": "db_unavailable"}, status_code=503)
    return {"status": "ok", "schema": version}


@app.get("/")
async def root(request: Request):
    ctx = await get_ctx(request)
    orgs = ctx.orgs
    if len(orgs) >= 1 and not request.query_params.get("chooser"):
        return RedirectResponse(f"/o/{orgs[0]['id']}/", status_code=303)
    if ctx.user.get("is_platform_admin"):
        return RedirectResponse("/admin", status_code=303)
    body = f"""{page_head("Willkommen", "Noch keine Organisation", "Dein Konto ist noch keiner Organisation zugeordnet.")}
<section class="card"><p>Bitte wende dich an deinen Neacon-Administrator. Sobald du einer Organisation zugeordnet bist, erscheint sie hier.</p></section>"""
    return page(ctx, "Start", body)


from .web.auth_views import router as auth_router  # noqa: E402
from .web.org_views import router as org_router  # noqa: E402
from .web.members_views import router as members_router  # noqa: E402
from .web.admin_views import router as admin_router  # noqa: E402
from .web.ops_views import router as ops_router  # noqa: E402
from .api import router as api_router  # noqa: E402
from .statuspage import router as status_router  # noqa: E402
from .agent_api import download_router as agent_download_router  # noqa: E402
from .agent_api import router as agent_api_router  # noqa: E402
from .web.agents_views import router as agents_router  # noqa: E402
from .web.metrics_views import router as metrics_router  # noqa: E402
from .web.alerts_views import router as alerts_router  # noqa: E402
from .web.templates_views import router as templates_router  # noqa: E402
from .web.scan_views import router as scan_router  # noqa: E402
from .web.tickets_views import router as tickets_router  # noqa: E402
from .web.remote_views import router as remote_router  # noqa: E402
from .web.scripts_views import router as scripts_router  # noqa: E402
from .web.inventory_views import router as inventory_router  # noqa: E402
from .web.health_views import router as health_router  # noqa: E402
from .web.threats_views import router as threats_router  # noqa: E402
from .web.siem_views import router as siem_router  # noqa: E402

for r in (auth_router, org_router, members_router, admin_router, ops_router, api_router, status_router,
          agent_api_router, agent_download_router, agents_router, metrics_router, alerts_router, templates_router, scan_router, tickets_router, remote_router, inventory_router, scripts_router,
          health_router, threats_router, siem_router):
    app.include_router(r)
