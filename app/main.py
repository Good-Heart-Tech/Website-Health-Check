# SPDX-License-Identifier: AGPL-3.0-or-later
"""Website Health Check: app entry point. Request IDs, error format, security headers, docs and static files."""
import asyncio
import datetime as dt
import json
import logging
import sys
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import access, config
from app.api import router
from app.scan import VERSION

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
GHOBS_VERSION = (Path(__file__).resolve().parent.parent / ".ghobs" / "VERSION").read_text().strip() \
    if (Path(__file__).resolve().parent.parent / ".ghobs" / "VERSION").exists() else "unknown"

# Turnstile needs its script and frame. The Nonprofit Tools Hub embeds tools in an iframe.
CSP = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self'; "
    "script-src 'self' https://challenges.cloudflare.com https://static.cloudflareinsights.com; "
    "frame-src https://challenges.cloudflare.com; "
    "connect-src 'self' https://cloudflareinsights.com; "
    "base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'self' https://nonprofittools.org https://*.nonprofittools.org"
)

log = logging.getLogger("whc")
logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(message)s")


def _log(level: str, **fields) -> None:
    if config.CONFIG.log_format == "json":
        line = json.dumps({"level": level, **fields}, default=str)
    else:
        line = f"{level} " + " ".join(f"{k}={v}" for k, v in fields.items())
    (log.error if level == "ERROR" else log.info)(line)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    c = config.CONFIG
    _log("INFO", event="startup", app="website-health-check", version=VERSION, ghobs=GHOBS_VERSION, env=c.env,
         turnstile=bool(c.turnstile_secret_key), api_tokens=len(c.api_tokens), rate_limit=c.rate_limit_per_hour,
         cache_seconds=c.cache_seconds, dns=",".join(c.dns_servers))
    yield


app = FastAPI(
    lifespan=lifespan,
    title="Website Health Check API",
    version=VERSION,
    description="Plain-language website health checks for nonprofits, from Good Heart Tech. "
                "Automation authenticates with `Authorization: Bearer <token>`.",
    docs_url=None, redoc_url=None, openapi_url=None,
)
app.openapi_version = "3.2.0"
app.include_router(router)


def problem(request: Request, status: int, title: str, detail: str) -> JSONResponse:
    rid = getattr(request.state, "request_id", "")
    body = {"type": "about:blank", "title": title, "status": status, "detail": detail, "request_id": rid,
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
    return JSONResponse(body, status_code=status, media_type="application/problem+json")


@app.exception_handler(access.Denied)
async def denied_handler(request: Request, exc: access.Denied):
    return problem(request, exc.status, exc.title, exc.detail)


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    return problem(request, 400, "Invalid request", "Send JSON like {\"domain\": \"example.org\"}.")


@app.exception_handler(StarletteHTTPException)
async def http_handler(request: Request, exc: StarletteHTTPException):
    return problem(request, exc.status_code, "Not found" if exc.status_code == 404 else "Request failed", str(exc.detail))


@app.exception_handler(asyncio.TimeoutError)
async def timeout_handler(request: Request, exc: Exception):
    return problem(request, 504, "Scan took too long", "The website took too long to answer every check. Please try again.")


@app.exception_handler(Exception)
async def crash_handler(request: Request, exc: Exception):
    _log("ERROR", request_id=getattr(request.state, "request_id", ""), path=request.url.path, error=type(exc).__name__)
    log.exception("traceback")
    return problem(request, 500, "Something went wrong", "An unexpected error happened. Please try again.")


@app.middleware("http")
async def request_context(request: Request, call_next):
    rid = request.headers.get("x-request-id", "")[:64] or "req_" + uuid.uuid4().hex[:12]
    request.state.request_id = rid
    response = await call_next(request)
    response.headers["X-Request-ID"] = rid
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    path = request.url.path
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
        if response.status_code >= 400 or path == "/api/v1/scans":
            _log("INFO" if response.status_code < 500 else "ERROR", request_id=rid, method=request.method,
                 path=path, status=response.status_code)
    elif path.endswith((".png", ".ico", ".woff2")) or "/vendor/" in path:
        response.headers["Cache-Control"] = "public, max-age=86400"
    else:
        response.headers["Cache-Control"] = "no-cache"
    return response


@app.get("/healthz", tags=["service"], summary="Liveness check", operation_id="healthz")
def healthz():
    return {"status": "ok", "app": "website-health-check", "version": VERSION}


def _docs_allowed(request: Request) -> bool:
    """API docs are for GHT staff and scripts: private network or a valid token, never anonymous public visitors."""
    return not access.is_public(request) or access.token_ok(request)


@app.get("/api/openapi.json", include_in_schema=False)
def openapi_json(request: Request):
    if not _docs_allowed(request):
        return problem(request, 404, "Not found", "Not found.")
    return JSONResponse(app.openapi())


@app.get("/api/docs", include_in_schema=False)
def api_docs(request: Request):
    if not _docs_allowed(request):
        return problem(request, 404, "Not found", "Not found.")
    return HTMLResponse("""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Website Health Check API</title>
<link rel="stylesheet" href="/vendor/swagger-ui/swagger-ui.css"></head><body>
<div id="swagger-ui"></div><script src="/vendor/swagger-ui/swagger-ui-bundle.js"></script>
<script src="/swagger-init.js"></script></body></html>""")


app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")
