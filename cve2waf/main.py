"""FastAPI application: the CVE2WAF HTTP API and single-page UI."""

from __future__ import annotations

import base64
import re
import secrets
import time
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import state
from .config import ensure_runtime_dirs, settings
from .jobs import manager
from .llm import LLMClient, LLMError, UsageTracker, server_key_for
from .models import RunRequest, TestConnectionRequest
from .providers import PROVIDERS
from .security import TargetValidationError, validate_outbound_url
from .utils import iso_now


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    ensure_runtime_dirs()
    yield
    # Best-effort cancellation of in-flight work on shutdown. The threads are daemons;
    # completed artifacts are already on disk.
    for summary in manager.list(limit=100):
        if summary["state"] in {"queued", "running"}:
            job = manager.get(summary["id"])
            if job is not None:
                job.cancel_event.set()


app = FastAPI(
    title="CVE2WAF",
    version=settings.version,
    description=(
        "Turn a CVE into a tested ModSecurity v2.x rule. Evidence-first, with an optional "
        "authorised live probe against a site you control."
    ),
    docs_url="/api/docs",
    redoc_url=None,
    lifespan=lifespan,
)


# --------------------------------------------------------------------------- #
# Security headers, optional HTTP Basic auth + friendly validation errors
# --------------------------------------------------------------------------- #


def _basic_auth_ok(request: Request) -> bool:
    """Return True when Basic auth is disabled or the supplied credentials match."""
    user = settings.basic_auth_user
    password = settings.basic_auth_password
    if not user and not password:
        return True
    if not user or not password:
        # Misconfigured: fail closed rather than exposing an unauthenticated instance.
        return False
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("basic "):
        return False
    try:
        decoded = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    supplied_user, separator, supplied_password = decoded.partition(":")
    if not separator:
        return False
    return secrets.compare_digest(supplied_user, user) and secrets.compare_digest(
        supplied_password, password
    )


def _apply_security_headers(response: Response, request: Request) -> Response:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    if not request.url.path.startswith("/api/docs"):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'",
        )
    return response


@app.middleware("http")
async def security_headers(request: Request, call_next):
    # Render and other platforms probe this endpoint without credentials.
    if request.url.path != "/api/health" and not _basic_auth_ok(request):
        response = Response(
            status_code=401,
            content="Authentication required.",
            media_type="text/plain",
            headers={"WWW-Authenticate": 'Basic realm="CVE2WAF", charset="UTF-8"'},
        )
        return _apply_security_headers(response, request)
    response = await call_next(request)
    return _apply_security_headers(response, request)


@app.exception_handler(RequestValidationError)
async def validation_handler(_request: Request, exc: RequestValidationError):
    messages = []
    for error in exc.errors():
        location = " → ".join(str(part) for part in error.get("loc", []) if part != "body")
        message = error.get("msg", "Invalid value")
        messages.append(f"{location}: {message}" if location else message)
    return JSONResponse(status_code=422, content={"detail": "; ".join(messages)})


# --------------------------------------------------------------------------- #
# Metadata
# --------------------------------------------------------------------------- #


@app.get("/api/health")
def health() -> dict:
    return {
        "ok": True,
        "app": settings.app_name,
        "version": settings.version,
        "time": iso_now(),
        "allow_private_targets": settings.allow_private_targets,
    }


@app.get("/api/providers")
def providers() -> dict:
    items = []
    for provider in PROVIDERS.values():
        items.append(
            {
                "id": provider.id,
                "label": provider.label,
                "kind": provider.kind,
                "base_url": provider.base_url,
                "key_env": provider.key_env,
                "requires_key": provider.requires_key,
                "default_model": provider.default_model,
                "model_examples": provider.model_examples,
                "docs_url": provider.docs_url,
                "base_url_editable": provider.base_url_editable,
                "notes": provider.notes,
                "server_key_configured": bool(server_key_for(provider.id)),
            }
        )
    return {
        "providers": items,
        "allow_private_targets": settings.allow_private_targets,
        "allow_server_keys": settings.allow_server_keys,
        "default_rule_id": settings.default_rule_id,
    }


def _check_llm_base_url(request: RunRequest | TestConnectionRequest) -> None:
    config = request.llm
    if not config.base_url:
        return
    provider = PROVIDERS[config.provider]
    if config.base_url.rstrip("/") == provider.base_url.rstrip("/"):
        return
    try:
        validate_outbound_url(
            config.base_url,
            allow_private=settings.allow_private_targets,
            purpose="Model base URL",
        )
    except TargetValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --------------------------------------------------------------------------- #
# Model connection test
# --------------------------------------------------------------------------- #


@app.post("/api/test-connection")
def test_connection(request: TestConnectionRequest) -> dict:
    _check_llm_base_url(request)
    tracker = UsageTracker()
    started = time.monotonic()
    try:
        client = LLMClient(request.llm, tracker)
        reply = client.ping()
    except LLMError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Connection test failed: {exc}") from exc
    elapsed = round((time.monotonic() - started) * 1000)
    return {
        "ok": True,
        "reply": reply[:80],
        "latency_ms": elapsed,
        "model": request.llm.model,
        "provider": request.llm.provider,
        "usage": tracker.totals(),
    }


# --------------------------------------------------------------------------- #
# Runs
# --------------------------------------------------------------------------- #


@app.post("/api/runs", status_code=202)
def create_run(request: RunRequest) -> dict:
    _check_llm_base_url(request)
    active = sum(1 for job in manager.list(limit=100) if job["state"] in {"queued", "running"})
    if active >= settings.max_concurrent_runs:
        raise HTTPException(
            status_code=429,
            detail=(
                f"The server is already running {active} analyses. "
                "Wait for one to finish or increase CVE2WAF_MAX_CONCURRENT_RUNS."
            ),
        )
    if request.test_site:
        try:
            validate_outbound_url(
                request.test_site,
                allow_private=settings.allow_private_targets,
                purpose="Test site",
            )
        except TargetValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    job = manager.create(request)
    return {"run_id": job.id, "state": job.state, "cve": job.cve}


@app.get("/api/runs")
def list_runs() -> dict:
    live = manager.list(limit=20)
    live_ids = {item["id"] for item in live}
    recent = [item for item in state.list_recent_runs(limit=20) if item.get("run_id") not in live_ids]
    return {"live": live, "recent": recent}


@app.get("/api/runs/{run_id}")
def get_run(run_id: str) -> dict:
    job = manager.get(run_id)
    if job is not None:
        payload = {
            "run_id": job.id,
            "cve": job.cve,
            "state": job.state,
            "created_at": job.created_at,
            "updated_at": job.updated_at,
            "error": job.error,
            "request": job.public_request,
            "result": job.result,
        }
        return payload
    result = state.load_result(run_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    return {
        "run_id": run_id,
        "cve": result.get("cve"),
        "state": "done" if result.get("outcome") else "unknown",
        "result": result,
        "created_at": result.get("started_at"),
        "updated_at": result.get("finished_at"),
    }


@app.get("/api/runs/{run_id}/events")
def run_events(run_id: str, request: Request) -> StreamingResponse:
    job = manager.get(run_id)
    if job is None:
        raise HTTPException(
            status_code=404,
            detail="This run is no longer live. Load its result from run history.",
        )
    start_index = 0
    last_event_id = request.headers.get("last-event-id")
    if last_event_id and last_event_id.isdigit():
        start_index = int(last_event_id)
    return StreamingResponse(
        manager.stream(job, start_index),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/runs/{run_id}/cancel")
def cancel_run(run_id: str) -> dict:
    job = manager.get(run_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Run not found or no longer live.")
    if not manager.cancel(job):
        raise HTTPException(status_code=409, detail="This run has already finished.")
    return {"cancelled": True, "run_id": run_id}


# --------------------------------------------------------------------------- #
# Artifacts
# --------------------------------------------------------------------------- #

_ALLOWED_FILES = {"report.md", "evidence.txt", "rule.conf", "probe.json", "result.json", "meta.json"}


@app.get("/api/runs/{run_id}/files/{filename}")
def download_artifact(run_id: str, filename: str) -> Response:
    if not re.match(r"^[A-Za-z0-9._-]+$", filename) or filename not in _ALLOWED_FILES:
        raise HTTPException(status_code=400, detail="Artifact name not allowed.")
    try:
        directory = state.run_dir(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    path = directory / filename
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Artifact not found.")
    media = {
        ".md": "text/markdown; charset=utf-8",
        ".txt": "text/plain; charset=utf-8",
        ".json": "application/json",
        ".conf": "text/plain; charset=utf-8",
    }.get(path.suffix, "application/octet-stream")
    return FileResponse(path, media_type=media, filename=f"{run_id}-{filename}")


@app.get("/api/runs/{run_id}/report")
def get_report(run_id: str) -> Response:
    try:
        path = state.run_dir(run_id) / "report.md"
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Report not found.")
    return Response(path.read_text(encoding="utf-8"), media_type="text/markdown; charset=utf-8")


# --------------------------------------------------------------------------- #
# UI
# --------------------------------------------------------------------------- #

app.mount("/static", StaticFiles(directory=str(settings.web_dir)), name="static")


@app.get("/")
def index() -> Response:
    return FileResponse(settings.web_dir / "index.html", media_type="text/html; charset=utf-8")


@app.get("/favicon.svg")
def favicon() -> Response:
    return FileResponse(settings.web_dir / "favicon.svg", media_type="image/svg+xml")
