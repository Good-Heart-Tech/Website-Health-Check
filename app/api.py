# SPDX-License-Identifier: AGPL-3.0-or-later
"""API routes. The web page uses exactly these endpoints, so UI and API results always match (GHOBS API-003)."""
from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from app import access, config
from app.catalog import CHECKS
from app.scan import VERSION, BadInput, clean_domain, run_scan

router = APIRouter(prefix="/api/v1")

Status = Literal["good", "warning", "urgent", "info", "unknown"]


class ScanRequest(BaseModel):
    domain: str = Field(max_length=2048, description="Website address or domain, like example.org or https://www.example.org/",
                        examples=["example.org"])
    turnstile_token: str = Field("", max_length=4096, description="Cloudflare Turnstile token. Only needed from the public web page.")
    fresh: bool = Field(False, description="Skip the short cache and scan again. Honored for API token callers only.")


class Link(BaseModel):
    label: str
    url: str


class CheckResult(BaseModel):
    id: str = Field(description="Stable check ID, such as ssl or domain_renewal")
    title: str
    icon: str = Field(description="Font Awesome solid icon name")
    status: Status
    summary: str = Field(description="One plain-language sentence for non-technical readers")
    why: str = Field(description="Why this check matters, in one sentence")
    fix: Link | None = Field(description="Where to get it fixed. Present only for warning, urgent and unknown")
    learn_more: Link
    tech_only: bool = Field(description="True when the check is only shown in the technical view")
    details: dict = Field(description="Raw values for technicians. Keys vary by check")


class Summary(BaseModel):
    overall: Literal["good", "warning", "urgent"]
    counts: dict[str, int]
    needs_attention: int


class ScanReport(BaseModel):
    domain: str
    registered_domain: str
    scanned_at: str
    duration_ms: int
    cached: bool
    summary: Summary
    checks: list[CheckResult]
    links: dict[str, str]
    tool_version: str


class CheckInfo(BaseModel):
    id: str
    title: str
    why: str
    tech_only: bool


class PublicConfig(BaseModel):
    version: str
    turnstile_site_key: str
    domain_health_url: str
    help_url: str


class Problem(BaseModel):
    type: str
    title: str
    status: int
    detail: str
    request_id: str
    timestamp: str


ERRORS = {400: {"model": Problem}, 401: {"model": Problem}, 403: {"model": Problem}, 429: {"model": Problem},
          504: {"model": Problem}}


@router.post("/scans", response_model=ScanReport, responses=ERRORS, tags=["scans"],
             summary="Scan a website", operation_id="create_scan")
async def create_scan(body: ScanRequest, request: Request):
    """Run every check against one website and return the report.

    Results for the same domain are reused for a few minutes. Automation sends `Authorization: Bearer <token>`.
    """
    try:
        host = clean_domain(body.domain)
    except BadInput as e:
        raise access.Denied(400, "Invalid address", str(e))
    how = await access.check(request, body.turnstile_token)
    return await run_scan(host, fresh=body.fresh and how == "token")


@router.get("/checks", response_model=list[CheckInfo], tags=["scans"], summary="List the checks",
            operation_id="list_checks")
def list_checks():
    return [{"id": k, "title": v[0], "why": v[2], "tech_only": v[4]} for k, v in CHECKS.items()]


@router.get("/config", response_model=PublicConfig, tags=["service"], summary="Settings the web page needs",
            operation_id="get_config")
def public_config():
    return {"version": VERSION, "turnstile_site_key": config.CONFIG.turnstile_site_key,
            "domain_health_url": config.CONFIG.domain_health_url, "help_url": config.CONFIG.help_url}
