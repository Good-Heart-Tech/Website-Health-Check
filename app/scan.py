# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run one scan: clean the input, collect data, apply the rules, cache the report for a few minutes.

The UI and the API both call run_scan(), so they always get the same results (GHOBS API-003).
"""
import asyncio
import datetime as dt
import ipaddress
import re
import time

from app import config
from app.collect import collect
from app.net.urlnorm import clean_user_input, host_of
from app.rules import run_all

VERSION = "1.0.0"
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_cache: dict[str, tuple[float, dict]] = {}
_inflight: dict[str, asyncio.Task] = {}


class BadInput(Exception):
    """The visitor typed something we cannot scan. The message is safe to show."""


def clean_domain(raw: str) -> str:
    url = clean_user_input((raw or "").strip())
    host = (host_of(url) if url else "").strip(".").lower()
    if not host:
        raise BadInput("Please enter a website address, like yournonprofit.org.")
    try:
        ipaddress.ip_address(host.strip("[]"))
        raise BadInput("Please enter a website name, like yournonprofit.org, not an IP address.")
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise BadInput("That does not look like a website address.")
    if not HOST_RE.match(host):
        raise BadInput("That does not look like a website address. Try something like yournonprofit.org.")
    if any(host == d or host.endswith("." + d) for d in config.CONFIG.deny_hosts):
        raise BadInput("This tool does not scan itself.")
    return host


def _summary(checks: list[dict]) -> dict:
    shown = [c for c in checks if not c["tech_only"]]
    counts = {s: sum(1 for c in shown if c["status"] == s) for s in ("good", "warning", "urgent", "info", "unknown")}
    overall = "urgent" if counts["urgent"] else "warning" if counts["warning"] else "good"
    return {"overall": overall, "counts": counts, "needs_attention": counts["urgent"] + counts["warning"]}


async def _run(host: str) -> dict:
    t0 = time.monotonic()
    data = await asyncio.wait_for(collect(host), config.CONFIG.scan_timeout_seconds)
    checks = run_all(data)
    return {
        "domain": host,
        "registered_domain": data["apex"],
        "scanned_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "summary": _summary(checks),
        "checks": checks,
        "links": {
            "domain_health": config.CONFIG.domain_health_url + data["apex"],
            "help": config.CONFIG.help_url,
        },
        "tool_version": VERSION,
    }


async def run_scan(host: str, fresh: bool = False) -> dict:
    """Cached for CACHE_SECONDS per host. Two requests for the same host at once share one scan."""
    now = time.monotonic()
    hit = _cache.get(host)
    if hit and not fresh and now - hit[0] < config.CONFIG.cache_seconds:
        return {**hit[1], "cached": True}
    task = _inflight.get(host)
    if task is None:
        task = asyncio.create_task(_run(host))
        _inflight[host] = task
        task.add_done_callback(lambda _t: _inflight.pop(host, None))
    report = await task
    _cache[host] = (time.monotonic(), report)
    if len(_cache) > 500:  # keep memory bounded
        for k in [k for k, (at, _) in _cache.items() if now - at > config.CONFIG.cache_seconds]:
            _cache.pop(k, None)
    return {**report, "cached": False}
