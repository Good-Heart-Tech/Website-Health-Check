# SPDX-License-Identifier: AGPL-3.0-or-later
"""Who may start a scan, and how often.

- Automation (SPS, scripts): `Authorization: Bearer <token>` matching API_TOKENS. Not rate limited.
- Public visitors: come through Cloudflare (which always sets CF-Connecting-IP), must pass Turnstile
  when it is configured, and are limited to RATE_LIMIT_PER_HOUR scans.
- Anything else on the private network without a token is refused.
"""
import hmac
import time
from collections import defaultdict, deque

import httpx
from fastapi import Request

from app import config

VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
WINDOW = 3600
_hits: dict[str, deque] = defaultdict(deque)


class Denied(Exception):
    def __init__(self, status: int, title: str, detail: str):
        super().__init__(detail)
        self.status, self.title, self.detail = status, title, detail


def client_ip(request: Request) -> str:
    h = request.headers
    ip = h.get("cf-connecting-ip") or h.get("x-forwarded-for", "").split(",")[0].strip()
    return ip or (request.client.host if request.client else "unknown")


def is_public(request: Request) -> bool:
    """True when the request came in through Cloudflare (the public hostname)."""
    return bool(request.headers.get("cf-connecting-ip"))


def token_ok(request: Request) -> bool:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return False
    given = auth[7:].strip().encode()
    return any(hmac.compare_digest(given, t.encode()) for t in config.CONFIG.api_tokens)


def _rate_ok(ip: str) -> bool:
    now = time.monotonic()
    q = _hits[ip]
    while q and now - q[0] > WINDOW:
        q.popleft()
    if len(q) >= config.CONFIG.rate_limit_per_hour:
        return False
    q.append(now)
    if len(_hits) > 5000:
        for k in [k for k, v in _hits.items() if not v or now - v[-1] > WINDOW]:
            _hits.pop(k, None)
    return True


async def _turnstile_ok(token: str, ip: str) -> bool:
    if not config.CONFIG.turnstile_secret_key:
        return True  # Turnstile not configured (local development)
    if not token:
        return False
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            r = await client.post(VERIFY_URL, data={"secret": config.CONFIG.turnstile_secret_key,
                                                    "response": token, "remoteip": ip})
            return bool(r.json().get("success"))
    except (httpx.HTTPError, ValueError):
        return False


async def check(request: Request, turnstile_token: str) -> str:
    """Return how the caller was allowed ("token", "public", "local"), or raise Denied."""
    if token_ok(request):
        return "token"
    if is_public(request):
        ip = client_ip(request)
        if not await _turnstile_ok(turnstile_token, ip):
            raise Denied(403, "Verification failed", "Please complete the quick check that you are a person, then try again.")
        if not _rate_ok(ip):
            raise Denied(429, "Too many scans", "You have run a lot of scans in the last hour. Please try again a little later.")
        return "public"
    if config.CONFIG.env != "production":
        return "local"
    raise Denied(401, "Token required", "Send an API token in the Authorization header: Bearer <token>.")


def reset() -> None:
    _hits.clear()
