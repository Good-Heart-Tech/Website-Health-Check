# SPDX-License-Identifier: AGPL-3.0-or-later
"""All settings in one place. Every value can be overridden with an environment variable (see .env.example)."""
import os
from dataclasses import dataclass


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


def _list(name: str, default: str = "") -> tuple[str, ...]:
    return tuple(x.strip() for x in os.getenv(name, default).split(",") if x.strip())


@dataclass(frozen=True)
class Config:
    env: str = "production"
    # Public visitors: scans per IP per hour. Token callers are not limited.
    rate_limit_per_hour: int = 10
    # How long a finished scan is reused for the same domain, in seconds.
    cache_seconds: int = 600
    # Whole-scan time limit, in seconds. Each check also has its own shorter limit.
    scan_timeout_seconds: int = 30
    # Cloudflare Turnstile. Both empty = Turnstile is off (local development).
    turnstile_site_key: str = ""
    turnstile_secret_key: str = ""
    # Bearer tokens for automation (SPS, scripts). Empty = automation is off.
    api_tokens: tuple[str, ...] = ()
    # Public DNS servers used for every lookup, so results match what the world sees.
    dns_servers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8")
    # Hosts this tool refuses to scan (its own hostnames).
    deny_hosts: tuple[str, ...] = ("webcheck.nonprofittools.org",)
    domain_health_url: str = "https://nonprofittools.org/?tool=dns"
    help_url: str = "https://goodhearttech.org/contact"
    # Shared fetcher settings (app/net/safe_fetch.py).
    concurrency_global: int = 20
    proxy_url: str = ""
    ident_header: str = "GHT-Website-Health-Check (+https://webcheck.nonprofittools.org)"
    # Tests only. Refused in production.
    allow_private_targets: bool = False
    log_format: str = "text"


def load() -> Config:
    env = os.getenv("ENV", "production")
    allow_private = os.getenv("ALLOW_PRIVATE_TARGETS", "0") == "1"
    if allow_private and env == "production":
        raise RuntimeError("ALLOW_PRIVATE_TARGETS=1 is for tests only and is refused when ENV=production")
    return Config(
        env=env,
        rate_limit_per_hour=_int("RATE_LIMIT_PER_HOUR", 10),
        cache_seconds=_int("CACHE_SECONDS", 600),
        scan_timeout_seconds=_int("SCAN_TIMEOUT_SECONDS", 30),
        turnstile_site_key=os.getenv("TURNSTILE_SITE_KEY", ""),
        turnstile_secret_key=os.getenv("TURNSTILE_SECRET_KEY", ""),
        api_tokens=_list("API_TOKENS"),
        dns_servers=_list("DNS_SERVERS", "1.1.1.1,8.8.8.8"),
        deny_hosts=tuple(h.lower() for h in _list("DENY_HOSTS", "webcheck.nonprofittools.org")),
        domain_health_url=os.getenv("DOMAIN_HEALTH_URL", "https://nonprofittools.org/?tool=dns"),
        help_url=os.getenv("HELP_URL", "https://goodhearttech.org/contact"),
        allow_private_targets=allow_private,
        log_format=os.getenv("LOG_FORMAT", "text"),
    )


CONFIG = load()
