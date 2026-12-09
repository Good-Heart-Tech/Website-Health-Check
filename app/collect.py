# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gather everything the checks need, once, with time limits. No judgments here: see rules.py.

All web requests go through app/net/safe_fetch.py, which refuses private and internal addresses
at every redirect and pins each connection to the address it approved.
"""
import asyncio
import time

import httpx

from app.net import dns, rdap, tls
from app.net.safe_fetch import Fetcher, Followed

PAGE_LIMIT = 2 * 1024 * 1024
STEP_TIMEOUT = 15
WP_VERSION_URL = "https://api.wordpress.org/core/version-check/1.7/"
_wp_latest: dict = {"at": 0.0, "version": ""}


async def _guard(coro, default=None, timeout: float = STEP_TIMEOUT):
    """Run one collection step. A slow or failing step becomes `default` instead of failing the scan."""
    try:
        return await asyncio.wait_for(coro, timeout)
    except Exception:
        return default


async def latest_wordpress() -> str:
    if time.monotonic() - _wp_latest["at"] < 43200 and _wp_latest["version"]:
        return _wp_latest["version"]
    async with httpx.AsyncClient(timeout=6) as client:
        r = await client.get(WP_VERSION_URL)
        version = r.json()["offers"][0]["current"]
    _wp_latest.update(at=time.monotonic(), version=version)
    return version


def _alt_host(host: str, apex: str) -> str | None:
    if host == apex:
        return "www." + apex
    if host == "www." + apex:
        return apex
    return None


async def collect(host: str) -> dict:
    apex = await dns.zone_apex(host)
    fetcher = Fetcher()
    try:
        alt = _alt_host(host, apex)
        https, http, alt_res, sectxt, ips = await asyncio.gather(
            _guard(fetcher.fetch_follow(f"https://{host}/", body_limit=PAGE_LIMIT, timeout=12)),
            _guard(fetcher.fetch_follow(f"http://{host}/", timeout=10, max_hops=6)),
            _guard(fetcher.fetch_follow(f"https://{alt}/", timeout=10, max_hops=6)) if alt else _none(),
            _guard(fetcher.fetch(f"https://{host}/.well-known/security.txt", body_limit=8192, timeout=8)),
            _guard(fetcher._resolve(host, 443), default="dns_failure"),
        )
        ip = _first_ip(https, http, ips)
        dns_data, reg, cert, versions, asn = await asyncio.gather(
            _dns(apex),
            _guard(rdap.lookup(apex), default={}),
            _guard(tls.certificate(ip, host), default={}) if ip else _none({}),
            _guard(tls.versions(ip, host), default={}, timeout=25) if ip else _none({}),
            _guard(dns.asn_for_ip(ip), default={}) if ip else _none({}),
        )
        page = _page(https)
        wp = {}
        if page and (b"/wp-content/" in page["body"] or b"/wp-includes/" in page["body"]):
            final_base = page["url"].split("/", 3)
            base = "/".join(final_base[:3])
            xmlrpc, login, latest = await asyncio.gather(
                _guard(fetcher.fetch(f"{base}/xmlrpc.php", body_limit=512, timeout=8)),
                _guard(fetcher.fetch(f"{base}/wp-login.php", body_limit=0, timeout=8)),
                _guard(latest_wordpress(), default=""),
            )
            wp = {
                "xmlrpc_open": bool(xmlrpc and xmlrpc.status == 405 and b"XML-RPC" in xmlrpc.body),
                "login_status": login.status if login else 0,
                "latest": latest,
            }
        index_status = 0
        if page and page["headers"].get("server", "").lower() == "cloudflare":
            # Cloudflare Pages always 308-redirects /index.html to / (used to tell Pages from a plain proxied site)
            base = "/".join(page["url"].split("/", 3)[:3])
            probe = await _guard(fetcher.fetch(f"{base}/index.html", body_limit=0, timeout=6))
            index_status = probe.status if probe else 0
        privacy_url = ""
        if page and b"privacy" not in page["body"].lower():
            privacy_url = await _find_privacy_page(fetcher, "/".join(page["url"].split("/", 3)[:3]))
    finally:
        await fetcher.close()
    return {
        "host": host, "apex": apex, "alt_host": alt,
        "https": https, "http": http, "alt": alt_res, "security_txt": sectxt,
        "ip": ip, "all_ips": ips if isinstance(ips, list) else [],
        "page": page, "cert": cert, "tls_versions": versions, "asn": asn,
        "dns": dns_data, "rdap": reg, "wordpress": wp, "privacy_url": privacy_url, "index_html_status": index_status,
    }


PRIVACY_PATHS = ("/privacy-policy", "/privacy", "/privacy-policy/", "/privacy/", "/legal/privacy", "/privacy.html")


async def _find_privacy_page(fetcher, base: str) -> str:
    """Many sites add their footer with JavaScript, so the link is not in the raw HTML.
    Try the usual addresses. A page counts only if it answers 200, stays on a privacy
    address and mentions privacy (so a redirect to the home page does not count)."""
    results = await asyncio.gather(*[
        _guard(fetcher.fetch_follow(base + path, body_limit=65536, timeout=8, max_hops=3)) for path in PRIVACY_PATHS
    ])
    for r in results:
        if r and not r.error and r.final.status == 200 and "privacy" in r.final.url.lower()                 and b"privacy" in r.final.body.lower():
            return r.final.url
    return ""


async def _none(value=None):
    return value


def _first_ip(https: Followed | None, http: Followed | None, ips) -> str:
    for f in (https, http):
        if f and f.final.ip:
            return f.final.ip
    return ips[0] if isinstance(ips, list) and ips else ""


def _page(https: Followed | None) -> dict | None:
    if not https or https.final.error or not (200 <= https.final.status < 300):
        return None
    return {"url": https.final.url, "headers": https.final.headers, "body": https.final.body,
            "ms": https.final.ms}


async def _dns(apex: str) -> dict:
    ns, txt, dmarc, mx = await asyncio.gather(
        dns.records(apex, "NS"), dns.records(apex, "TXT"),
        dns.records(f"_dmarc.{apex}", "TXT"), dns.records(apex, "MX"),
    )
    return {
        "nameservers": sorted(n.lower() for n in ns),
        "spf": [t for t in txt if t.lower().startswith("v=spf1")],
        "dmarc": [t for t in dmarc if t.lower().startswith("v=dmarc1")],
        "mx": sorted(mx),
    }
