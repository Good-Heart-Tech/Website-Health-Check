# SPDX-License-Identifier: AGPL-3.0-or-later
"""Domain registration details from RDAP, the free modern replacement for WHOIS.

The IANA bootstrap file says which registry answers for each ending (.org, .com ...). It is cached for a day.
These are fixed, trusted registry servers, never an address a visitor typed, so plain httpx is fine here.
"""
import time

import httpx

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
TIMEOUT = 8.0
_bootstrap: dict = {"at": 0.0, "map": {}}


async def _servers_for(tld: str, client: httpx.AsyncClient) -> list[str]:
    if time.monotonic() - _bootstrap["at"] > 86400 or not _bootstrap["map"]:
        r = await client.get(BOOTSTRAP_URL)
        r.raise_for_status()
        mapping = {}
        for tlds, urls in r.json().get("services", []):
            for t in tlds:
                mapping[t.lower()] = urls
        _bootstrap.update(at=time.monotonic(), map=mapping)
    return _bootstrap["map"].get(tld.lower(), [])


def _registrar(data: dict) -> str:
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    return str(item[3])
            return ent.get("handle", "")
    return ""


async def lookup(domain: str) -> dict:
    """Returns {} when the registry has no RDAP service or the lookup fails."""
    tld = domain.rsplit(".", 1)[-1]
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True,
                                     headers={"Accept": "application/rdap+json"}) as client:
            servers = await _servers_for(tld, client)
            if not servers:
                return {}
            base = servers[0].rstrip("/") + "/"
            r = await client.get(f"{base}domain/{domain}")
            if r.status_code != 200:
                return {}
            data = r.json()
    except (httpx.HTTPError, ValueError):
        return {}
    events = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in data.get("events", [])}
    return {
        "registrar": _registrar(data),
        "created": events.get("registration", ""),
        "expires": events.get("expiration", ""),
        "updated": events.get("last changed", ""),
        "statuses": data.get("status", []),
        "nameservers": [ns.get("ldhName", "").lower().rstrip(".") for ns in data.get("nameservers", [])],
    }
