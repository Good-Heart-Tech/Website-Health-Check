# SPDX-License-Identifier: AGPL-3.0-or-later
"""DNS lookups against public resolvers, so results match what the rest of the world sees.

Every function returns plain Python values and never raises. A failed lookup returns an empty list or None.
"""
import asyncio
import ipaddress

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename

from app import config

TIMEOUT = 5.0


def _resolver() -> dns.asyncresolver.Resolver:
    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers = list(config.CONFIG.dns_servers)
    r.timeout = 2.5
    r.lifetime = TIMEOUT
    return r


async def records(name: str, rtype: str) -> list[str]:
    """Text form of every record of one type. TXT records are joined into one string each."""
    try:
        answer = await _resolver().resolve(name, rtype)
    except (dns.exception.DNSException, OSError):
        return []
    out = []
    for rr in answer:
        if rtype == "TXT":
            out.append(b"".join(rr.strings).decode("utf-8", "replace"))
        else:
            out.append(rr.to_text().rstrip("."))
    return out


async def zone_apex(host: str) -> str:
    """The registered domain for a host (www.example.org -> example.org), found from the DNS zone cut."""
    sync = dns.resolver.Resolver(configure=False)
    sync.nameservers = list(config.CONFIG.dns_servers)
    sync.lifetime = TIMEOUT
    try:
        name = await asyncio.to_thread(dns.resolver.zone_for_name, host, resolver=sync)
        return name.to_text().rstrip(".").lower()
    except (dns.exception.DNSException, OSError):
        # Fall back to the last two labels. Good enough for .org, .com and most nonprofit domains.
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host


async def asn_for_ip(ip: str) -> dict:
    """Who runs the network an IP sits on, from Team Cymru's free DNS service. Empty dict if unknown."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    if addr.version == 4:
        query = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        query = dns.reversename.from_address(ip).to_text().replace(".ip6.arpa.", ".origin6.asn.cymru.com")
    rows = await records(query, "TXT")
    if not rows:
        return {}
    first = [p.strip() for p in rows[0].split("|")]
    asn = first[0].split()[0] if first and first[0] else ""
    info = {"asn": f"AS{asn}" if asn else "", "prefix": first[1] if len(first) > 1 else "",
            "country": first[2] if len(first) > 2 else ""}
    if asn:
        names = await records(f"AS{asn}.asn.cymru.com", "TXT")
        if names:
            info["network"] = names[0].split("|")[-1].strip()
    return info
