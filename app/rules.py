# SPDX-License-Identifier: AGPL-3.0-or-later
"""Turn collected data (collect.py) into plain-language results (catalog.py).

Pure functions, no network, so every threshold is easy to read, change and test.
"""
import datetime as dt
import re

from selectolax.parser import HTMLParser

from app.catalog import CHECKS, result

# Thresholds in one place
SLOW_MS = 3000
SSL_URGENT_DAYS = 7
SSL_WARN_DAYS = 21
DOMAIN_URGENT_DAYS = 14
DOMAIN_WARN_DAYS = 45

FETCH_ERRORS = {
    "dns_failure": "We could not find this address. Check the spelling, or the domain may not be set up.",
    "connection_refused": "The server refused the connection.",
    "timeout": "The website took too long to answer.",
    "tls_error": "The secure connection failed.",
    "unsafe_target": "This address points to a private or internal network, so we do not scan it.",
    "error": "We could not reach the website.",
    "redirect_loop": "The website keeps redirecting in a loop.",
    "too_many_redirects": "The website redirects too many times.",
}

CDNS = [
    ("cf-ray", "Cloudflare"), ("x-sucuri-id", "Sucuri"), ("x-amz-cf-id", "Amazon CloudFront"),
    ("x-akamai-transformed", "Akamai"), ("x-vercel-id", "Vercel"), ("x-nf-request-id", "Netlify"),
    ("x-fastly-request-id", "Fastly"), ("x-github-request-id", "GitHub Pages (Fastly)"),
]

# Hosting services, from response headers. (test, name, managed). Managed hosts (static and serverless) run and
# patch the servers themselves, so there is no CMS or server software for the nonprofit to update. Keep tests to signals the host always sends; when unsure, leave a host out.
GITHUB_PAGES_IPS = ("185.199.108.153", "185.199.109.153", "185.199.110.153", "185.199.111.153")
HOSTS = [
    (lambda h, ip, idx: "x-github-request-id" in h or h.get("server", "").lower() == "github.com" or ip in GITHUB_PAGES_IPS,
     "GitHub Pages", True),
    (lambda h, ip, idx: "x-nf-request-id" in h or h.get("server", "").lower() == "netlify", "Netlify", True),
    (lambda h, ip, idx: "x-vercel-id" in h or h.get("server", "").lower() == "vercel", "Vercel", True),
    (lambda h, ip, idx: _cf_static(h) and idx == 308, "Cloudflare Pages", True),
    (lambda h, ip, idx: _cf_static(h) and idx == 307, "Cloudflare Workers", True),
    (lambda h, ip, idx: h.get("server", "").lower() == "amazons3", "Amazon S3", True),
    (lambda h, ip, idx: "rndr-id" in h, "Render", False),
    (lambda h, ip, idx: "fly-request-id" in h, "Fly.io", False),
    (lambda h, ip, idx: "vegur" in h.get("via", "").lower(), "Heroku", False),
    (lambda h, ip, idx: "wpe-backend" in h or "wp engine" in h.get("x-powered-by", "").lower(), "WP Engine", False),
    (lambda h, ip, idx: "x-kinsta-cache" in h, "Kinsta", False),
    (lambda h, ip, idx: h.get("platform", "").lower() == "hostinger", "Hostinger", False),
    (lambda h, ip, idx: h.get("server", "").lower() == "framer", "Framer", False),
]


def _cf_static(h: dict) -> bool:
    """Headers Cloudflare Pages and Workers static assets send. A normal site behind the Cloudflare proxy can send
    them too, so the /index.html redirect (index_html_status) has to confirm it."""
    return (h.get("server", "").lower() == "cloudflare" and h.get("access-control-allow-origin") == "*"
            and h.get("cache-control", "").replace(" ", "") == "public,max-age=0,must-revalidate")


def detect_host(headers: dict, ip: str = "", index_html_status: int = 0) -> tuple[str, bool]:
    for test, name, static in HOSTS:
        if test(headers, ip, index_html_status):
            return name, static
    return "", False
HOSTED = [  # (marker in page or headers, platform name). These platforms patch and protect themselves.
    ("wix.com", "Wix"), ("static.parastorage.com", "Wix"), ("squarespace", "Squarespace"),
    ("cdn.shopify.com", "Shopify"), ("webflow", "Webflow"), ("weebly", "Weebly"),
    ("img1.wsimg.com", "GoDaddy Website Builder"), ("ghost.io", "Ghost"),
]


def _ok_status(f) -> bool:
    return bool(f) and not f.final.error and not f.error and 200 <= f.final.status < 400


def _err(f) -> str:
    if not f:
        return FETCH_ERRORS["error"]
    return FETCH_ERRORS.get(f.error or f.final.error or "", f"The website answered with error {f.final.status}.")


def _chain(f) -> list:
    return [{"url": u, "status": s} for u, s in (f.chain if f else [])]


def site_up(d: dict) -> dict:
    dom = d["apex"]
    https, http = d["https"], d["http"]
    best = https if _ok_status(https) else http
    details = {"https_chain": _chain(https), "http_chain": _chain(http), "ip": d["ip"],
               "all_ips": d["all_ips"], "network": d["asn"]}
    if not _ok_status(best):
        return result("site_up", "urgent", f"Your website is not loading. {_err(https)}", dom, details)
    f = best.final
    details.update(final_url=f.url, status_code=f.status, response_ms=f.ms, server=f.headers.get("server", ""))
    if f.status >= 400:
        return result("site_up", "urgent", f"Your website answered with an error ({f.status}).", dom, details)
    secs = f.ms / 1000
    if f.ms > SLOW_MS:
        return result("site_up", "warning", f"Your website is online but slow to start loading ({secs:.1f} seconds).", dom, details)
    return result("site_up", "good", f"Your website is online and starts loading in {secs:.1f} seconds.", dom, details)


def ssl_check(d: dict) -> dict:
    dom, c = d["apex"], d["cert"] or {}
    details = {k: c.get(k) for k in ("subject", "issuer", "issuer_cn", "valid_from", "valid_to", "days_left",
                                     "names", "tls_version", "error") if c.get(k) not in (None, "", [])}
    if not c.get("connected"):
        return result("ssl", "urgent", "Your website does not offer a secure (https) connection.", dom, details)
    days = c.get("days_left", 0)
    when = _date_words(c.get("valid_to", ""))
    if not c.get("trusted"):
        reason = _cert_reason(c.get("error", ""), days)
        return result("ssl", "urgent", f"Browsers do not trust your certificate: {reason}", dom, details)
    if days < 0:
        return result("ssl", "urgent", f"Your certificate expired on {when}.", dom, details)
    if days < SSL_URGENT_DAYS:
        return result("ssl", "urgent", f"Your certificate expires in {days} days ({when}).", dom, details)
    if days < SSL_WARN_DAYS:
        return result("ssl", "warning", f"Your certificate expires in {days} days ({when}). Most renew automatically, so check it renews.", dom, details)
    return result("ssl", "good", f"Your secure connection is valid until {when}.", dom, details)


def https_redirect(d: dict) -> dict:
    dom, http, alt = d["apex"], d["http"], d["alt"]
    details = {"http_chain": _chain(http)}
    if d["alt_host"]:
        details["alternate_host"] = d["alt_host"]
        details["alternate_chain"] = _chain(alt)
    if not _ok_status(http):
        if _ok_status(d["https"]):
            return result("https_redirect", "good", "Your website only answers on the secure address.", dom, details)
        return result("https_redirect", "unknown", "We could not check this because the website did not load.", dom, details)
    final = http.final.url
    if not final.startswith("https://"):
        return result("https_redirect", "warning",
                      "Visitors who type your address without https stay on an unencrypted page.", dom, details)
    if d["alt_host"] and not _ok_status(alt):
        return result("https_redirect", "warning",
                      f"{d['alt_host']} does not work. Some visitors type it, so it should lead to your site.", dom, details)
    return result("https_redirect", "good", "Visitors are always sent to your secure address.", dom, details)


def tls_versions(d: dict) -> dict:
    dom, v = d["apex"], d["tls_versions"] or {}
    if not v or not any(v.values()):
        return result("tls_versions", "unknown", "We could not test the encryption versions.", dom, v)
    old = [name for key, name in (("tls1_0", "TLS 1.0"), ("tls1_1", "TLS 1.1")) if v.get(key)]
    if old:
        return result("tls_versions", "warning",
                      f"Your server still allows old encryption ({' and '.join(old)}). Ask your host to turn it off.", dom, v)
    if v.get("tls1_3"):
        return result("tls_versions", "good", "Your website uses modern encryption (TLS 1.2 and 1.3).", dom, v)
    return result("tls_versions", "good", "Your website uses modern encryption (TLS 1.2).", dom, v)


def domain_renewal(d: dict) -> dict:
    dom, r = d["apex"], d["rdap"] or {}
    details = dict(r)
    if not r.get("expires"):
        return result("domain_renewal", "unknown",
                      f"We could not look up the renewal date for {dom}. Check it with whoever you bought the domain from.",
                      dom, details)
    days = (dt.date.fromisoformat(r["expires"]) - dt.date.today()).days
    details["days_left"] = days
    when = _date_words(r["expires"])
    locked = any("transfer prohibited" in s.lower() for s in r.get("statuses", []))
    details["transfer_lock"] = locked
    if days < 0:
        return result("domain_renewal", "urgent", f"Your domain expired on {when}. Renew it right away.", dom, details)
    if days < DOMAIN_URGENT_DAYS:
        return result("domain_renewal", "urgent", f"Your domain expires in {days} days ({when}). Renew it now.", dom, details)
    if days < DOMAIN_WARN_DAYS:
        return result("domain_renewal", "warning", f"Your domain expires on {when}. Make sure auto-renew is on.", dom, details)
    if not locked:
        return result("domain_renewal", "warning",
                      f"Your domain renews on {when}, but its transfer lock is off. Turn it on so no one can move it.", dom, details)
    return result("domain_renewal", "good", f"Your domain is registered until {when} and locked.", dom, details)


def email(d: dict) -> dict:
    dom, x = d["apex"], d["dns"] or {}
    spf, dmarc = x.get("spf", []), x.get("dmarc", [])
    policy = ""
    if dmarc:
        m = re.search(r"\bp\s*=\s*(\w+)", dmarc[0], re.I)
        policy = m.group(1).lower() if m else ""
    details = {"spf": spf, "dmarc": dmarc, "dmarc_policy": policy, "mx": x.get("mx", [])}
    missing = [n for n, have in (("SPF", spf), ("DMARC", dmarc)) if not have]
    if missing:
        return result("email", "warning",
                      f"{' and '.join(missing)} {'is' if len(missing) == 1 else 'are'} missing, so scammers can more easily pretend to be you.",
                      dom, details)
    if len(spf) > 1:
        return result("email", "warning", "You have more than one SPF record, which breaks it. Combine them into one.", dom, details)
    if policy in ("", "none"):
        return result("email", "warning", "Email protection is set up but only watching, not blocking fake email yet.", dom, details)
    return result("email", "good", f"SPF and DMARC are set up, and fake email is {('blocked' if policy == 'reject' else 'sent to spam')}.",
                  dom, details)


HEADER_CHECKS = [
    ("strict-transport-security", "Forces secure connections (HSTS)"),
    ("x-content-type-options", "Stops file type tricks"),
    ("frame", "Stops other sites from framing yours"),
    ("referrer-policy", "Limits what other sites learn about your visitors"),
    ("content-security-policy", "Controls what code can run (CSP)"),
]


def security_headers(d: dict) -> dict:
    dom, page = d["apex"], d["page"]
    if not page:
        return result("security_headers", "unknown", "We could not check this because the website did not load securely.", dom)
    h = page["headers"]
    csp = h.get("content-security-policy", "")
    found = {}
    for key, label in HEADER_CHECKS:
        if key == "frame":
            val = h.get("x-frame-options", "") or ("frame-ancestors" in csp and "frame-ancestors (CSP)")
        else:
            val = h.get(key, "")
        found[label] = val or None
    on = sum(1 for v in found.values() if v)
    status = "good" if on >= 4 else "warning"
    return result("security_headers", status, f"{on} of {len(HEADER_CHECKS)} recommended protections are turned on.",
                  dom, {"headers": found})


RESOURCE_TAGS = {"img": "src", "script": "src", "iframe": "src", "source": "src", "audio": "src", "video": "src",
                 "embed": "src", "link": "href"}


def mixed_content(d: dict) -> dict:
    dom, page = d["apex"], d["page"]
    if not page:
        return result("mixed_content", "unknown", "We could not check this because the website did not load securely.", dom)
    tree = HTMLParser(page["body"].decode("utf-8", "replace"))
    insecure = []
    for tag, attr in RESOURCE_TAGS.items():
        for node in tree.css(tag):
            if tag == "link" and "stylesheet" not in (node.attributes.get("rel") or "").lower():
                continue
            url = (node.attributes.get(attr) or "").strip()
            if url.lower().startswith("http://"):
                insecure.append({"tag": tag, "url": url[:300]})
    if insecure:
        n = len(insecure)
        return result("mixed_content", "warning",
                      f"{n} image{'s' if n != 1 else ''}, script{'s' if n != 1 else ''} or file{'s' if n != 1 else ''} on your home page load without encryption.",
                      dom, {"insecure": insecure[:25], "count": n})
    return result("mixed_content", "good", "Everything on your home page loads securely.", dom)


def _detect_platform(page: dict) -> tuple[str, str]:
    text = page["body"].decode("utf-8", "replace")
    lower = text.lower()
    gen = ""
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', text, re.I) or \
        re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']generator["\']', text, re.I)
    if m:
        gen = m.group(1).strip()
    if "/wp-content/" in lower or "/wp-includes/" in lower or gen.lower().startswith("wordpress"):
        ver = re.search(r"wordpress\s+([\d.]+)", gen, re.I)
        return "WordPress", ver.group(1) if ver else ""
    for marker, name in HOSTED:
        if marker in lower or marker in str(page["headers"]).lower():
            return name, ""
    if "drupal" in gen.lower() or "/sites/default/files/" in lower:
        return "Drupal", ""
    if "joomla" in gen.lower():
        return "Joomla", ""
    return (gen.split()[0] if gen else ""), ""


def _older(have: str, latest: str) -> bool:
    """True if `have` is behind `latest` on the major.minor line (6.4 vs 6.5)."""
    def parts(v):
        return [int(x) for x in re.findall(r"\d+", v)[:2]] + [0, 0]
    return bool(have and latest) and parts(have)[:2] < parts(latest)[:2]


def platform(d: dict) -> dict:
    dom, page = d["apex"], d["page"]
    if not page:
        return result("platform", "unknown", "We could not check this because the website did not load securely.", dom)
    name, version = _detect_platform(page)
    h = page["headers"]
    host, static = detect_host(h, d.get("ip") or "", d.get("index_html_status") or 0)
    details = {"platform": name or "Not detected", "version": version or None, "hosting": host or "Not detected",
               "server": h.get("server") or None, "powered_by": h.get("x-powered-by") or None}
    php = re.search(r"php/(\d+)\.(\d+)", (h.get("x-powered-by") or "").lower())
    if name == "WordPress":
        wp = d["wordpress"] or {}
        details.update(latest_wordpress=wp.get("latest") or None, xmlrpc_open=wp.get("xmlrpc_open"),
                       login_page_status=wp.get("login_status") or None)
        problems = []
        if _older(version, wp.get("latest", "")):
            problems.append(f"WordPress {version} is out of date (latest is {wp['latest']})")
        if php and int(php.group(1)) < 8:
            problems.append(f"the server runs an old PHP version ({php.group(1)}.{php.group(2)})")
        if wp.get("xmlrpc_open"):
            problems.append("an old login feature (xmlrpc.php) that attackers use is open")
        if problems:
            return result("platform", "warning", "Built with WordPress, but " + "; ".join(problems) + ".", dom, details,
                          fix="wordpress")
        shown = f" {version}" if version else ""
        on = f" on {host}" if host else ""
        return result("platform", "good", f"Built with WordPress{shown}{on}. Keep it, its plugins and its theme updated.",
                      dom, details, fix="wordpress")
    if any(name == n for _, n in HOSTED):
        return result("platform", "good", f"Built with {name}, which keeps its software updated for you.", dom, details)
    if php and int(php.group(1)) < 8:
        return result("platform", "warning", f"Your server runs an old PHP version ({php.group(1)}.{php.group(2)}).", dom, details)
    if static:
        built = f"Built with {name} and hosted" if name else "Hosted"
        return result("platform", "good",
                      f"{built} on {host}, which runs and updates the servers for you. Keep the site's code and tools updated.",
                      dom, details)
    if name or host:
        parts = ([f"Built with {name}"] if name else []) + ([f"hosted on {host}"] if host else [])
        text = " and ".join(parts)
        return result("platform", "info", text[0].upper() + text[1:] + ".", dom, details)
    return result("platform", "info", "We could not tell which platform your website uses.", dom, details)


def protection(d: dict) -> dict:
    dom, page = d["apex"], d["page"]
    ns = (d["dns"] or {}).get("nameservers", [])
    headers = page["headers"] if page else (d["https"].final.headers if d["https"] else {})
    details = {"nameservers": ns, "network": d["asn"]}
    for key, name in CDNS:
        if key in headers or (name == "Cloudflare" and headers.get("server", "").lower() == "cloudflare"):
            details["service"] = name
            return result("protection", "good", f"Your website is protected by {name}.", dom, details)
    if page:
        hosted, _ = _detect_platform(page)
        if any(hosted == n for _, n in HOSTED):
            details["service"] = hosted
            return result("protection", "good", f"{hosted} protects your website for you.", dom, details)
    if any(n.endswith("ns.cloudflare.com") for n in ns):
        return result("protection", "warning",
                      "Your domain uses Cloudflare, but the website's protection (the orange cloud) is turned off.", dom, details)
    return result("protection", "warning",
                  "Your website is not behind a protection service. Cloudflare's free plan blocks attacks and speeds it up.",
                  dom, details)


def basics(d: dict) -> dict:
    dom, page = d["apex"], d["page"]
    if not page:
        return result("basics", "unknown", "We could not check this because the website did not load securely.", dom)
    tree = HTMLParser(page["body"].decode("utf-8", "replace"))
    title = (tree.css_first("title").text(strip=True) if tree.css_first("title") else "")[:200]
    desc_node = tree.css_first('meta[name="description"]')
    desc = (desc_node.attributes.get("content") or "").strip()[:300] if desc_node else ""
    viewport = bool(tree.css_first('meta[name="viewport"]'))
    privacy = any("privacy" in ((a.attributes.get("href") or "") + a.text(strip=True)).lower() for a in tree.css("a"))
    found_at = d.get("privacy_url") or ""
    details = {"page_title": title or None, "description": desc or None, "mobile_friendly_tag": viewport,
               "privacy_policy_link": privacy or bool(found_at)}
    if found_at and not privacy:
        details["privacy_policy_found_at"] = found_at
        privacy = True
    missing = []
    if not privacy:
        missing.append("a privacy policy link")
    if not viewport:
        missing.append("a mobile-friendly setting")
    if not title:
        missing.append("a page title")
    if not desc:
        missing.append("a search description")
    if not missing:
        return result("basics", "good", "Your home page has a title, a description, a privacy policy link and works on phones.", dom, details)
    status = "warning" if (not privacy or not viewport) else "info"
    fix = "privacy" if not privacy else "help"
    return result("basics", status, f"Your home page is missing {_join(missing)}.", dom, details, fix=fix)


def security_txt(d: dict) -> dict:
    dom, r = d["apex"], d["security_txt"]
    body = (r.body.decode("utf-8", "replace") if r and r.status == 200 else "")
    if "contact:" in body.lower():
        return result("security_txt", "good", "A security.txt file lists a contact.", dom, {"content": body[:2000]})
    return result("security_txt", "info", "No security.txt file found. Optional, but nice to have.", dom)


ALL = [site_up, ssl_check, https_redirect, tls_versions, domain_renewal, email, security_headers,
       mixed_content, platform, protection, basics, security_txt]


def run_all(d: dict) -> list[dict]:
    out = []
    for rule in ALL:
        try:
            out.append(rule(d))
        except Exception:  # one bad rule must not sink the whole report
            name = {"ssl_check": "ssl"}.get(rule.__name__, rule.__name__)
            if name in CHECKS:
                out.append(result(name, "unknown", "We could not complete this check.", d.get("apex", "")))
    return out


def _date_words(iso: str) -> str:
    try:
        day = dt.date.fromisoformat(iso[:10])
        return f"{day:%B} {day.day}, {day.year}"
    except ValueError:
        return iso


def _cert_reason(err: str, days: int) -> str:
    e = err.lower()
    if days < 0 or "expired" in e:
        return "it has expired."
    if "hostname" in e or "doesn't match" in e or "not valid for" in e:
        return "it was issued for a different address."
    if "self-signed" in e or "self signed" in e:
        return "it is self-signed instead of issued by a trusted authority."
    if "unable to get local issuer" in e:
        return "it is missing part of its certificate chain."
    return "it is not valid."


def _join(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]
