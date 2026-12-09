"""Offline tests for the plain-language rules. No network."""
import datetime as dt

import pytest

from app import rules
from app.net.safe_fetch import Followed, Resp, is_public_ip
from app.scan import BadInput, clean_domain

PAGE = b"""<html><head><title>Fictional Food Pantry</title><meta name="description" content="Food for all">
<meta name="viewport" content="width=device-width"><meta name="generator" content="WordPress 6.1.1"></head>
<body><img src="http://cdn.example.net/a.png"><script src="/wp-includes/x.js"></script>
<a href="/privacy-policy">Privacy</a></body></html>"""


def followed(url, status=200, headers=None, body=b"", error=None, ip="93.184.215.14", ms=200):
    r = Resp(url, status, headers or {}, body, error, ms, ip)
    return Followed(r, [(url, status)])


def data(**over):
    future = (dt.date.today() + dt.timedelta(days=400)).isoformat()
    https = followed("https://example.org/", headers={"server": "nginx"}, body=PAGE)
    d = {
        "host": "example.org", "apex": "example.org", "alt_host": "www.example.org",
        "https": https, "http": followed("https://example.org/"), "alt": followed("https://example.org/"),
        "security_txt": None, "ip": "93.184.215.14", "all_ips": ["93.184.215.14"],
        "page": {"url": "https://example.org/", "headers": {"server": "nginx"}, "body": PAGE, "ms": 200},
        "cert": {"connected": True, "trusted": True, "days_left": 80, "valid_to": future},
        "tls_versions": {"tls1_0": False, "tls1_1": False, "tls1_2": True, "tls1_3": True},
        "asn": {}, "rdap": {"expires": future, "statuses": ["client transfer prohibited"]},
        "dns": {"spf": ["v=spf1 -all"], "dmarc": ["v=DMARC1; p=reject"], "mx": [], "nameservers": []},
        "wordpress": {"latest": "6.7", "xmlrpc_open": False, "login_status": 200},
    }
    d.update(over)
    return d


def by_id(checks):
    return {c["id"]: c for c in checks}


def test_all_checks_return_valid_results():
    checks = rules.run_all(data())
    assert len(checks) == len(rules.ALL)
    for c in checks:
        assert c["status"] in ("good", "warning", "urgent", "info", "unknown")
        assert c["summary"] and c["title"] and c["learn_more"]["url"].startswith("https://")


def test_site_down_is_urgent():
    down = followed("https://example.org/", status=0, error="timeout")
    c = rules.site_up(data(https=down, http=down))
    assert c["status"] == "urgent" and "too long" in c["summary"]
    assert c["fix"]["url"]


@pytest.mark.parametrize("days,expected", [(-1, "urgent"), (3, "urgent"), (15, "warning"), (90, "good")])
def test_ssl_expiry_thresholds(days, expected):
    end = (dt.date.today() + dt.timedelta(days=days)).isoformat()
    c = rules.ssl_check(data(cert={"connected": True, "trusted": days >= 0, "days_left": days, "valid_to": end,
                                   "error": "certificate has expired" if days < 0 else ""}))
    assert c["status"] == expected


def test_untrusted_certificate_explains_why():
    c = rules.ssl_check(data(cert={"connected": True, "trusted": False, "days_left": 50, "valid_to": "2030-01-01",
                                   "error": "Hostname mismatch, certificate is not valid for 'example.org'."}))
    assert c["status"] == "urgent" and "different address" in c["summary"]


@pytest.mark.parametrize("days,locked,expected", [(-2, True, "urgent"), (10, True, "urgent"), (30, True, "warning"),
                                                   (300, False, "warning"), (300, True, "good")])
def test_domain_renewal(days, locked, expected):
    exp = (dt.date.today() + dt.timedelta(days=days)).isoformat()
    statuses = ["client transfer prohibited"] if locked else ["active"]
    assert rules.domain_renewal(data(rdap={"expires": exp, "statuses": statuses}))["status"] == expected


def test_domain_renewal_unknown_without_rdap():
    assert rules.domain_renewal(data(rdap={}))["status"] == "unknown"


@pytest.mark.parametrize("spf,dmarc,expected", [
    ([], [], "warning"), (["v=spf1 -all"], ["v=DMARC1; p=none"], "warning"),
    (["v=spf1 a -all", "v=spf1 mx -all"], ["v=DMARC1; p=reject"], "warning"),
    (["v=spf1 -all"], ["v=DMARC1; p=quarantine"], "good")])
def test_email(spf, dmarc, expected):
    c = rules.email(data(dns={"spf": spf, "dmarc": dmarc, "mx": [], "nameservers": []}))
    assert c["status"] == expected
    if expected != "good":
        assert c["fix"]["url"] == "https://nonprofittools.org/?tool=dns"


def test_http_not_redirected_is_warning():
    c = rules.https_redirect(data(http=followed("http://example.org/")))
    assert c["status"] == "warning"


def test_mixed_content_found():
    c = rules.mixed_content(data())
    assert c["status"] == "warning" and c["details"]["count"] == 1


def test_wordpress_out_of_date():
    c = rules.platform(data())
    assert c["status"] == "warning" and "6.1.1" in c["summary"] and "tips-for-managing-wordpress" in c["fix"]["url"]


def test_old_tls_is_warning():
    c = rules.tls_versions(data(tls_versions={"tls1_0": True, "tls1_1": False, "tls1_2": True, "tls1_3": True}))
    assert c["status"] == "warning" and "TLS 1.0" in c["summary"]


def test_cloudflare_detected():
    page = {"url": "https://example.org/", "headers": {"cf-ray": "x", "server": "cloudflare"}, "body": b"<html></html>", "ms": 1}
    assert rules.protection(data(page=page))["status"] == "good"


def test_basics_good_with_privacy_link():
    assert rules.basics(data())["status"] == "good"


def test_one_failing_rule_does_not_sink_report(monkeypatch):
    def boom(_d):
        raise RuntimeError("bad")
    boom.__name__ = "site_up"
    monkeypatch.setattr(rules, "ALL", [boom, rules.ssl_check])
    out = rules.run_all(data())
    assert out[0]["status"] == "unknown" and out[1]["status"] == "good"


@pytest.mark.parametrize("raw,host", [("Example.org", "example.org"), ("https://www.example.org/about", "www.example.org"),
                                      ("example.org.", "example.org")])
def test_clean_domain(raw, host):
    assert clean_domain(raw) == host


@pytest.mark.parametrize("raw", ["", "localhost", "10.0.0.1", "not a site", "http://192.168.1.1/", "webcheck.nonprofittools.org"])
def test_clean_domain_rejects(raw):
    with pytest.raises(BadInput):
        clean_domain(raw)


@pytest.mark.parametrize("ip,public", [("10.0.0.5", False), ("127.0.0.1", False), ("169.254.169.254", False),
                                       ("100.64.1.1", False), ("::1", False), ("::ffff:192.168.1.1", False),
                                       ("1.1.1.1", True)])
def test_private_addresses_are_refused(ip, public):
    assert is_public_ip(ip) is public


def test_privacy_page_found_by_address_counts():
    body = PAGE.replace(b'<a href="/privacy-policy">Privacy</a>', b"")
    page = {"url": "https://example.org/", "headers": {}, "body": body, "ms": 1}
    assert rules.basics(data(page=page))["status"] == "warning"
    c = rules.basics(data(page=page, privacy_url="https://example.org/privacy-policy"))
    assert c["status"] == "good" and c["details"]["privacy_policy_found_at"].endswith("/privacy-policy")


@pytest.mark.parametrize("headers,ip,host", [
    ({"server": "cloudflare", "access-control-allow-origin": "*", "cache-control": "public, max-age=0, must-revalidate"},
     "", "Cloudflare Pages"),
    ({"server": "GitHub.com"}, "", "GitHub Pages"),
    ({"server": "nginx"}, "185.199.110.153", "GitHub Pages"),
    ({"server": "Netlify"}, "", "Netlify"),
    ({"server": "cloudflare", "cache-control": "no-cache"}, "", ""),
])
def test_detect_host(headers, ip, host):
    assert rules.detect_host(headers, ip, 308)[0] == host


def test_cloudflare_pages_needs_the_index_redirect():
    h = {"server": "cloudflare", "access-control-allow-origin": "*", "cache-control": "public, max-age=0, must-revalidate"}
    assert rules.detect_host(h, "", 200)[0] == ""          # plain site behind the Cloudflare proxy
    assert rules.detect_host(h, "", 307)[0] == "Cloudflare Workers"


def test_static_host_is_good():
    page = {"url": "https://example.org/", "headers": {"server": "GitHub.com"}, "body": b"<html></html>", "ms": 1}
    c = rules.platform(data(page=page))
    assert c["status"] == "good" and "GitHub Pages" in c["summary"] and c["details"]["hosting"] == "GitHub Pages"
