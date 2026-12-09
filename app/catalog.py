# SPDX-License-Identifier: AGPL-3.0-or-later
"""Plain-language titles, reasons and fix links for every check. Edit wording here, not in the check code.

Statuses: good, warning (needs attention), urgent, info (for your information), unknown (could not check).
"""
from app import config

NAV = "https://learn.goodhearttech.org/"
ART = {
    "ssl": NAV + "tech-guides/website-guides/fix-website-ssl-certificate-problems",
    "https": NAV + "tech-guides/website-guides/make-your-website-always-use-https",
    "settings": NAV + "tech-guides/website-guides/website-security-settings-explained",
    "renewal": NAV + "tech-guides/domain-and-dns/keep-your-domain-renewed-and-locked",
    "email": NAV + "tech-guides/domain-and-dns/email-sender-validation-using-dns-spf-dkim-and-dmarc",
    "wordpress": NAV + "tech-guides/website-guides/tips-for-managing-wordpress",
    "cloudflare": NAV + "tech-guides/domain-and-dns/transfer-an-existing-domain-name-to-cloudflare",
    "privacy": "https://policy.nonprofittools.org/",
}

STATUSES = ("good", "warning", "urgent", "info", "unknown")

# id: (title, icon, why it matters, fix link key or "help" or "domain_health", tech_only)
CHECKS = {
    "site_up": ("Website is online", "globe",
                "If your site is down or slow, donors, volunteers and clients cannot find you.", "help", False),
    "ssl": ("Secure connection (SSL certificate)", "lock",
            "Without a valid certificate, browsers show a scary warning and many visitors leave.", "ssl", False),
    "https_redirect": ("Always uses a secure address", "shield-halved",
                       "Visitors who type your address without https should still land on the secure version.", "https", False),
    "tls_versions": ("Modern encryption", "key",
                     "Old encryption versions have known weaknesses and are turned off by modern browsers.", "settings", False),
    "domain_renewal": ("Domain renewal", "calendar-check",
                       "If your domain expires, your website and email stop working, and someone else can buy it.", "renewal", False),
    "email": ("Email protection", "envelope",
              "These settings stop scammers from sending email that looks like it came from you, and help your email reach inboxes.",
              "domain_health", False),
    "security_headers": ("Website security settings", "sliders",
                         "These settings tell browsers to block common attacks on your visitors.", "settings", False),
    "mixed_content": ("Everything loads securely", "image",
                      "Images or scripts loaded without encryption can be blocked by browsers or tampered with.", "https", False),
    "platform": ("Website platform", "cubes",
                 "Out-of-date website software is the most common way nonprofit sites get hacked.", "help", False),
    "protection": ("Protection service", "cloud",
                   "A free service like Cloudflare blocks attacks and keeps your site fast and online.", "cloudflare", False),
    "basics": ("Website basics", "list-check",
               "A privacy policy, a page title and a mobile-friendly layout help visitors trust and find you.", "privacy", False),
    "security_txt": ("Security contact file (security.txt)", "address-card",
                     "Tells security researchers how to report a problem with your site.", "help", True),
}


def fix_link(key: str, domain: str) -> dict:
    if key == "domain_health":
        return {"label": "Check email deliverability and domain health",
                "url": config.CONFIG.domain_health_url + domain}
    if key == "help":
        return {"label": "Get free help from Good Heart Tech", "url": config.CONFIG.help_url}
    labels = {"privacy": "Create a free privacy policy", "wordpress": "Read our WordPress tips"}
    return {"label": labels.get(key, "How to fix this"), "url": ART[key]}


def result(check_id: str, status: str, summary: str, domain: str, details: dict | None = None,
           fix: str | None = None) -> dict:
    """Build one check result in the shape the API and UI share."""
    assert status in STATUSES, status
    title, icon, why, fix_key, tech_only = CHECKS[check_id]
    return {
        "id": check_id,
        "title": title,
        "icon": icon,
        "status": status,
        "summary": summary,
        "why": why,
        "fix": fix_link(fix or fix_key, domain) if status in ("warning", "urgent", "unknown") else None,
        "learn_more": fix_link(fix or fix_key, domain),
        "tech_only": tech_only,
        "details": details or {},
    }
