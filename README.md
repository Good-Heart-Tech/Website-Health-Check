# Website Health Check

A free, plain-language website health check for nonprofits, from [Good Heart Tech](https://goodhearttech.org/). Live at **https://webcheck.nonprofittools.org**.

Type a website address. In about 20 seconds it checks:

| Check | What it looks at |
|---|---|
| Website is online | Loads, answers without errors, response time |
| Security certificate | Trusted, not expired, days left |
| Always uses a secure address | http to https redirect, www and non-www both work |
| Modern encryption | TLS 1.0/1.1 turned off |
| Domain renewal | Expiry date and transfer lock (RDAP) |
| Email spoofing protection | SPF and DMARC policy (deeper checks link to the Domain Analyzer) |
| Security settings | HSTS, X-Content-Type-Options, framing, Referrer-Policy, CSP |
| Insecure content | http:// images, scripts and styles on the home page |
| Website platform | WordPress (version, xmlrpc), Wix, Squarespace and others, old PHP, and the hosting service (Cloudflare Pages, GitHub Pages, Netlify, Vercel, WP Engine and others) |
| Protection service | Cloudflare or another CDN/WAF in front |
| Website basics | Privacy policy link, mobile tag, title, description |
| security.txt | Technician view only |

Each problem links to a guide in the [Nonprofit Tech Navigator](https://learn.goodhearttech.org/). "Show technical details" reveals raw values for technicians, plus Copy for ticket and Download JSON.

## Part of a set

This tool checks your home page and domain setup. For a full checkup, pair it with the other two free checks:

- [Domain Analyzer](https://dnschecking.org/) (SPF, DKIM, DMARC and all public DNS records)
- [Broken Link Checker](https://links.nonprofittools.org/) (dead links on every page)

All three accept `?domain=example.org` and live together under **Website & Domain Health** in the [Nonprofit Web Tools](https://nonprofittools.org/) hub, which carries the domain from one to the next. Each tool's footer links to the other two with the current domain filled in.

## Link straight to a scan

Add `?domain=` to start a scan on load: `https://webcheck.nonprofittools.org/?domain=example.org`.
Through the Hub this is `https://nonprofittools.org/?tool=webcheck&domain=example.org`; the Hub passes
`domain` on to whichever tool it shows. The Domain Analyzer buttons pass the scanned domain along the same way.

## Run locally

```powershell
pip install -r requirements-dev.txt
$env:ENV="development"; python -m uvicorn app.main:app --port 8091
python -m pytest -q
```

Docker: `docker build -t whc . ; docker run -p 8080:8080 whc`. Settings are in [.env.example](.env.example). Nothing is stored; results are cached in memory for 10 minutes.

## API

`POST /api/v1/scans` with `{"domain": "example.org"}`. Automation sends `Authorization: Bearer <token>` (tokens in `API_TOKENS`). See [docs/API.md](docs/API.md) and [openapi/openapi.json](openapi/openapi.json).

## License

AGPL-3.0-or-later. Built on the [Good Heart Open Build Standard](https://github.com/Good-Heart-Tech/Good-Heart-Open-Build-Standard).
