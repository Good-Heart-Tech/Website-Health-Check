# AGENTS.md

<!-- GHOBS:BEGIN v0.2.0 -->
## Good Heart Open Build Standard (GHOBS)

A reference for best practices, not a gate. Nothing checks it, and nothing syncs it. The rules are one short page each: https://github.com/Good-Heart-Tech/Good-Heart-Open-Build-Standard (`llms.txt` lists them; private repo, usually also cloned next to this one). Before you build or change something a rule covers, read that rule. Follow it unless there is a good reason not to, and say so when you don't. This repo's own notes always win. If you can't open the standard, continue with the lines below.

Always:
- Never commit secrets, databases or client data (SEC-001).
- Ask for the least access that works: API permissions, tokens, roles and workflows (SEC-002).
- Admin and internal pages sit behind Cloudflare Access, on every hostname that reaches them (SEC-003).
- Public forms have a captcha that the server verifies (SEC-005).

Usually:
- Where one sign-in method is enough, use Cloudflare instant authentication with Entra. People already signed in to Microsoft skip the extra login screen, with the same policy and MFA (SEC-003).
- Keep the code simple, so a future volunteer or AI can update it (SIM-001). Build the API first when a UI and an API share work (API-001).
- Follow the brand of the organization the app is built for, named in `app.yml` if there is one (UI-003).
- Use made-up names in examples, and update the docs in the same change.
<!-- GHOBS:END -->

## Repo notes (Website Health Check)

- Tracker: GitHub Issues at https://github.com/Good-Heart-Tech/Website-Health-Check/issues (WORK-001). Use one issue per piece of work.
- Live at https://webcheck.nonprofittools.org through the Cloudflare tunnel. The Sliplane service is private (no public port).
- Layout: `app/collect.py` gathers raw data (network), `app/rules.py` turns it into plain-language results (no network, all thresholds at the top), `app/catalog.py` holds titles, explanations and fix links. Change wording or links in `catalog.py`, thresholds in `rules.py`.
- Every outbound page fetch goes through `app/net/safe_fetch.py` (public IPs only, ports 80/443, each redirect re-checked). Never fetch a visitor-supplied URL any other way. Shared with Broken-Link-Checker; keep both copies in step.
- No API keys for third-party data on purpose. Only free, keyless sources (public DNS, IANA RDAP, Team Cymru, api.wordpress.org).
- API docs are served only to private-network or token callers, never anonymous public visitors (see docs/API.md).
- Export the spec after API changes: `python -c "import json;from app.main import app;open('openapi/openapi.json','w').write(json.dumps(app.openapi(),indent=2))"`
