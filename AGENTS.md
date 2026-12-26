# AGENTS.md

<!-- GHOBS:BEGIN v0.1.19 -->
## Good Heart Open Build Standard (GHOBS)

This repo follows GHOBS `ghobs/v1`. Full rules: https://github.com/Good-Heart-Tech/Good-Heart-Open-Build-Standard (rules/ folder, one short file per rule). A repo-specific note outside this block wins over this block, and a recorded exception in app.yml wins over a rule.

Start here:
- Read `app.yml` first. It names the platform, UI profile, docs mode, brand kit and organization.
- If `app.yml` has `unanswered` values, ask the onboarding questions (rules/DOC-002.md) one at a time, offer a default, and accept "skip". Ask again about a gap at most once.
- Run `python .ghobs/ghobs.py check` before you finish.

Always:
- API first for shared UI/API workflows and integrations or automation. Use FastAPI for Python or Hono or Express for TypeScript. If the app exposes a REST API, serve `/healthz`, `/api/openapi.json` (latest stable OpenAPI) and `/api/docs` (latest stable Swagger UI, self-hosted).
- Keep business rules shared. Require equivalent UI and API outcomes where both exist, and include MCP wherever a tool exposes the workflow. Keep the inventory, exceptions and focused tests current (API-003).
- MCP is optional. Prefer a scoped API token and an external gateway for the usual internal setup. Set `mcp: false` for gateway-only apps. Use FastMCP (Python) or the official MCP SDK (TypeScript) when the app hosts MCP (MCP-001).
- Keep the back end simple and the code easy for a future volunteer or AI to update. Minimal abstractions. Match the code around you.
- Follow the branding and guidelines of the organization the app is built for (`organization` in `app.yml`), never the builder's. `brand_kit` points to its branding: `default` (that organization's kit), an Open Brand Kit Standard repo (`owner/repo`) or a URL to resources they provided (UI-003).
- Least privilege everywhere (SEC-002). Request only the Microsoft Graph and other API permissions the code uses, narrowest first (delegated over application when a user is signed in, `Sites.Selected` over `Sites.ReadWrite.All`). List each with its reason in `docs/permissions.md` and remove unused ones. Scope API tokens, CI `permissions:`, database grants, containers and app roles the same way.
- Admin and internal pages, portals and API docs sit behind a Cloudflare Access application whose policy allows only the groups that need it, on every hostname that reaches the app. The app also validates the Access token. For organizations on Microsoft Entra ID, make it the only sign-in method and turn on instant authentication. Show the app in the App Launcher. Set `access` in `app.yml` (SEC-003).
- Prefer Cloudflare Tunnel for every self-hosted service, with no inbound ports open. Never publish container ports on every interface (SEC-004).
- Every form that can be reached without passing Access has a captcha, preferably Cloudflare Turnstile, verified on the server before anything else happens (SEC-005).
- Settings toggles: on means the setting is on. Never a toggle that disables something when enabled. Name booleans positively (`alerts_enabled`).
- Font Awesome icons are self-hosted, only the icons used. No CDN.
- Tables sort, filter, have a column chooser with defaults, and export CSV (visible or all columns). Statuses are pills with an icon and text. Notifications are stacking toasts. Use the shared colors in rules/UI-006.md.
- Errors: request ID on every request, problem details (RFC 9457) from the API, a friendly UI message with a copy-for-AI button, and a clear ERROR line with the request ID in the container log. Never leak secrets.
- Docker apps: persistent data lives under `/data`, and the data volume is mounted at `/data` by default.
- Placeholder values are fictional or satirical only. No real people or organizations.
- Never commit secrets, databases or client data.
- Work must be resumable across AI tools. Link one canonical tracker from `AGENTS.md`; update the same item by stable ID with state, owner, priority, acceptance and completion evidence (WORK-001). Use that item and its handoff, not private chats. Before pausing unfinished work, save it to an approved shared location and record the ref, progress, blockers, test results and next step (AI-002).
- Keep docs current in the same change as the code, in `docs/` or the docs repo named in `app.yml`.
- When you notice the same code or style in a second repo, say so and suggest consolidating. Do not extract it without asking.

For sites meant for public discovery, set optional `website: public` and follow WEB-001 through WEB-005. Public sites use a light theme only and publish no public API: data routes serve only the site's own pages. Ship a reviewed sitemap, robots.txt and llms.txt with only approved public discovery URLs. Keep private and intentionally unindexed routes out; check accessibility even for unindexed public-facing pages. Run the public website review checklist; a local check is not proof of indexing or accessibility.
<!-- GHOBS:END -->

## Repo notes (Website Health Check)

- Tracker: GitHub Issues at https://github.com/Good-Heart-Tech/Website-Health-Check/issues (WORK-001). Use one issue per piece of work.
- Live at https://webcheck.nonprofittools.org through the Cloudflare tunnel. The Sliplane service is private (no public port).
- Layout: `app/collect.py` gathers raw data (network), `app/rules.py` turns it into plain-language results (no network, all thresholds at the top), `app/catalog.py` holds titles, explanations and fix links. Change wording or links in `catalog.py`, thresholds in `rules.py`.
- Every outbound page fetch goes through `app/net/safe_fetch.py` (public IPs only, ports 80/443, each redirect re-checked). Never fetch a visitor-supplied URL any other way. Shared with Broken-Link-Checker; keep both copies in step.
- No API keys for third-party data on purpose. Only free, keyless sources (public DNS, IANA RDAP, Team Cymru, api.wordpress.org).
- API docs are served only to private-network or token callers, never anonymous public visitors (see docs/API.md).
- Export the spec after API changes: `python -c "import json;from app.main import app;open('openapi/openapi.json','w').write(json.dumps(app.openapi(),indent=2))"`
