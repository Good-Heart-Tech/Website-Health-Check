# API

Base path `/api/v1`. Spec: `openapi/openapi.json` (OpenAPI 3.2). Swagger UI at `/api/docs`.

## Who can call it

| Caller | How | Limits |
|---|---|---|
| The public web page | Comes through Cloudflare (has `CF-Connecting-IP`), sends a Turnstile token | `RATE_LIMIT_PER_HOUR` scans per IP |
| Automation (SPS, scripts) | Sliplane private network, `Authorization: Bearer <token>` from `API_TOKENS` | None. `fresh: true` skips the cache |
| Anything else on the private network | Refused with 401 in production | |

`/api/openapi.json` and `/api/docs` return 404 to anonymous public visitors, following the GHT public API policy. They work on the private network or with a token.

Errors are RFC 9457 problem details (`application/problem+json`) with `request_id`. Every response has `X-Request-ID`.

## Inventory (GHOBS API-003)

| Workflow | UI | API | Notes |
|---|---|---|---|
| Scan a website | Check my website button, `?domain=` link | `POST /api/v1/scans` | Same `run_scan()` for both |
| List the checks | Result cards | `GET /api/v1/checks` | |
| Page settings | Loaded on page start | `GET /api/v1/config` | Turnstile site key, links |
| Copy for ticket, print, download JSON | Toolbar | Use the scan JSON | Formatting only, no extra data |
| Health | | `GET /healthz` | |

MCP: none (`mcp: false`). Automation uses the API through the GHT MCP gateway if needed.

## Example

```powershell
$body = '{"domain":"example.org"}'
Invoke-RestMethod -Method Post -Uri http://website-health-check.internal:8080/api/v1/scans -Headers @{Authorization="Bearer $env:WHC_TOKEN"} -ContentType application/json -Body $body
```
