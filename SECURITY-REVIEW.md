# Security Review: Wazuh SOC Dashboard

**Scope:** `app.py`, `static/index.html`, `static/app.js`, `Dockerfile`, `docker-compose.yml`, `.env.example`, `requirements.txt`
**Type:** focused source review by one reviewer, with local reproduction against a mock Wazuh API and indexer (no live systems touched). This was not a multi-pass audit.
**Date:** 2026-11-29
**Result:** 15 issues found (1 high, 4 medium, 7 low, 3 informational). **All fixed and retested.** No known CVEs remain in the dependencies (`pip-audit`: clean).

## Summary

| # | Severity | Issue | Who can exploit it | Status |
|---|---|---|---|---|
| 1 | **High** | Dashboard login was optional and **off by default** | Anyone who can reach port 8080 | Fixed |
| 2 | Medium | Starlette CVE-2025-62727: crafted `Range` header causes quadratic CPU use (DoS) | Anyone, no login needed | Fixed |
| 3 | Medium | TLS certificate verification to Wazuh **off by default** | Attacker on the network path | Fixed |
| 4 | Medium | Defaults use Wazuh **admin** accounts (`admin`, `wazuh-wui`) | Anyone who compromises the dashboard host | Fixed (defaults, docs, in-app warning) |
| 5 | Medium | Unbounded in-memory cache: memory exhaustion | Logged-in user (anyone, if issue 1 applies) | Fixed |
| 6 | Low | No brute-force protection on the login | Anyone | Fixed |
| 7 | Low | `/api/docs` and `/openapi.json` reachable without login | Anyone | Fixed |
| 8 | Low | Raw Wazuh errors returned to the browser (internal hostnames, error text) | Logged-in user | Fixed |
| 9 | Low | CSS injection: CVE severity value placed raw in a `style` attribute | Whoever controls vulnerability feed data | Fixed |
| 10 | Low | No security headers (CSP, anti-framing, referrer leak) | Whoever can inject content into alerts (defence-in-depth) | Fixed |
| 11 | Low | Free-text search allowed wildcard and fuzzy queries over `full_log` (indexer load) | Logged-in user | Fixed |
| 12 | Low | Half-finished config silently switched to **fake demo data** | Misconfiguration that analysts may not notice | Fixed |
| 13 | Info | Username check could short-circuit (timing leak of a valid username) | Anyone | Fixed |
| 14 | Info | Container published on all interfaces, writable filesystem, full capabilities | Hardening | Fixed |
| 15 | Info | Secrets only via env vars (visible in `docker inspect`) | Host users with Docker access | Fixed (`*_FILE` support) |

Confirmed safe: **stored XSS through alert data.** Attackers control fields such as `full_log`, `data.srcuser` (the SSH login name) and agent names. Every value is HTML-escaped before rendering. Tested with an agent named `web<script>`, which rendered as text.

---

## Details

### 1. Dashboard login off by default (High)
- **Where:** `app.py` `auth()`. When `DASHBOARD_USER` was empty, every request was allowed. `docker-compose.yml` published `8080` on `0.0.0.0`.
- **Impact:** an unauthenticated person on the network could read every alert, full log line, source IP, agent inventory and unpatched CVE. That is a map of what to attack. The backend queries Wazuh with its own credentials on their behalf.
- **Reproduced:** started in live mode without `DASHBOARD_USER`, and `curl /api/agents` returned the agent list with no credentials.
- **Fix:** live mode now **refuses to start** without `DASHBOARD_USER` and `DASHBOARD_PASSWORD`. The password must be at least 12 characters. `ALLOW_NO_AUTH=true` is only for setups with a single sign-on (SSO) proxy in front, and the dashboard then shows a warning. Compose now binds to `127.0.0.1`.

### 2. Starlette Range-header DoS, CVE-2025-62727 (Medium)
- **Where:** `requirements.txt` pinned `fastapi==0.115.6`, which pulled in `starlette 0.41.3`. The app serves files through `FileResponse` and `StaticFiles`, which are the vulnerable code path, and they do not require login.
- **Impact:** repeated crafted requests can pin the CPU and make the dashboard unavailable. Wazuh itself is not affected.
- **Other Starlette CVEs at that version** (CVE-2025-54121, CVE-2026-48710, -48817, -48818, -54282, -54283) cover multipart and form parsing, `HTTPEndpoint`, Windows UNC paths and Host/path URL rebuilding. This app does not use those paths, but they were patched by the same upgrade.
- **Fix:** `fastapi==0.165.0`, `starlette==1.10.0`, `uvicorn==0.55.0`, `httpx==0.29.0`. `pip-audit` reports no known vulnerabilities. A 10,000-range probe now returns in 22 ms.

### 3. TLS verification disabled by default (Medium)
- **Where:** `WAZUH_VERIFY_TLS` defaulted to `false`.
- **Impact:** anyone who can intercept traffic between the dashboard and Wazuh (ARP spoofing, DNS, a compromised switch) can impersonate the API or indexer and collect the basic-auth password and API credentials sent to them. With issue 4, those are admin credentials for the whole SIEM.
- **Fix:** the default is now `true`. Compose mounts Wazuh's `root-ca.pem` and sets `WAZUH_VERIFY_TLS=/certs/root-ca.pem`. If verification is turned off, or a URL uses `http://`, it is logged at startup and shown as a **high** item in the dashboard's *Security posture* panel.

### 4. Over-privileged Wazuh accounts (Medium)
- **Where:** defaults `WAZUH_INDEXER_USER=admin` and `WAZUH_API_USER=wazuh-wui`.
- **Impact:** the dashboard only needs to read, but these accounts can delete indices, change rules, remove agents and manage users. Compromising the dashboard host would mean full control of the SIEM, including covering tracks by deleting alerts.
- **Fix:** `.env.example` now uses dedicated read-only users (`socdash`, `socdash_ro`). The README shows how to create the roles. The posture panel flags `admin`, `wazuh` and `wazuh-wui` as **medium**.

### 5. Unbounded cache: memory exhaustion (Medium)
- **Where:** `_cache` was a plain dict keyed by user input (`q`, `agent`, …) with no size limit and no eviction.
- **Impact:** a script sending unique search strings grows memory until the process is killed.
- **Reproduced:** 300 unique searches created 300 permanent entries.
- **Fix:** the cache is now limited to 256 entries with least-recently-used eviction, and free-text searches are never cached. `q` is limited to 200 characters and `agent` to 128 (HTTP 422 beyond that).

### 6. No brute-force protection (Low)
- **Reproduced:** 50 wrong passwords in a row were all answered with `401` and never throttled.
- **Fix:** 10 failures per IP in 5 minutes returns `429` for the rest of the window, and failures are logged. **Caveat:** behind a reverse proxy, set `FORWARDED_ALLOW_IPS` to the proxy's IP. Otherwise all users share one IP and an attacker could lock everyone out.

### 7. API docs exposed without login (Low)
- **Reproduced:** `/api/docs` and `/openapi.json` returned `200` without credentials.
- **Fix:** both are disabled by default and can be turned on with `ENABLE_API_DOCS=true`. `/healthz` no longer reveals the mode.

### 8. Error detail leakage (Low)
- **Reproduced:** the response included `Cannot reach Wazuh: ConnectError(...)`. HTTP errors also echoed up to 300 characters of the Wazuh response body.
- **Fix:** users now get a generic message ("Cannot reach Wazuh. See server log for details."), and full detail goes only to the server log.

### 9. CSS injection through `vulnerability.severity` (Low)
- **Where:** `style="background:var(--sev-${esc(severity)})"`. HTML escaping does not neutralise `;` or `)` inside CSS, so a value like `x);background:url(//host/` would make the browser send a request to an outside host.
- **Fix:** an allow-list (`critical|high|medium|low`) is applied before any value enters CSS. The new CSP also blocks outside image loads.

### 10. Missing security headers (Low)
- **Fix:** every response now carries:
  - `Content-Security-Policy` with `script-src 'self'` (inline script moved to `static/app.js`), `connect-src 'self'` and `frame-ancestors 'none'`
  - `X-Frame-Options: DENY`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`, so the internal dashboard URL is not sent to nvd.nist.gov or attack.mitre.org
  - `Cache-Control: no-store` on data, so SIEM data is not left in browser or proxy caches
  - `Strict-Transport-Security` when served over HTTPS

### 11. Expensive search queries (Low)
- **Fix:** `simple_query_string` is now limited to `AND|OR|NOT|PHRASE|PRECEDENCE|WHITESPACE|ESCAPE`. Prefix wildcards, fuzzy matching and slop are disabled, and length is capped at 200 characters.

### 12. Silent fallback to demo data (Low, integrity)
- **Where:** if only one of `WAZUH_API_URL` / `WAZUH_INDEXER_URL` was set, the app quietly served **generated data**.
- **Impact:** a typo in the config could show analysts a fake picture of the environment.
- **Fix:** startup fails with `Set BOTH WAZUH_API_URL and WAZUH_INDEXER_URL`. Demo mode now requires both to be unset or `DEMO_MODE=true`.

### 13–15. Hardening (Info)
- **13.** Both username and password are now always compared in constant time.
- **14.** Compose now sets `read_only`, `cap_drop: ALL`, `no-new-privileges`, memory and process limits, and binds to `127.0.0.1`. The image already runs as a non-root user.
- **15.** `WAZUH_API_PASSWORD_FILE`, `WAZUH_INDEXER_PASSWORD_FILE` and `DASHBOARD_PASSWORD_FILE` are supported for Docker and Kubernetes secrets. `.gitignore` now excludes `.env` and `certs/`.

---

## New: Security posture panel in the dashboard

`/api/status` now returns configuration checks, and the dashboard shows them at the top with **severity, issue, details and how to fix**. The same warnings are logged at startup. No secrets are included.

| Check | Severity shown |
|---|---|
| TLS verification disabled | high |
| Wazuh API or indexer over `http://` | high |
| Indexer `admin` account in use | medium |
| Wazuh API administrator account (`wazuh`, `wazuh-wui`) in use | medium |
| Dashboard login disabled (`ALLOW_NO_AUTH=true`) | medium |
| Demo mode | info |

## Retest results

| Test | Before | After |
|---|---|---|
| Live mode without login | data returned | refuses to start |
| Only one Wazuh URL set | fake demo data | refuses to start |
| 12-char minimum password | none | enforced |
| `/api/docs`, `/openapi.json` without login | 200 / 200 | 404 / 404 |
| Upstream error body | `ConnectError('All connection…')` | generic message |
| 15 wrong passwords | 15 × 401 | 10 × 401, then 429 |
| Search string over 200 characters | accepted | 422 |
| Security headers | none | CSP, XFO, nosniff, Referrer, no-store |
| `pip-audit` | 7 CVEs (starlette) | clean |
| UI under the new CSP | n/a | 0 console errors; charts and tables render |

## Remaining risks (accepted / out of scope)

| Risk | Recommendation |
|---|---|
| The app serves plain HTTP; basic auth needs TLS | Put nginx or Traefik with TLS in front (compose binds to localhost for this reason) |
| Basic auth has no MFA and no logout | For a team, put it behind SSO (oauth2-proxy, Authelia, Keycloak) with `ALLOW_NO_AUTH=true` |
| CSP allows `'unsafe-inline'` for **styles** (not scripts) | Low risk; can be removed by moving inline `style=` attributes into classes |
| Lockout counters are in memory, per process | Fine for one worker; use the proxy's rate limiting if you scale out |
| Wazuh's own security (API exposure, agent enrollment, indexer hardening) | Out of scope for this review |
