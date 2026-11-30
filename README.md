# Wazuh SOC Dashboard

A lightweight, self-hosted security dashboard that plugs into an existing **Wazuh 4.x** deployment.
It reads from the **Wazuh server API** (agents, manager) and the **Wazuh indexer** (alerts, vulnerabilities).
It only reads data and never changes anything in Wazuh.

```
Browser ──HTTPS/Basic auth──▶ soc-dashboard (FastAPI :8080) ──JWT──▶ Wazuh API      :55000
                                                            └─basic─▶ Wazuh indexer  :9200
```

The browser never sees Wazuh credentials. The backend caches the JWT (~13 min) and caches query results (15 s by default).

![Dashboard](docs/dashboard.png)

## Features

| Panel | Source | Wazuh data |
|---|---|---|
| KPIs: total / critical / high alerts, auth failures | Indexer `wazuh-alerts-*` | `rule.level`, `rule.groups` |
| Alerts over time (stacked by severity) | Indexer | `date_histogram` on `timestamp` |
| MITRE ATT&CK tactics and techniques | Indexer | `rule.mitre.tactic/technique/id` |
| Top agents, rules, rule groups, source IPs | Indexer | `agent.name`, `rule.id`, `rule.groups`, `data.srcip` |
| Recent alerts + full-text search + full log | Indexer | `simple_query_string` |
| Agent status + inventory table | API `/agents`, `/agents/summary/status` | status, OS, version, keep-alive |
| Vulnerabilities by severity, top CVEs | Indexer `wazuh-states-vulnerabilities-*` | 4.8+ vulnerability detector |
| Manager version badge | API `/manager/info` | |

Filters: time range (1h / 24h / 7d / 30d), agent (click an agent bar or row to filter), minimum rule level, auto-refresh, light/dark theme.
Severity bands match the official Wazuh dashboard: low 0–6, medium 7–11, high 12–14, critical 15+.

## Install on Ubuntu

See **[INSTALL-UBUNTU.md](INSTALL-UBUNTU.md)**. In short: `sudo ./deploy/install.sh`, then optionally `sudo ./deploy/setup-path.sh` to serve it at `https://SERVER/wazuh`.

## Grafana

A Grafana version of the dashboard (alerts read straight from the Wazuh indexer, plus optional agents, CVEs and posture panels) is in **[grafana/](grafana/README.md)**:
`sudo ./grafana/install-grafana.sh`, or import `grafana/dashboards/wazuh-soc.json` into an existing Grafana.

## Quick start

### 1. Try it with demo data (no Wazuh needed)
```bash
pip install -r requirements.txt
uvicorn app:app --port 8080      # open http://localhost:8080
```

### 2. Connect it to Wazuh
```bash
cp .env.example .env              # fill in URLs + credentials
docker compose up -d --build      # open http://<host>:8080
```

| Variable | Default | Notes |
|---|---|---|
| `WAZUH_API_URL` | — | e.g. `https://wazuh.manager:55000` |
| `WAZUH_API_USER` / `_PASSWORD` | `wazuh-wui` (flagged) | Use a read-only API user (see below) |
| `WAZUH_INDEXER_URL` | — | e.g. `https://wazuh.indexer:9200` |
| `WAZUH_INDEXER_USER` / `_PASSWORD` | `admin` (flagged) | Use a read-only indexer user (see below) |
| `WAZUH_ALERTS_INDEX` | `wazuh-alerts-*` | |
| `WAZUH_VULN_INDEX` | `wazuh-states-vulnerabilities-*` | Wazuh 4.8+ |
| `WAZUH_INDEXER_VERIFY_TLS` | `true` | `true`, a path to `root-ca.pem` (recommended), or `false` |
| `WAZUH_API_VERIFY_TLS` | `true` | `true`, a CA/cert path, or `false` (flagged as high; low if the URL is localhost) |
| `DASHBOARD_USER` / `_PASSWORD` | required in live mode | HTTP basic auth, password at least 12 characters |
| `ALLOW_NO_AUTH` | `false` | Only with an SSO/auth reverse proxy in front |
| `ENABLE_API_DOCS` | `false` | Exposes `/api/docs` without login |
| `FORWARDED_ALLOW_IPS` | — | Reverse-proxy IP, so the login lockout sees real client IPs |
| `CACHE_TTL_SECONDS` | `15` | |
| `DEMO_MODE` | `false` | Demo mode is also used automatically when the URLs are missing |

If you deployed with **wazuh-docker** (single-node), uncomment the `networks` block in `docker-compose.yml`
so the container can reach `wazuh.manager` and `wazuh.indexer` by name.
To use TLS verification, mount `config/wazuh_indexer_ssl_certs/root-ca.pem` and set `WAZUH_VERIFY_TLS=/certs/root-ca.pem`.

## Least-privilege accounts (recommended)

**Indexer**: in the Wazuh dashboard, go to *Security → Roles* and create `soc_dashboard_ro` with:
- Cluster permissions: `cluster_composite_ops_ro`
- Index permissions on `wazuh-alerts-*` and `wazuh-states-vulnerabilities-*`: `read`

Map an internal user to that role.

**Server API**: create a user and assign it the built-in `readonly` role:
```bash
TOKEN=$(curl -sku wazuh-wui:PASS -X POST https://MANAGER:55000/security/user/authenticate?raw=true)
curl -sk -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -X POST https://MANAGER:55000/security/users -d '{"username":"socdash","password":"Str0ng-Passw0rd!"}'
# then: POST /security/users/{user_id}/roles?role_ids=<readonly role id>   (list role ids: GET /security/roles)
```

## API (Swagger UI at `/api/docs` when `ENABLE_API_DOCS=true`)

| Endpoint | Params |
|---|---|
| `GET /api/status` | — |
| `GET /api/overview` | `range`, `agent`, `min_level` |
| `GET /api/alerts` | `range`, `agent`, `min_level`, `q`, `size` (≤500) |
| `GET /api/agents` | — |
| `GET /api/vulnerabilities` | `agent` |
| `GET /healthz` | unauthenticated health check |

## Security

See **[SECURITY-REVIEW.md](SECURITY-REVIEW.md)** for the full review (15 findings, all fixed) and the remaining risks.

- In live mode the app **refuses to start without a dashboard login**, and it refuses to start if only one of the two Wazuh URLs is set.
- TLS verification is on by default. Mount Wazuh's `root-ca.pem` (see `docker-compose.yml`).
- The **Security posture** panel at the top of the dashboard lists configuration problems, with details and fixes.

  ![Security posture panel](docs/security-posture.png)
- Put it behind a TLS reverse proxy (compose binds to `127.0.0.1`) and set `FORWARDED_ALLOW_IPS` to the proxy's IP.
- Strict CSP (`script-src 'self'`), no external dependencies, and all alert data is HTML-escaped.
- Passwords can come from files via `*_PASSWORD_FILE` (Docker/K8s secrets).
