# Wazuh SOC dashboard for Grafana

`dashboards/wazuh-soc.json` is a Grafana dashboard (25 panels) that reads **Wazuh alerts straight from the Wazuh indexer**. It can also show agents, vulnerabilities and the security posture from this project's backend.

![Grafana dashboard preview](../docs/grafana-preview.png)
*Preview with demo data, rendered from the dashboard JSON layout (not a live Grafana screenshot).*

| Section | Panels | Data source |
|---|---|---|
| Overview | Total, critical, high, auth failures, file-integrity, rootcheck/malware | Wazuh indexer (OpenSearch plugin) |
| Timeline | Alerts over time, stacked by severity (low 0–6, medium 7–11, high 12–14, critical 15+) | Wazuh indexer |
| Threats | Top agents, MITRE tactics and techniques, rule groups, source IPs, source countries, top rules, targeted users | Wazuh indexer |
| Recent alerts | Last 200 alerts at level 7+, filterable, with the full log | Wazuh indexer |
| Agents, vulnerabilities & posture | Agent status, agent table, vulnerability severity, top CVEs (link to NVD), security posture checks | SOC dashboard backend (Infinity plugin), **optional** |

Filters at the top: **Agent** (multi-select) and **Min rule level**, plus Grafana's time picker. Refreshes every minute.

Requirements: Grafana **10.4+**, plugin `grafana-opensearch-datasource`, and plugin `yesoreyeram-infinity-datasource` for the optional section. Wazuh 4.x; the vulnerability panels need Wazuh 4.8+.

---

## Option 0: You already use the "Wazuh" plugin (armanfeyzi-wazuh-datasource)

Use **`dashboards/wazuh-soc-plugin.json`** (39 panels).

![Servers with issues section (preview, sample data)](../docs/grafana-plugin-issues-preview.png)
*Preview of the "Servers with issues" section with sample data (not a live Grafana screenshot).*
 It runs entirely on that data source, so no OpenSearch or Infinity setup is needed.

1. In Grafana go to *Dashboards → New → Import → Upload dashboard JSON file* and pick `grafana/dashboards/wazuh-soc-plugin.json`. Click **Import**.
2. At the top of the dashboard, the **Wazuh** selector picks your Wazuh data source (e.g. `armanfeyzi-wazuh-datasource`) automatically. **Agent** filters every panel.

| Section | Panels |
|---|---|
| Overview | Total, critical, high, medium alerts, auth failures, FIM events, open vulnerabilities, active agents |
| Timeline | Alerts over time stacked by severity |
| **Servers with issues** | One row per server: agent status, worst alert level, number of serious alerts (level 10+), **the issues detected**, last serious alert, critical/high CVEs, lowest SCA score. Click a server to filter the dashboard |
| **Issue details** | Per server and rule: what happened, level, how many times, first and last seen, category |
| **What to patch** | Critical and high vulnerabilities per server and package, with the installed version and CVE IDs |
| **Disconnected servers / Failing compliance** | Agents not reporting (no events collected), and SCA policies scoring under 70% |
| Threats | Top agents, alerts by rule level, rule group combinations, top rules |
| Recent alerts | Newest 200 alerts at level 7+ |
| Agents | By status, by OS, full inventory with coloured status |
| Vulnerabilities | Critical, high, medium, low counts, detections over time, top CVEs (link to NVD), most vulnerable agents |
| FIM & SCA | File changes over time, recent changes, SCA compliance score per agent and policy |

Limits of that plugin (v0.2.13):
- It has no server-side "top N". The Threats and Top CVEs panels therefore group the **newest 1000** alerts or findings in the time range, which is the plugin's maximum. Every other counter covers the full range.
- It doesn't return MITRE ATT&CK, source IP, user or full log fields. For those panels use `dashboards/wazuh-soc.json` (Option 1 or 2).
- Its only TLS option is "Skip TLS verify". With that on, the Wazuh passwords it sends can be intercepted on the network. Use read-only accounts (`deploy/create-readonly-users.sh`), not `admin` / `wazuh-wui`.

Rebuild after changes: `python3 grafana/build_plugin_dashboard.py`

---

## Option 1: Installer (Ubuntu, Grafana on the same server as the SOC dashboard)

```bash
cd ~/wazuh-soc-dashboard && git pull
```
```bash
sudo ./grafana/install-grafana.sh
```

| It does | Details |
|---|---|
| Installs Grafana OSS | From `apt.grafana.com`, **only if Grafana isn't installed**. A new install gets HTTPS on port **3000**, a random admin password and sign-up disabled. An existing Grafana's settings are left alone |
| Installs plugins | OpenSearch and Infinity |
| Creates data sources | **Wazuh indexer** and **Wazuh SOC backend**, using the read-only credentials from `/etc/wazuh-soc-dashboard/dashboard.env` and checking certificates with Wazuh's `root-ca.pem` |
| Adds the dashboard | Folder **Wazuh**, at `https://SERVER_IP:3000/d/wazuh-soc` |
| Tests | Grafana health, plus both data sources (on a new install) |

Options:
- `sudo GRAFANA_PORT=3300 ./grafana/install-grafana.sh` uses another port if 3000 is taken (new installs only).
- `sudo NO_BACKEND=1 ./grafana/install-grafana.sh` installs indexer panels only, without the Infinity plugin or the backend section.

If the SOC dashboard isn't installed on the Grafana server, the script asks for the indexer URL, user, password and CA file instead.

---

## Option 2: Import into an existing Grafana (any OS, or Docker)

### 1. Install the plugins
On a normal install:
```bash
sudo grafana cli plugins install grafana-opensearch-datasource
```
```bash
sudo grafana cli plugins install yesoreyeram-infinity-datasource
```
```bash
sudo systemctl restart grafana-server
```
For Grafana in Docker, set this environment variable on the container instead:
`GF_INSTALL_PLUGINS=grafana-opensearch-datasource,yesoreyeram-infinity-datasource`

### 2. Add the **OpenSearch** data source
*Connections → Data sources → Add → OpenSearch*

| Field | Value |
|---|---|
| URL | `https://WAZUH_INDEXER:9200` |
| Basic auth | On. User `socdash_ro` (from `deploy/create-readonly-users.sh`) or another read-only user |
| With CA Cert | On. Paste Wazuh's `root-ca.pem` (`/etc/wazuh-indexer/certs/root-ca.pem`) |
| Index name | `wazuh-alerts-*` |
| Time field name | `timestamp` |
| Version | Click **Get Version and Save** |
| Logs: message field / level field | `full_log` / `rule.level` |

### 3. Optional: add the **Infinity** data source (agents, vulnerabilities, posture)
*Add → Infinity*

| Field | Value |
|---|---|
| Authentication | Basic auth. User `soc` with the SOC dashboard password |
| Allowed hosts | The backend URL as seen **from Grafana**, e.g. `http://127.0.0.1:8080`, or `https://SOC_SERVER:8443` when Grafana runs elsewhere |

### 4. Import the dashboard
*Dashboards → New → Import → Upload dashboard JSON file* and pick `grafana/dashboards/wazuh-soc.json`.

At the top of the dashboard, choose the **Wazuh indexer** and **SOC backend** data sources. If the backend isn't at `http://127.0.0.1:8080`, go to *Dashboard settings → Variables → `soc_url`* and set the URL you used in "Allowed hosts". Then save.

No backend? Delete the last row ("Agents, vulnerabilities & posture").

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Panels: `Plugin not found` | Install the plugin (step 1) and restart Grafana |
| OpenSearch: `x509: certificate signed by unknown authority` | Add Wazuh's `root-ca.pem` as the CA certificate |
| OpenSearch: `x509: certificate is valid for …, not …` | The indexer URL host must match the certificate. Use the IP or name from Wazuh's `config.yml` |
| OpenSearch: `403` / `no permissions` | The user needs `read` plus `indices:admin/mappings/get` on `wazuh-alerts-*`. Re-run `deploy/create-readonly-users.sh` (updated role) |
| Panels show `No data` | Widen the time range. Check that alerts exist in *Explore* with the query `*` |
| "Source countries" empty | Normal without public source IPs (GeoIP only enriches public addresses) |
| Agents / CVEs panels: `URL not allowed` | Add the exact backend URL to the Infinity data source's **Allowed hosts** |
| Agents / CVEs panels: `401` | Wrong SOC dashboard user or password in the Infinity data source |
| Vulnerability panels empty | Wazuh older than 4.8, or the vulnerability detector is disabled |

## Rebuilding the JSON
The dashboard is generated by `build_dashboard.py`, so change panels there and run:
```bash
python3 grafana/build_dashboard.py
```
