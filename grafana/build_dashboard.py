#!/usr/bin/env python3
"""Generate grafana/dashboards/wazuh-soc.json.

Data sources (chosen with dashboard variables, so the same JSON works for provisioning and UI import):
  * $ds   - grafana-opensearch-datasource on the Wazuh indexer, index wazuh-alerts-*, time field "timestamp"
  * $api  - yesoreyeram-infinity-datasource, reading this project's backend (/api/agents, /api/vulnerabilities,
            /api/status). Optional: delete the "Agents, vulnerabilities & posture" row if you don't run the backend.

Run:  python3 grafana/build_dashboard.py
"""
import json
import os

OS = {"type": "grafana-opensearch-datasource", "uid": "${ds}"}
INF = {"type": "yesoreyeram-infinity-datasource", "uid": "${api}"}
SEV = [  # name, lucene, color  (Wazuh rule-level bands)
    ("Critical (15+)", "rule.level:>=15", "#dc3c3d"),
    ("High (12-14)", "rule.level:[12 TO 14]", "#f18a59"),
    ("Medium (7-11)", "rule.level:[7 TO 11]", "#fbb315"),
    ("Low (0-6)", "rule.level:[0 TO 6]", "#6aabf1"),
]
BLUE = "#257de0"
FILTER = "agent.name:${agent:lucene} AND rule.level:>=${min_level}"

panels: list[dict] = []
_id = 0
_y = 0


def nid() -> int:
    global _id
    _id += 1
    return _id


def q(ref: str, lucene: str = "", alias: str = "", buckets=None, metrics=None) -> dict:
    full = f"({FILTER})" + (f" AND ({lucene})" if lucene else "")
    return {
        "refId": ref, "datasource": OS, "queryType": "lucene", "luceneQueryType": "Metric",
        "query": full, "alias": alias, "timeField": "timestamp",
        "metrics": metrics or [{"id": "1", "type": "count"}],
        "bucketAggs": buckets if buckets is not None else
        [{"id": "2", "type": "date_histogram", "field": "timestamp", "settings": {"interval": "auto", "min_doc_count": "0"}}],
    }


def terms(field: str, size: int = 10) -> list:
    return [{"id": "2", "type": "terms", "field": field,
             "settings": {"order": "desc", "orderBy": "_count", "size": str(size), "min_doc_count": "1"}}]


def inf(ref: str, path: str, root: str, columns: list[tuple[str, str, str]]) -> dict:
    return {"refId": ref, "datasource": INF, "type": "json", "source": "url", "format": "table",
            "parser": "backend", "url": "${soc_url}" + path, "url_options": {"method": "GET"},
            "root_selector": root,
            "columns": [{"selector": s, "text": t, "type": ty} for s, t, ty in columns]}


def row(title: str):
    global _y
    panels.append({"type": "row", "title": title, "id": nid(), "collapsed": False,
                   "gridPos": {"h": 1, "w": 24, "x": 0, "y": _y}, "panels": []})
    _y += 1


def place(p: dict, x: int, w: int, h: int, y: int | None = None) -> dict:
    p["id"] = nid()
    p["gridPos"] = {"h": h, "w": w, "x": x, "y": _y if y is None else y}
    panels.append(p)
    return p


def stat(title, targets, color, desc="", unit="short", calc="sum", text_mode="value", graph=True):
    return {"type": "stat", "title": title, "description": desc, "targets": targets,
            "options": {"reduceOptions": {"calcs": [calc], "fields": "", "values": False},
                        "colorMode": "value", "graphMode": "area" if graph else "none",
                        "textMode": text_mode, "justifyMode": "auto", "orientation": "auto"},
            "fieldConfig": {"defaults": {"unit": unit, "decimals": 0,
                                         "color": {"mode": "fixed", "fixedColor": color}}, "overrides": []}}


def bars(title, target, desc="", color=BLUE, unit="short"):
    return {"type": "bargauge", "title": title, "description": desc, "targets": [target],
            "options": {"orientation": "horizontal", "displayMode": "basic", "showUnfilled": True,
                        "valueMode": "text", "namePlacement": "left", "sizing": "auto", "minVizHeight": 16,
                        "reduceOptions": {"calcs": [], "fields": "/^Count$/", "values": True}},
            "fieldConfig": {"defaults": {"unit": unit, "min": 0,
                                         "color": {"mode": "fixed", "fixedColor": color}}, "overrides": []}}


def table(title, targets, desc="", transformations=None, overrides=None, sort=None):
    return {"type": "table", "title": title, "description": desc, "targets": targets,
            "transformations": transformations or [],
            "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False},
                        "sortBy": sort or []},
            "fieldConfig": {"defaults": {"custom": {"align": "auto", "filterable": True,
                                                    "cellOptions": {"type": "auto"}}},
                            "overrides": overrides or []}}


def color_text(field: str, mapping: dict[str, str]) -> dict:
    """Value-mapped colored text for a categorical column (always with the text label)."""
    return {"matcher": {"id": "byName", "options": field}, "properties": [
        {"id": "custom.cellOptions", "value": {"type": "color-text"}},
        {"id": "mappings", "value": [{"type": "value", "options": {
            k: {"color": c, "index": i} for i, (k, c) in enumerate(mapping.items())}}]}]}


level_override = {"matcher": {"id": "byName", "options": "rule.level"}, "properties": [
    {"id": "displayName", "value": "Level"},
    {"id": "custom.cellOptions", "value": {"type": "color-text"}},
    {"id": "thresholds", "value": {"mode": "absolute", "steps": [
        {"color": "#6aabf1", "value": None}, {"color": "#fbb315", "value": 7},
        {"color": "#f18a59", "value": 12}, {"color": "#dc3c3d", "value": 15}]}},
    {"id": "color", "value": {"mode": "thresholds"}}]}

# ===================================================================== row 1: KPIs
row("Overview")
y = _y
place(stat("Total alerts", [q("A")], "text", "All alerts matching the filters in the selected time range"), 0, 4, 4)
place(stat("Critical (level 15+)", [q("A", "rule.level:>=15")], "#dc3c3d"), 4, 4, 4)
place(stat("High (level 12-14)", [q("A", "rule.level:[12 TO 14]")], "#f18a59"), 8, 4, 4)
place(stat("Authentication failures", [q("A", "rule.groups:(authentication_failed OR authentication_failures)")],
           "text", "Alerts in the authentication_failed / authentication_failures rule groups"), 12, 4, 4)
place(stat("File integrity changes", [q("A", "rule.groups:syscheck")], "text", "FIM (syscheck) alerts"), 16, 4, 4)
place(stat("Rootcheck / malware", [q("A", "rule.groups:(rootcheck OR virustotal OR yara)")], "text",
           "Rootcheck, VirusTotal and YARA alerts"), 20, 4, 4)
_y += 4

# ===================================================================== row 2: timeline
ts = place({
    "type": "timeseries", "title": "Alerts over time by severity",
    "description": "Wazuh rule-level bands: low 0-6, medium 7-11, high 12-14, critical 15+",
    "targets": [q(chr(65 + i), lq, name) for i, (name, lq, _) in enumerate(SEV)],
    "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                "tooltip": {"mode": "multi", "sort": "desc"}},
    "fieldConfig": {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 90, "lineWidth": 0,
                                            "stacking": {"mode": "normal", "group": "A"},
                                            "barAlignment": 0, "axisSoftMin": 0},
                                 "unit": "short", "decimals": 0},
                    "overrides": [{"matcher": {"id": "byName", "options": n},
                                   "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
                                  for n, _, c in SEV]},
}, 0, 24, 8)
_y += 8

# ===================================================================== row 3: who / what
row("Threats")
place(bars("Top agents", q("A", buckets=terms("agent.name")), "Agents raising the most alerts"), 0, 8, 9)
place(bars("MITRE ATT&CK tactics", q("A", buckets=terms("rule.mitre.tactic"))), 8, 8, 9)
place(bars("MITRE ATT&CK techniques", q("A", buckets=terms("rule.mitre.technique"))), 16, 8, 9)
_y += 9
place(bars("Rule groups", q("A", buckets=terms("rule.groups"))), 0, 8, 9)
place(bars("Top source IPs", q("A", buckets=terms("data.srcip")), "data.srcip of alerts"), 8, 8, 9)
place(bars("Source countries", q("A", buckets=terms("GeoLocation.country_name")),
           "Needs GeoIP enrichment (public source IPs only)"), 16, 8, 9)
_y += 9
place(table("Top rules", [q("A", buckets=[
    {"id": "2", "type": "terms", "field": "rule.id",
     "settings": {"order": "desc", "orderBy": "_count", "size": "15", "min_doc_count": "1"}},
    {"id": "3", "type": "terms", "field": "rule.description",
     "settings": {"order": "desc", "orderBy": "_count", "size": "1", "min_doc_count": "1"}}],
    metrics=[{"id": "1", "type": "count"}, {"id": "4", "type": "max", "field": "rule.level"}])],
    transformations=[{"id": "organize", "options": {"renameByName": {
        "rule.id": "Rule", "rule.description": "Description", "Max rule.level": "Level", "Count": "Alerts"}}}],
    overrides=[{"matcher": {"id": "byName", "options": "Level"}, "properties": level_override["properties"][1:]},
               {"matcher": {"id": "byName", "options": "Alerts"},
                "properties": [{"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "basic"}},
                               {"id": "color", "value": {"mode": "fixed", "fixedColor": BLUE}}]}],
    sort=[{"displayName": "Alerts", "desc": True}]), 0, 12, 10)
place(table("Targeted users", [q("A", buckets=terms("data.dstuser", 15))],
            "data.dstuser: accounts targeted by alerts (e.g. failed logins)",
            transformations=[{"id": "organize", "options": {"renameByName": {"data.dstuser": "User", "Count": "Alerts"}}}],
            sort=[{"displayName": "Alerts", "desc": True}]), 12, 12, 10)
_y += 10

# ===================================================================== row 4: recent alerts
row("Recent alerts")
cols = ["timestamp", "rule.level", "rule.id", "rule.description", "agent.name", "data.srcip", "data.dstuser",
        "rule.mitre.id", "rule.groups", "full_log"]
place(table("Recent alerts (level >= 7)", [{
    "refId": "A", "datasource": OS, "queryType": "lucene", "luceneQueryType": "RawData",
    "query": f"({FILTER}) AND rule.level:>=7", "timeField": "timestamp",
    "metrics": [{"id": "1", "type": "raw_data", "settings": {"size": "200", "order": "desc"}}], "bucketAggs": []}],
    "Latest 200 alerts at level 7 or above. Click a column header to sort, use the funnel to filter.",
    transformations=[
        {"id": "filterFieldsByName", "options": {"include": {"names": cols}}},
        {"id": "organize", "options": {"indexByName": {c: i for i, c in enumerate(cols)}, "renameByName": {
            "timestamp": "Time", "rule.id": "Rule", "rule.description": "Description", "agent.name": "Agent",
            "data.srcip": "Source IP", "data.dstuser": "User", "rule.mitre.id": "MITRE",
            "rule.groups": "Groups", "full_log": "Full log"}}}],
    overrides=[level_override,
               {"matcher": {"id": "byName", "options": "Full log"},
                "properties": [{"id": "custom.width", "value": 400}, {"id": "custom.inspect", "value": True}]},
               {"matcher": {"id": "byName", "options": "Time"}, "properties": [{"id": "custom.width", "value": 170}]}],
    sort=[{"displayName": "Time", "desc": True}]), 0, 24, 12)
_y += 12

# ===================================================================== row 5: agents / vulns / posture (backend)
row("Agents, vulnerabilities & posture (via the SOC dashboard backend)")
summary_cols = [("active", "Active", "number"), ("disconnected", "Disconnected", "number"),
                ("never_connected", "Never connected", "number"), ("total", "Total", "number")]
ag = place(stat("Agents", [inf("A", "/api/agents", "summary", summary_cols)], "text",
                "Agent connection status from the Wazuh API", calc="lastNotNull", text_mode="value_and_name",
                graph=False), 0, 8, 5)
ag["options"]["reduceOptions"]["fields"] = ""
ag["fieldConfig"]["overrides"] = [
    {"matcher": {"id": "byName", "options": n}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
    for n, c in (("Active", "#0aac23"), ("Disconnected", "#dc3c3d"), ("Never connected", "#9c9c9c"), ("Total", "text"))]
vs = place(stat("Vulnerabilities by severity", [inf("A", "/api/vulnerabilities", "severity", [
    ("critical", "Critical", "number"), ("high", "High", "number"),
    ("medium", "Medium", "number"), ("low", "Low", "number")])], "text",
    "Vulnerability detector findings (Wazuh 4.8+)", calc="lastNotNull", text_mode="value_and_name", graph=False),
    8, 8, 5)
vs["fieldConfig"]["overrides"] = [
    {"matcher": {"id": "byName", "options": n}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
    for n, c in (("Critical", "#dc3c3d"), ("High", "#f18a59"), ("Medium", "#fbb315"), ("Low", "#6aabf1"))]
place(table("Security posture of the integration", [inf("A", "/api/status", "posture", [
    ("level", "Severity", "string"), ("title", "Issue", "string"),
    ("detail", "Details", "string"), ("fix", "How to fix", "string")])],
    "Configuration checks reported by the SOC dashboard backend",
    overrides=[color_text("Severity", {"high": "#dc3c3d", "medium": "#f18a59", "low": "#fbb315", "info": "#6aabf1"})]),
    16, 8, 5)
_y += 5
place(table("Agents", [inf("A", "/api/agents", "agents", [
    ("id", "ID", "string"), ("name", "Name", "string"), ("ip", "IP", "string"), ("status", "Status", "string"),
    ("os", "OS", "string"), ("version", "Version", "string"), ("last_keepalive", "Last keep-alive", "timestamp")])],
    overrides=[color_text("Status", {"active": "#0aac23", "disconnected": "#dc3c3d",
                                     "never_connected": "#9c9c9c", "pending": "#fbb315"})]), 0, 12, 10)
place(table("Top CVEs", [inf("A", "/api/vulnerabilities", "top_cves", [
    ("id", "CVE", "string"), ("severity", "Severity", "string"), ("package", "Package", "string"),
    ("score", "CVSS", "number"), ("count", "Agents", "number")])],
    overrides=[color_text("Severity", {"Critical": "#dc3c3d", "High": "#f18a59", "Medium": "#fbb315", "Low": "#6aabf1"}),
               {"matcher": {"id": "byName", "options": "CVE"}, "properties": [{"id": "links", "value": [
                   {"title": "Open in NVD", "url": "https://nvd.nist.gov/vuln/detail/${__value.raw}", "targetBlank": True}]}]}],
    sort=[{"displayName": "CVSS", "desc": True}]), 12, 12, 10)
_y += 10

# ===================================================================== dashboard
dashboard = {
    "__requires": [
        {"type": "grafana", "id": "grafana", "name": "Grafana", "version": "10.4.0"},
        {"type": "datasource", "id": "grafana-opensearch-datasource", "name": "OpenSearch", "version": "2.0.0"},
        {"type": "datasource", "id": "yesoreyeram-infinity-datasource", "name": "Infinity", "version": "2.0.0"},
    ],
    "uid": "wazuh-soc", "title": "Wazuh SOC Overview", "tags": ["wazuh", "security", "siem"],
    "description": "Wazuh alerts, MITRE ATT&CK, agents and vulnerabilities",
    "timezone": "browser", "editable": True, "graphTooltip": 1, "refresh": "1m",
    "schemaVersion": 39, "version": 1, "fiscalYearStartMonth": 0, "liveNow": False,
    "time": {"from": "now-24h", "to": "now"},
    "timepicker": {"refresh_intervals": ["30s", "1m", "5m", "15m", "1h"]},
    "links": [{"title": "Wazuh SOC Dashboard", "type": "link", "icon": "external link", "url": "/wazuh/",
               "targetBlank": True, "tooltip": "Open the standalone SOC dashboard"}],
    "annotations": {"list": [{
        "builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"}, "enable": True, "hide": True,
        "iconColor": "rgba(0, 211, 255, 1)", "name": "Annotations & Alerts", "type": "dashboard"}]},
    "templating": {"list": [
        {"name": "ds", "label": "Wazuh indexer", "type": "datasource", "query": "grafana-opensearch-datasource",
         "regex": "", "hide": 0, "current": {}, "refresh": 1},
        {"name": "api", "label": "SOC backend", "type": "datasource", "query": "yesoreyeram-infinity-datasource",
         "regex": "", "hide": 0, "current": {}, "refresh": 1},
        {"name": "soc_url", "label": "SOC backend URL", "type": "constant", "query": "http://127.0.0.1:8080",
         "hide": 2, "current": {"text": "http://127.0.0.1:8080", "value": "http://127.0.0.1:8080"}},
        {"name": "agent", "label": "Agent", "type": "query", "datasource": OS,
         "query": '{"find": "terms", "field": "agent.name", "size": 500}',
         "definition": '{"find": "terms", "field": "agent.name", "size": 500}',
         "includeAll": True, "multi": True, "allValue": "*", "refresh": 2, "sort": 1, "hide": 0,
         "current": {"text": "All", "value": "$__all"}},
        {"name": "min_level", "label": "Min rule level", "type": "custom", "hide": 0,
         "query": "0 : All levels,7 : 7+ (medium),12 : 12+ (high),15 : 15+ (critical)",
         "current": {"text": "All levels", "value": "0"},
         "options": [{"text": t, "value": v, "selected": v == "0"} for v, t in
                     (("0", "All levels"), ("7", "7+ (medium)"), ("12", "12+ (high)"), ("15", "15+ (critical)"))]},
    ]},
    "panels": panels,
}

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboards", "wazuh-soc.json")
os.makedirs(os.path.dirname(out), exist_ok=True)
with open(out, "w") as f:
    json.dump(dashboard, f, indent=2)
    f.write("\n")
print(f"wrote {out}: {len(panels)} panels")
