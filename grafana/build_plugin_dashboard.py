#!/usr/bin/env python3
"""Generate grafana/dashboards/wazuh-soc-plugin.json for the community "Wazuh" data source plugin
(armanfeyzi-wazuh-datasource, tested against its query model v0.2.13).

That plugin queries the Wazuh manager API and indexer itself. Its query model is:
  {dataType: alerts|vulnerabilities|fim|sca|agents, format: time_series|table|stat, limit (max 1000),
   filters: {agentNames[], ruleLevelMin, ruleLevelMax, ruleGroups[], severity[]}}
It has no server-side group-by, so top-N panels group the newest <=1000 alerts inside Grafana
(the same approach as the plugin's own bundled dashboards). Fields it does not return (MITRE, source IP,
full log) are not shown here; use dashboards/wazuh-soc.json (OpenSearch data source) for those.

Run:  python3 grafana/build_plugin_dashboard.py
"""
import json
import os

DS = {"type": "armanfeyzi-wazuh-datasource", "uid": "${ds}"}
AGENTS = ["${agent:csv}"]  # csv: the plugin splits on commas; "All" is ignored (= no filter)
RED, ORANGE, YELLOW, BLUE, GREEN, GREY = "#dc3c3d", "#f18a59", "#fbb315", "#6aabf1", "#0aac23", "#9c9c9c"
SERIES = "#257de0"
panels: list[dict] = []
_id = 0
_y = 0


def nid():
    global _id
    _id += 1
    return _id


def t(data_type, fmt, ref="A", limit=None, **filters):
    f = {"agentNames": AGENTS} if data_type != "agents" else {}
    f.update({k: v for k, v in filters.items() if v is not None})
    q = {"refId": ref, "datasource": DS, "dataType": data_type, "format": fmt}
    if f:
        q["filters"] = f
    if limit:
        q["limit"] = limit
    return q


def row(title):
    global _y
    panels.append({"type": "row", "title": title, "id": nid(), "collapsed": False,
                   "gridPos": {"h": 1, "w": 24, "x": 0, "y": _y}, "panels": []})
    _y += 1


def place(p, x, w, h):
    p.update(id=nid(), gridPos={"h": h, "w": w, "x": x, "y": _y}, datasource=DS)
    panels.append(p)


def stat(title, targets, color, desc="", calc="lastNotNull", fields="", transformations=None):
    return {"type": "stat", "title": title, "description": desc, "targets": targets,
            "transformations": transformations or [],
            "options": {"reduceOptions": {"calcs": [calc], "fields": fields, "values": False},
                        "colorMode": "value", "graphMode": "none", "textMode": "value",
                        "justifyMode": "auto", "orientation": "auto", "wideLayout": True},
            "fieldConfig": {"defaults": {"decimals": 0, "unit": "short", "noValue": "0",
                                         "color": {"mode": "fixed", "fixedColor": color}}, "overrides": []}}


def group_count(by, count_field, top=10, extra_aggs=None):
    """groupBy `by` (list) counting `count_field`, sorted desc, top N."""
    fields = {b: {"aggregations": [], "operation": "groupby"} for b in by}
    fields[count_field] = {"aggregations": ["count"], "operation": "aggregate"}
    for f, aggs in (extra_aggs or {}).items():
        fields[f] = {"aggregations": aggs, "operation": "aggregate"}
    return [{"id": "groupBy", "options": {"fields": fields}},
            {"id": "sortBy", "options": {"sort": [{"field": f"{count_field} (count)", "desc": True}]}},
            {"id": "limit", "options": {"limitField": top}}]


def bars(title, target, by, count_field, desc, color=SERIES, top=10):
    return {"type": "bargauge", "title": title, "description": desc, "targets": [target],
            "transformations": group_count([by], count_field, top) + [
                {"id": "organize", "options": {"renameByName": {f"{count_field} (count)": "Alerts"}}}],
            "options": {"orientation": "horizontal", "displayMode": "basic", "showUnfilled": True,
                        "valueMode": "text", "namePlacement": "left", "sizing": "auto",
                        "reduceOptions": {"calcs": [], "fields": "", "values": True}},
            "fieldConfig": {"defaults": {"min": 0, "decimals": 0,
                                         "color": {"mode": "fixed", "fixedColor": color}}, "overrides": []}}


def table(title, targets, desc="", transformations=None, overrides=None, sort=None):
    return {"type": "table", "title": title, "description": desc, "targets": targets,
            "transformations": transformations or [],
            "options": {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}, "sortBy": sort or []},
            "fieldConfig": {"defaults": {"custom": {"align": "auto", "filterable": True,
                                                    "cellOptions": {"type": "auto"}}},
                            "overrides": overrides or []}}


def color_text(field, mapping):
    return {"matcher": {"id": "byName", "options": field}, "properties": [
        {"id": "custom.cellOptions", "value": {"type": "color-text"}},
        {"id": "mappings", "value": [{"type": "value", "options": {
            k: {"color": c, "index": i} for i, (k, c) in enumerate(mapping.items())}}]}]}


def level_colors(field):
    return {"matcher": {"id": "byName", "options": field}, "properties": [
        {"id": "custom.cellOptions", "value": {"type": "color-text"}},
        {"id": "color", "value": {"mode": "thresholds"}},
        {"id": "thresholds", "value": {"mode": "absolute", "steps": [
            {"color": BLUE, "value": None}, {"color": YELLOW, "value": 7},
            {"color": ORANGE, "value": 12}, {"color": RED, "value": 15}]}}]}


SAMPLE = "Computed in Grafana from the newest 1000 alerts in the time range (plugin limit)."

# ================================================================= Overview
row("Overview")
place(stat("Total alerts", [t("alerts", "stat")], "text", "All alerts in the time range"), 0, 3, 4)
place(stat("Critical (15)", [t("alerts", "stat", ruleLevelMin=15)], RED, "Rule level 15"), 3, 3, 4)
place(stat("High (12-14)", [t("alerts", "stat", ruleLevelMin=12, ruleLevelMax=14)], ORANGE), 6, 3, 4)
place(stat("Medium (7-11)", [t("alerts", "stat", ruleLevelMin=7, ruleLevelMax=11)], YELLOW), 9, 3, 4)
place(stat("Auth failures", [t("alerts", "stat", ruleGroups=["authentication_failed", "authentication_failures"])],
           "text", "Rule groups authentication_failed / authentication_failures"), 12, 3, 4)
place(stat("FIM events", [t("fim", "stat")], "text", "File integrity monitoring events in the time range"), 15, 3, 4)
place(stat("Open vulnerabilities", [t("vulnerabilities", "stat")], RED, "Vulnerability detector findings"), 18, 3, 4)
place(stat("Active agents", [t("agents", "table", limit=1000)], GREEN, "Agents with status 'active'",
           calc="count", fields="/^agent_id$/", transformations=[
               {"id": "filterByValue", "options": {"type": "include", "match": "any", "filters": [
                   {"fieldName": "status", "config": {"id": "equal", "options": {"value": "active"}}}]}}]), 21, 3, 4)
_y += 4

sev = [("A", "Critical (15)", 15, None, RED), ("B", "High (12-14)", 12, 14, ORANGE),
       ("C", "Medium (7-11)", 7, 11, YELLOW), ("D", "Low (0-6)", 0, 6, BLUE)]
place({"type": "timeseries", "title": "Alerts over time by severity",
       "description": "Wazuh rule-level bands: low 0-6, medium 7-11, high 12-14, critical 15",
       "targets": [t("alerts", "time_series", ref, ruleLevelMin=lo, ruleLevelMax=hi) for ref, _, lo, hi, _ in sev],
       "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                   "tooltip": {"mode": "multi", "sort": "desc"}},
       "fieldConfig": {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 90, "lineWidth": 0,
                                               "stacking": {"mode": "normal", "group": "A"}, "axisSoftMin": 0},
                                    "decimals": 0},
                       # every frame's value field is called "Alerts", so match by query instead of by name
                       "overrides": [{"matcher": {"id": "byFrameRefID", "options": ref}, "properties": [
                           {"id": "displayName", "value": name},
                           {"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]} for ref, name, _, _, c in sev]}},
      0, 24, 8)
_y += 8

# ================================================================= Threats
row("Threats (newest 1000 alerts in range)")
place(bars("Top agents", t("alerts", "table", limit=1000), "agent", "rule_id", SAMPLE), 0, 8, 9)
place(bars("Alerts by rule level", t("alerts", "table", limit=1000), "severity_level", "rule_id", SAMPLE), 8, 8, 9)
place(bars("Top rule group combinations", t("alerts", "table", limit=1000), "rule_groups", "rule_id",
           SAMPLE + " Each bar is the full group list of a rule."), 16, 8, 9)
_y += 9
place(table("Top rules", [t("alerts", "table", limit=1000)], SAMPLE,
            transformations=group_count(["rule_id", "rule_description"], "agent", 15,
                                        {"severity_level": ["max"]}) + [
                {"id": "organize", "options": {
                    "indexByName": {"rule_id": 0, "rule_description": 1, "severity_level (max)": 2, "agent (count)": 3},
                    "renameByName": {"rule_id": "Rule", "rule_description": "Description",
                                     "severity_level (max)": "Level", "agent (count)": "Alerts"}}}],
            overrides=[level_colors("Level"),
                       {"matcher": {"id": "byName", "options": "Alerts"}, "properties": [
                           {"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "basic"}},
                           {"id": "color", "value": {"mode": "fixed", "fixedColor": SERIES}}]}]), 0, 24, 10)
_y += 10

# ================================================================= Recent alerts
row("Recent alerts")
place(table("Recent alerts (level 7+)", [t("alerts", "table", limit=200, ruleLevelMin=7)],
            "Newest 200 alerts at rule level 7 or above",
            transformations=[{"id": "organize", "options": {
                "excludeByName": {"agent_id": True},
                "renameByName": {"agent": "Agent", "rule_id": "Rule", "severity_level": "Level",
                                 "rule_description": "Description", "rule_groups": "Groups"}}}],
            overrides=[level_colors("Level"),
                       {"matcher": {"id": "byName", "options": "Time"}, "properties": [{"id": "custom.width", "value": 170}]}],
            sort=[{"displayName": "Time", "desc": True}]), 0, 24, 11)
_y += 11

# ================================================================= Agents
row("Agents")
place(bars("Agents by status", t("agents", "table", limit=1000), "status", "agent_id", "From the Wazuh manager API",
           color=SERIES), 0, 6, 8)
place(bars("Agents by OS", t("agents", "table", limit=1000), "os", "agent_id", "From the Wazuh manager API"), 6, 6, 8)
place(table("Agent inventory", [t("agents", "table", limit=1000)], "From the Wazuh manager API",
            transformations=[{"id": "organize", "options": {"renameByName": {
                "agent_id": "ID", "agent": "Name", "status": "Status", "host_ip": "IP", "os": "OS",
                "os_version": "OS version", "wazuh_version": "Wazuh", "last_keepalive": "Last keep-alive"}}}],
            overrides=[color_text("Status", {"active": GREEN, "disconnected": RED,
                                             "never_connected": GREY, "pending": YELLOW})]), 12, 12, 8)
_y += 8

# ================================================================= Vulnerabilities
row("Vulnerabilities")
for i, (s, c) in enumerate((("Critical", RED), ("High", ORANGE), ("Medium", YELLOW), ("Low", BLUE))):
    place(stat(s, [t("vulnerabilities", "stat", severity=[s])], c, f"Open {s.lower()} vulnerabilities"), i * 3, 3, 4)
place({"type": "timeseries", "title": "Vulnerability detections over time", "targets": [t("vulnerabilities", "time_series")],
       "options": {"legend": {"showLegend": False, "displayMode": "list", "placement": "bottom"},
                   "tooltip": {"mode": "single", "sort": "none"}},
       "fieldConfig": {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 80, "lineWidth": 0},
                                    "decimals": 0, "color": {"mode": "fixed", "fixedColor": SERIES}}, "overrides": []}},
      12, 12, 4)
_y += 4
place(table("Top CVEs", [t("vulnerabilities", "table", limit=1000)], "Grouped from up to 1000 findings",
            transformations=group_count(["cve", "severity", "package"], "agent_id", 20) + [
                {"id": "organize", "options": {"renameByName": {
                    "cve": "CVE", "severity": "Severity", "package": "Package", "agent_id (count)": "Affected agents"}}}],
            overrides=[color_text("Severity", {"Critical": RED, "High": ORANGE, "Medium": YELLOW, "Low": BLUE}),
                       {"matcher": {"id": "byName", "options": "CVE"}, "properties": [{"id": "links", "value": [
                           {"title": "Open in NVD", "url": "https://nvd.nist.gov/vuln/detail/${__value.raw}",
                            "targetBlank": True}]}]}]), 0, 14, 10)
place(bars("Most vulnerable agents", t("vulnerabilities", "table", limit=1000), "agent", "cve",
           "Findings per agent, from up to 1000 findings", color=RED), 14, 10, 10)
_y += 10

# ================================================================= FIM + SCA
row("File integrity & compliance")
place({"type": "timeseries", "title": "FIM events over time", "targets": [t("fim", "time_series")],
       "options": {"legend": {"showLegend": False, "displayMode": "list", "placement": "bottom"},
                   "tooltip": {"mode": "single", "sort": "none"}},
       "fieldConfig": {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 80, "lineWidth": 0},
                                    "decimals": 0, "color": {"mode": "fixed", "fixedColor": SERIES}}, "overrides": []}},
      0, 12, 8)
place(table("Recent file changes", [t("fim", "table", limit=100)], "Newest 100 FIM events",
            transformations=[{"id": "organize", "options": {"excludeByName": {"agent_id": True}, "renameByName": {
                "agent": "Agent", "path": "Path", "event": "Event", "user": "User", "description": "Description"}}}],
            sort=[{"displayName": "Time", "desc": True}]), 12, 12, 8)
_y += 8
place(table("SCA compliance scores", [t("sca", "table", limit=100)], "Latest Security Configuration Assessment per agent and policy",
            transformations=[{"id": "organize", "options": {"excludeByName": {"agent_id": True, "policy_id": True},
                                                            "renameByName": {"agent": "Agent", "policy": "Policy",
                                                                             "description": "Description", "score": "Score %",
                                                                             "pass": "Pass", "fail": "Fail",
                                                                             "total_checks": "Checks", "end_scan": "Last scan"}}}],
            overrides=[{"matcher": {"id": "byName", "options": "Score %"}, "properties": [
                {"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "basic"}},
                {"id": "min", "value": 0}, {"id": "max", "value": 100},
                {"id": "color", "value": {"mode": "thresholds"}},
                {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                    {"color": RED, "value": None}, {"color": YELLOW, "value": 50}, {"color": GREEN, "value": 80}]}}]}],
            sort=[{"displayName": "Score %", "desc": False}]), 0, 24, 9)
_y += 9

dashboard = {
    "uid": "wazuh-soc-plugin", "title": "Wazuh SOC Overview (Wazuh plugin)",
    "tags": ["wazuh", "security", "siem"],
    "description": "Wazuh alerts, agents, vulnerabilities, FIM and SCA via the armanfeyzi-wazuh-datasource plugin",
    "timezone": "browser", "editable": True, "graphTooltip": 1, "refresh": "1m",
    "schemaVersion": 39, "version": 1, "time": {"from": "now-24h", "to": "now"},
    "timepicker": {"refresh_intervals": ["30s", "1m", "5m", "15m", "1h"]},
    "annotations": {"list": [{"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"}, "enable": True,
                              "hide": True, "iconColor": "rgba(0, 211, 255, 1)", "name": "Annotations & Alerts",
                              "type": "dashboard"}]},
    "templating": {"list": [
        {"name": "ds", "label": "Wazuh", "type": "datasource", "query": "armanfeyzi-wazuh-datasource",
         "regex": "", "hide": 0, "current": {}, "refresh": 1},
        {"name": "agent", "label": "Agent", "type": "query", "datasource": DS,
         "query": "agents", "definition": "agents", "includeAll": True, "multi": True, "allValue": "All",
         "refresh": 1, "sort": 1, "hide": 0, "regex": "", "current": {"text": "All", "value": "$__all"}, "options": []},
    ]},
    "panels": panels,
}

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboards", "wazuh-soc-plugin.json")
with open(out, "w") as f:
    json.dump(dashboard, f, indent=2)
    f.write("\n")
print(f"wrote {out}: {len(panels)} panels")
