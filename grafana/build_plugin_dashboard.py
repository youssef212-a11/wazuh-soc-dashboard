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

# ================================================================= Servers with issues
AGENT_LINK = {"matcher": {"id": "byName", "options": "Server"}, "properties": [{"id": "links", "value": [
    {"title": "Show only this server", "url": "/d/wazuh-soc-plugin?var-agent=${__value.raw}&${__url_time_range}"}]}]}
row("Servers with issues")
place(table(
    "Servers with issues: one row per server",
    [t("agents", "table", "A", limit=1000),
     t("alerts", "table", "B", limit=1000, ruleLevelMin=10),
     t("vulnerabilities", "table", "C", limit=1000, severity=["Critical", "High"]),
     t("sca", "table", "D", limit=1000)],
    "Status from the manager API; serious alerts (level 10+, newest 1000) with the rules that fired; "
    "critical/high CVEs (up to 1000 findings); lowest SCA compliance score. Click a server name to filter the dashboard.",
    transformations=[
        {"id": "groupBy", "options": {"fields": {
            "agent": {"aggregations": [], "operation": "groupby"},
            "status": {"aggregations": [], "operation": "groupby"},
            "host_ip": {"aggregations": [], "operation": "groupby"},
            "os": {"aggregations": [], "operation": "groupby"},
            "last_keepalive": {"aggregations": [], "operation": "groupby"},
            "rule_id": {"aggregations": ["count"], "operation": "aggregate"},
            "severity_level": {"aggregations": ["max"], "operation": "aggregate"},
            "rule_description": {"aggregations": ["uniqueValues"], "operation": "aggregate"},
            "Time": {"aggregations": ["max"], "operation": "aggregate"},
            "cve": {"aggregations": ["count"], "operation": "aggregate"},
            "score": {"aggregations": ["min"], "operation": "aggregate"}}}},
        {"id": "joinByField", "options": {"byField": "agent", "mode": "outer"}},
        {"id": "organize", "options": {
            "indexByName": {"agent": 0, "status": 1, "severity_level (max)": 2, "rule_id (count)": 3,
                            "rule_description (uniqueValues)": 4, "Time (max)": 5, "cve (count)": 6,
                            "score (min)": 7, "host_ip": 8, "os": 9, "last_keepalive": 10},
            "renameByName": {"agent": "Server", "status": "Agent status", "severity_level (max)": "Worst level",
                             "rule_id (count)": "Serious alerts", "rule_description (uniqueValues)": "Issues detected",
                             "Time (max)": "Last serious alert", "cve (count)": "Critical/High CVEs",
                             "score (min)": "Lowest SCA %", "host_ip": "IP", "os": "OS",
                             "last_keepalive": "Last keep-alive"}}}],
    overrides=[AGENT_LINK, level_colors("Worst level"),
               color_text("Agent status", {"active": GREEN, "disconnected": RED, "never_connected": GREY, "pending": YELLOW}),
               {"matcher": {"id": "byName", "options": "Issues detected"}, "properties": [
                   {"id": "custom.width", "value": 520}, {"id": "custom.cellOptions", "value": {"type": "auto", "wrapText": True}}]},
               {"matcher": {"id": "byName", "options": "Critical/High CVEs"}, "properties": [
                   {"id": "custom.cellOptions", "value": {"type": "color-text"}}, {"id": "color", "value": {"mode": "thresholds"}},
                   {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                       {"color": "text", "value": None}, {"color": ORANGE, "value": 1}, {"color": RED, "value": 20}]}}]},
               {"matcher": {"id": "byName", "options": "Lowest SCA %"}, "properties": [
                   {"id": "custom.cellOptions", "value": {"type": "color-text"}}, {"id": "color", "value": {"mode": "thresholds"}},
                   {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                       {"color": RED, "value": None}, {"color": YELLOW, "value": 50}, {"color": GREEN, "value": 80}]}}]}],
    sort=[{"displayName": "Worst level", "desc": True}]), 0, 24, 11)
_y += 11

place(table(
    "Issue details: what happened on which server",
    [t("alerts", "table", limit=1000, ruleLevelMin=7)],
    "Every distinct problem (rule) per server at level 7+, how often it fired and when it was last seen. "
    + SAMPLE,
    transformations=[
        {"id": "groupBy", "options": {"fields": {
            "agent": {"aggregations": [], "operation": "groupby"},
            "rule_id": {"aggregations": [], "operation": "groupby"},
            "rule_description": {"aggregations": [], "operation": "groupby"},
            "rule_groups": {"aggregations": [], "operation": "groupby"},
            "severity_level": {"aggregations": ["max"], "operation": "aggregate"},
            "agent_id": {"aggregations": ["count"], "operation": "aggregate"},
            "Time": {"aggregations": ["min", "max"], "operation": "aggregate"}}}},
        {"id": "organize", "options": {
            "indexByName": {"agent": 0, "severity_level (max)": 1, "rule_description": 2, "agent_id (count)": 3,
                            "Time (min)": 4, "Time (max)": 5, "rule_id": 6, "rule_groups": 7},
            "renameByName": {"agent": "Server", "severity_level (max)": "Level", "rule_description": "Issue",
                             "agent_id (count)": "Times", "Time (min)": "First seen", "Time (max)": "Last seen",
                             "rule_id": "Rule", "rule_groups": "Category"}}}],
    overrides=[AGENT_LINK, level_colors("Level"),
               {"matcher": {"id": "byName", "options": "Issue"}, "properties": [{"id": "custom.width", "value": 420}]},
               {"matcher": {"id": "byName", "options": "Rule"}, "properties": [{"id": "links", "value": [
                   {"title": "Rule documentation search",
                    "url": "https://www.google.com/search?q=wazuh+rule+${__value.raw}", "targetBlank": True}]}]}],
    sort=[{"displayName": "Level", "desc": True}]), 0, 14, 12)
place(table(
    "What to patch: vulnerable packages per server",
    [t("vulnerabilities", "table", limit=1000, severity=["Critical", "High"])],
    "Critical and high vulnerabilities grouped by server and package (up to 1000 findings). Upgrade the package to fix them.",
    transformations=[
        {"id": "groupBy", "options": {"fields": {
            "agent": {"aggregations": [], "operation": "groupby"},
            "package": {"aggregations": [], "operation": "groupby"},
            "package_version": {"aggregations": [], "operation": "groupby"},
            "severity": {"aggregations": [], "operation": "groupby"},
            "cve": {"aggregations": ["count", "uniqueValues"], "operation": "aggregate"}}}},
        {"id": "organize", "options": {
            "indexByName": {"agent": 0, "severity": 1, "package": 2, "package_version": 3, "cve (count)": 4,
                            "cve (uniqueValues)": 5},
            "renameByName": {"agent": "Server", "severity": "Severity", "package": "Package",
                             "package_version": "Installed version", "cve (count)": "CVEs",
                             "cve (uniqueValues)": "CVE IDs"}}}],
    overrides=[AGENT_LINK, color_text("Severity", {"Critical": RED, "High": ORANGE}),
               {"matcher": {"id": "byName", "options": "CVE IDs"}, "properties": [
                   {"id": "custom.cellOptions", "value": {"type": "auto", "wrapText": True}}]}],
    sort=[{"displayName": "CVEs", "desc": True}]), 14, 10, 12)
_y += 12
place(table(
    "Disconnected servers",
    [t("agents", "table", limit=1000)],
    "Agents that are not reporting. Their security events are NOT being collected.",
    transformations=[
        {"id": "filterByValue", "options": {"type": "exclude", "match": "any", "filters": [
            {"fieldName": "status", "config": {"id": "equal", "options": {"value": "active"}}}]}},
        {"id": "organize", "options": {"excludeByName": {"os_version": True, "wazuh_version": True},
                                       "renameByName": {"agent_id": "ID", "agent": "Server", "status": "Status",
                                                        "host_ip": "IP", "os": "OS", "last_keepalive": "Last seen"}}}],
    overrides=[color_text("Status", {"disconnected": RED, "never_connected": GREY, "pending": YELLOW})],
    sort=[{"displayName": "Last seen", "desc": False}]), 0, 12, 7)
place(table(
    "Failing compliance (SCA below 70%)",
    [t("sca", "table", limit=1000)],
    "Security Configuration Assessment policies with a score under 70%: open the Wazuh dashboard's SCA view "
    "for the failed checks and their remediation.",
    transformations=[
        {"id": "filterByValue", "options": {"type": "include", "match": "any", "filters": [
            {"fieldName": "score", "config": {"id": "lower", "options": {"value": 70}}}]}},
        {"id": "organize", "options": {"excludeByName": {"agent_id": True, "policy_id": True, "description": True},
                                       "renameByName": {"agent": "Server", "policy": "Policy", "score": "Score %",
                                                        "pass": "Passed", "fail": "Failed",
                                                        "total_checks": "Checks", "end_scan": "Last scan"}}}],
    overrides=[AGENT_LINK, {"matcher": {"id": "byName", "options": "Score %"}, "properties": [
        {"id": "custom.cellOptions", "value": {"type": "color-text"}}, {"id": "color", "value": {"mode": "thresholds"}},
        {"id": "thresholds", "value": {"mode": "absolute", "steps": [
            {"color": RED, "value": None}, {"color": YELLOW, "value": 50}]}}]}],
    sort=[{"displayName": "Score %", "desc": False}]), 12, 12, 7)
_y += 7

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
