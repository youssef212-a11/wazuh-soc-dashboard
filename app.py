"""
Wazuh SOC Dashboard - backend.

Talks to two Wazuh components:
  * Wazuh Server API  (default :55000) - agents, manager info  (JWT auth)
  * Wazuh Indexer     (default :9200)  - alerts & vulnerability states (OpenSearch)

The browser never talks to Wazuh directly: this service holds the credentials,
handles self-signed TLS, caches the JWT, and exposes a small read-only JSON API
at /api/*. If WAZUH_API_URL / WAZUH_INDEXER_URL are not set, DEMO mode serves
realistic generated data so the UI can be evaluated without a Wazuh stack.
"""
from __future__ import annotations

import logging
import os
import random
import secrets
import ssl
import time
from datetime import datetime, timedelta, timezone
from collections import OrderedDict
from typing import Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles

log = logging.getLogger("soc-dashboard")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


def secret(name: str, default: str = "") -> str:
    """Read NAME, or the contents of the file named by NAME_FILE (Docker/K8s secrets)."""
    path = os.getenv(f"{name}_FILE")
    if path:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    return os.getenv(name, default)


# --------------------------------------------------------------------------- config
API_URL = os.getenv("WAZUH_API_URL", "").rstrip("/")          # https://wazuh-manager:55000
API_USER = os.getenv("WAZUH_API_USER", "wazuh-wui")
API_PASS = secret("WAZUH_API_PASSWORD")
IDX_URL = os.getenv("WAZUH_INDEXER_URL", "").rstrip("/")      # https://wazuh-indexer:9200
IDX_USER = os.getenv("WAZUH_INDEXER_USER", "admin")
IDX_PASS = secret("WAZUH_INDEXER_PASSWORD")
ALERTS_INDEX = os.getenv("WAZUH_ALERTS_INDEX", "wazuh-alerts-*")
VULN_INDEX = os.getenv("WAZUH_VULN_INDEX", "wazuh-states-vulnerabilities-*")
# "true" | "false" | path to a CA bundle / certificate.
# The API (55000) uses its own self-signed cert, the indexer (9200) uses Wazuh's root-ca.pem,
# so each connection has its own setting (WAZUH_VERIFY_TLS is the shared fallback).
def _tls(name: str) -> "bool | ssl.SSLContext":
    v = os.getenv(name) or os.getenv("WAZUH_VERIFY_TLS", "true")
    if v.lower() == "false":
        return False
    ctx = ssl.create_default_context(cafile=None if v.lower() == "true" else v)
    # Wazuh's certs tool creates CAs without a keyUsage extension, which Python 3.13+ rejects in
    # strict mode. Chain and hostname verification stay fully enabled.
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return ctx


API_VERIFY = _tls("WAZUH_API_VERIFY_TLS")
IDX_VERIFY = _tls("WAZUH_INDEXER_VERIFY_TLS")


def _is_loopback(url: str) -> bool:
    from urllib.parse import urlparse
    return (urlparse(url).hostname or "") in ("127.0.0.1", "localhost", "::1")
DASH_USER = os.getenv("DASHBOARD_USER", "")
DASH_PASS = secret("DASHBOARD_PASSWORD")
ALLOW_NO_AUTH = os.getenv("ALLOW_NO_AUTH", "").lower() == "true"
ENABLE_DOCS = os.getenv("ENABLE_API_DOCS", "").lower() == "true"
CACHE_TTL = int(os.getenv("CACHE_TTL_SECONDS", "15"))
CACHE_MAX = 256
DEMO = os.getenv("DEMO_MODE", "").lower() == "true" or not (API_URL or IDX_URL)

# Fail closed on configurations that would silently show fake data or expose live data.
if not DEMO and not (API_URL and IDX_URL):
    raise SystemExit("Set BOTH WAZUH_API_URL and WAZUH_INDEXER_URL (or DEMO_MODE=true).")
if not DEMO and not (DASH_USER and DASH_PASS) and not ALLOW_NO_AUTH:
    raise SystemExit("Live mode requires DASHBOARD_USER and DASHBOARD_PASSWORD "
                     "(set ALLOW_NO_AUTH=true only if an authenticating reverse proxy is in front).")
if DASH_USER and len(DASH_PASS) < 12:
    raise SystemExit("DASHBOARD_PASSWORD must be at least 12 characters.")


def posture() -> list[dict]:
    """Security posture checks surfaced in the UI (no secrets are returned)."""
    w: list[dict] = []
    def add(level, title, detail, fix):
        w.append({"level": level, "title": title, "detail": detail, "fix": fix})
    if DEMO:
        add("info", "Demo mode", "All figures are generated sample data, not your Wazuh environment.",
            "Set WAZUH_API_URL and WAZUH_INDEXER_URL to connect to Wazuh.")
        return w
    for name, url, verify, var in (("API", API_URL, API_VERIFY, "WAZUH_API_VERIFY_TLS"),
                                   ("indexer", IDX_URL, IDX_VERIFY, "WAZUH_INDEXER_VERIFY_TLS")):
        local = _is_loopback(url)
        if url.startswith("http://"):
            add("low" if local else "high", f"Wazuh {name} over plain HTTP",
                f"Credentials for the Wazuh {name} are sent unencrypted"
                + (" (only over this host's loopback interface)." if local else " across the network."),
                f"Use an https:// URL for the {name}.")
        elif verify is False:
            if local:
                add("low", f"TLS verification disabled for the {name} (localhost)",
                    f"The {name} certificate is not checked, but traffic never leaves this host, "
                    "so only a local process could intercept it.",
                    f"Optional: set {var} to the {name}'s CA/certificate file.")
            else:
                add("high", f"TLS verification disabled for the {name}",
                    f"Connections to the Wazuh {name} accept any certificate. Someone on the network path "
                    f"could impersonate it and capture the {name} password.",
                    f"Set {var} to the CA file ("
                    + ("root-ca.pem" if name == "indexer" else "the API's server.crt or your CA") + ").")
    if not DASH_USER:
        add("medium", "Dashboard login disabled",
            "ALLOW_NO_AUTH=true: the dashboard relies entirely on an upstream proxy for authentication.",
            "Confirm the reverse proxy enforces login, or set DASHBOARD_USER/DASHBOARD_PASSWORD.")
    if IDX_USER == "admin":
        add("medium", "Indexer admin account in use",
            "The dashboard uses the indexer 'admin' account, which can modify or delete every index. "
            "If this host is compromised, the whole SIEM data store is exposed.",
            "Create a read-only role on wazuh-alerts-* and wazuh-states-vulnerabilities-* (see README).")
    if API_USER in ("wazuh", "wazuh-wui"):
        add("medium", "Wazuh API administrator account in use",
            f"'{API_USER}' has administrator rights on the Wazuh API (it can change agents, rules and users).",
            "Create an API user with the built-in 'readonly' role (see README).")
    return w

RANGES = {  # range -> (opensearch "now-X", histogram interval)
    "1h": ("now-1h", "5m"),
    "24h": ("now-24h", "1h"),
    "7d": ("now-7d", "6h"),
    "30d": ("now-30d", "1d"),
}
# Wazuh rule-level bands (same as the official Wazuh dashboard)
SEVERITY = [("low", 0, 7), ("medium", 7, 12), ("high", 12, 15), ("critical", 15, 99)]

app = FastAPI(title="Wazuh SOC Dashboard",
              docs_url="/api/docs" if ENABLE_DOCS else None,
              redoc_url=None,
              openapi_url="/openapi.json" if ENABLE_DOCS else None)
security = HTTPBasic(auto_error=False)

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith("/api") or request.url.path == "/":
        resp.headers["Cache-Control"] = "no-store"
    if request.headers.get("x-forwarded-proto") == "https" or request.url.scheme == "https":
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    return resp


# Brute-force throttle: max 10 failed logins per client IP per 5 minutes.
_FAILS: dict[str, list[float]] = {}
FAIL_LIMIT, FAIL_WINDOW = 10, 300


def auth(request: Request, creds: HTTPBasicCredentials | None = Depends(security)) -> None:
    """HTTP basic auth in front of the whole dashboard."""
    if not DASH_USER:
        return
    ip = request.client.host if request.client else "?"
    now = time.time()
    recent = [t for t in _FAILS.get(ip, []) if now - t < FAIL_WINDOW]
    if len(recent) >= FAIL_LIMIT:
        raise HTTPException(429, "Too many failed logins, try again later", {"Retry-After": str(FAIL_WINDOW)})
    user = (creds.username if creds else "").encode()
    pw = (creds.password if creds else "").encode()
    # evaluate both comparisons so timing does not reveal a valid username
    ok_user = secrets.compare_digest(user, DASH_USER.encode())
    ok_pass = secrets.compare_digest(pw, DASH_PASS.encode())
    if not (creds and ok_user and ok_pass):
        if creds:
            recent.append(now)
            log.warning("failed dashboard login from %s", ip)
        if len(_FAILS) > 10000:  # bound memory
            _FAILS.clear()
        _FAILS[ip] = recent
        raise HTTPException(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="soc-dashboard"'})
    _FAILS.pop(ip, None)


# --------------------------------------------------------------------------- clients
class WazuhAPI:
    """Wazuh server REST API client with JWT caching (tokens live 900s by default)."""

    def __init__(self) -> None:
        self.client = httpx.AsyncClient(base_url=API_URL, verify=API_VERIFY, timeout=20)
        self.token: str | None = None
        self.token_exp = 0.0

    async def _login(self) -> None:
        r = await self.client.post("/security/user/authenticate", auth=(API_USER, API_PASS))
        r.raise_for_status()
        self.token = r.json()["data"]["token"]
        self.token_exp = time.time() + 800

    async def get(self, path: str, **params: Any) -> dict:
        if not self.token or time.time() > self.token_exp:
            await self._login()
        r = await self.client.get(path, params=params, headers={"Authorization": f"Bearer {self.token}"})
        if r.status_code == 401:  # token revoked/expired early
            await self._login()
            r = await self.client.get(path, params=params, headers={"Authorization": f"Bearer {self.token}"})
        r.raise_for_status()
        return r.json()


class Indexer:
    def __init__(self) -> None:
        self.client = httpx.AsyncClient(base_url=IDX_URL, verify=IDX_VERIFY, timeout=30,
                                        auth=(IDX_USER, IDX_PASS))

    async def search(self, index: str, body: dict) -> dict:
        r = await self.client.post(f"/{index}/_search", json=body)
        if r.status_code == 404:  # index pattern has no indices yet
            return {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {}}
        r.raise_for_status()
        return r.json()


if not DEMO:
    for p in posture():
        log.warning("SECURITY: %s - %s", p["title"], p["fix"])
wapi = None if DEMO else WazuhAPI()
idx = None if DEMO else Indexer()
_cache: "OrderedDict[str, tuple[float, Any]]" = OrderedDict()


async def cached(key: str | None, fn):
    """TTL + LRU-bounded cache. key=None means do not cache (free-text searches)."""
    if key is not None:
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < CACHE_TTL:
            _cache.move_to_end(key)
            return hit[1]
    try:
        val = await fn()
    except httpx.HTTPStatusError as e:
        # details go to the server log only; users get a generic message
        log.error("Wazuh HTTP %s on %s: %s", e.response.status_code, e.request.url.path, e.response.text[:500])
        raise HTTPException(502, f"Wazuh returned HTTP {e.response.status_code}. See server log for details.")
    except httpx.HTTPError as e:
        log.error("Wazuh connection error: %r", e)
        raise HTTPException(502, "Cannot reach Wazuh. See server log for details.")
    if key is not None:
        _cache[key] = (time.time(), val)
        _cache.move_to_end(key)
        while len(_cache) > CACHE_MAX:
            _cache.popitem(last=False)
    return val


# --------------------------------------------------------------------------- query helpers
def _time_filter(rng: str) -> dict:
    return {"range": {"timestamp": {"gte": RANGES[rng][0], "lte": "now"}}}


def _base_query(rng: str, agent: str | None, min_level: int) -> dict:
    must: list[dict] = [_time_filter(rng), {"range": {"rule.level": {"gte": min_level}}}]
    if agent:
        must.append({"term": {"agent.name": agent}})
    return {"bool": {"filter": must}}


def _sev_ranges() -> list[dict]:
    return [{"key": k, "from": lo, "to": hi} for k, lo, hi in SEVERITY]


def _buckets(aggs: dict, name: str) -> list[dict]:
    return [{"key": b["key"], "count": b["doc_count"]} for b in aggs.get(name, {}).get("buckets", [])]


# --------------------------------------------------------------------------- live data
async def live_overview(rng: str, agent: str | None, min_level: int) -> dict:
    body = {
        "size": 0,
        "track_total_hits": True,
        "query": _base_query(rng, agent, min_level),
        "aggs": {
            "severity": {"range": {"field": "rule.level", "ranges": _sev_ranges()}},
            "timeline": {
                "date_histogram": {"field": "timestamp", "fixed_interval": RANGES[rng][1],
                                   "min_doc_count": 0,
                                   "extended_bounds": {"min": RANGES[rng][0], "max": "now"}},
                "aggs": {"severity": {"range": {"field": "rule.level", "ranges": _sev_ranges()}}},
            },
            "top_rules": {"terms": {"field": "rule.id", "size": 10},
                          "aggs": {"desc": {"terms": {"field": "rule.description", "size": 1}},
                                   "level": {"max": {"field": "rule.level"}}}},
            "top_agents": {"terms": {"field": "agent.name", "size": 10}},
            "groups": {"terms": {"field": "rule.groups", "size": 10}},
            "tactics": {"terms": {"field": "rule.mitre.tactic", "size": 10}},
            "techniques": {"terms": {"field": "rule.mitre.technique", "size": 10},
                           "aggs": {"id": {"terms": {"field": "rule.mitre.id", "size": 1}}}},
            "auth_fail": {"filter": {"terms": {"rule.groups": ["authentication_failed", "authentication_failures"]}}},
            "src_ips": {"terms": {"field": "data.srcip", "size": 10}},
        },
    }
    res = await idx.search(ALERTS_INDEX, body)
    a = res.get("aggregations", {})
    sev = {b["key"]: b["doc_count"] for b in a.get("severity", {}).get("buckets", [])}
    timeline = [{"t": b["key"], **{s["key"]: s["doc_count"] for s in b["severity"]["buckets"]}}
                for b in a.get("timeline", {}).get("buckets", [])]
    rules = [{"id": b["key"], "count": b["doc_count"],
              "description": (b["desc"]["buckets"] or [{"key": ""}])[0]["key"],
              "level": int(b["level"]["value"] or 0)} for b in a.get("top_rules", {}).get("buckets", [])]
    techniques = [{"key": b["key"], "count": b["doc_count"],
                   "id": (b["id"]["buckets"] or [{"key": ""}])[0]["key"]}
                  for b in a.get("techniques", {}).get("buckets", [])]
    return {
        "total": res["hits"]["total"]["value"],
        "severity": {k: sev.get(k, 0) for k, *_ in SEVERITY},
        "auth_failures": a.get("auth_fail", {}).get("doc_count", 0),
        "timeline": timeline,
        "top_rules": rules,
        "top_agents": _buckets(a, "top_agents"),
        "groups": _buckets(a, "groups"),
        "tactics": _buckets(a, "tactics"),
        "techniques": techniques,
        "src_ips": _buckets(a, "src_ips"),
    }


async def live_alerts(rng: str, agent: str | None, min_level: int, q: str | None, size: int) -> list[dict]:
    query = _base_query(rng, agent, min_level)
    if q:
        query["bool"]["must"] = [{"simple_query_string": {
            "query": q, "fields": ["rule.description", "agent.name", "rule.id", "data.srcip", "full_log"],
            "default_operator": "and",
            # no PREFIX/FUZZY/SLOP/NEAR operators: avoids expensive wildcard scans of full_log
            "flags": "AND|OR|NOT|PHRASE|PRECEDENCE|WHITESPACE|ESCAPE"}}]
    body = {"size": size, "query": query, "sort": [{"timestamp": "desc"}],
            "_source": ["timestamp", "rule.id", "rule.level", "rule.description", "rule.groups",
                        "rule.mitre.id", "agent.id", "agent.name", "data.srcip", "data.srcuser", "full_log"]}
    res = await idx.search(ALERTS_INDEX, body)
    out = []
    for h in res["hits"]["hits"]:
        s = h["_source"]
        r, ag, d = s.get("rule", {}), s.get("agent", {}), s.get("data", {})
        out.append({"id": h["_id"], "timestamp": s.get("timestamp"), "rule_id": r.get("id"),
                    "level": r.get("level", 0), "description": r.get("description"),
                    "groups": r.get("groups", []), "mitre": r.get("mitre", {}).get("id", []),
                    "agent": ag.get("name"), "agent_id": ag.get("id"), "srcip": d.get("srcip"),
                    "srcuser": d.get("srcuser"), "full_log": (s.get("full_log") or "")[:2000]})
    return out


async def live_agents() -> dict:
    summ = (await wapi.get("/agents/summary/status"))["data"]
    conn = summ.get("connection", summ)  # 4.4+ nests under "connection"
    lst = await wapi.get("/agents", limit=500, sort="-lastKeepAlive",
                         select="id,name,ip,status,os.name,os.version,version,lastKeepAlive,group")
    agents = [{"id": a.get("id"), "name": a.get("name"), "ip": a.get("ip"), "status": a.get("status"),
               "os": " ".join(filter(None, [a.get("os", {}).get("name"), a.get("os", {}).get("version")])),
               "version": a.get("version"), "last_keepalive": a.get("lastKeepAlive"),
               "groups": a.get("group", [])} for a in lst["data"]["affected_items"]]
    return {"summary": {k: conn.get(k, 0) for k in ("total", "active", "disconnected", "never_connected", "pending")},
            "agents": agents}


async def live_manager() -> dict:
    info = (await wapi.get("/manager/info"))["data"]["affected_items"][0]
    return {"version": info.get("version"), "type": info.get("type"), "name": info.get("name", "wazuh-manager")}


async def live_vulns(agent: str | None) -> dict:
    flt = [{"term": {"agent.name": agent}}] if agent else []
    body = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": flt}},
            "aggs": {"severity": {"terms": {"field": "vulnerability.severity", "size": 6}},
                     "top_cves": {"terms": {"field": "vulnerability.id", "size": 10},
                                  "aggs": {"sev": {"terms": {"field": "vulnerability.severity", "size": 1}},
                                           "pkg": {"terms": {"field": "package.name", "size": 1}},
                                           "score": {"max": {"field": "vulnerability.score.base"}}}},
                     "top_agents": {"terms": {"field": "agent.name", "size": 10}}}}
    res = await idx.search(VULN_INDEX, body)
    a = res.get("aggregations", {})
    sev = {b["key"].lower(): b["doc_count"] for b in a.get("severity", {}).get("buckets", [])}
    cves = [{"id": b["key"], "count": b["doc_count"],
             "severity": (b["sev"]["buckets"] or [{"key": ""}])[0]["key"],
             "package": (b["pkg"]["buckets"] or [{"key": ""}])[0]["key"],
             "score": b["score"]["value"]} for b in a.get("top_cves", {}).get("buckets", [])]
    return {"total": res["hits"]["total"]["value"],
            "severity": {k: sev.get(k, 0) for k in ("critical", "high", "medium", "low")},
            "top_cves": cves, "top_agents": _buckets(a, "top_agents")}


# --------------------------------------------------------------------------- demo data
_DEMO_AGENTS = [("001", "web-prod-01", "Ubuntu 22.04"), ("002", "web-prod-02", "Ubuntu 22.04"),
                ("003", "db-primary", "RHEL 9.3"), ("004", "dc01", "Windows Server 2022"),
                ("005", "fileserver", "Windows Server 2019"), ("006", "vpn-gw", "Debian 12"),
                ("007", "k8s-node-1", "Ubuntu 24.04"), ("008", "k8s-node-2", "Ubuntu 24.04"),
                ("009", "laptop-fin-14", "Windows 11"), ("010", "laptop-dev-07", "macOS 15"),
                ("011", "mail-relay", "Rocky 9"), ("012", "jumpbox", "Ubuntu 22.04")]
_DEMO_RULES = [  # id, level, description, groups, mitre(id, technique, tactic)
    ("5710", 5, "sshd: Attempt to login using a non-existent user", ["sshd", "authentication_failed"], ("T1110", "Brute Force", "Credential Access")),
    ("5712", 10, "sshd: brute force trying to get access to the system", ["sshd", "authentication_failures"], ("T1110", "Brute Force", "Credential Access")),
    ("5715", 3, "sshd: authentication success", ["sshd", "authentication_success"], ("T1078", "Valid Accounts", "Initial Access")),
    ("60122", 5, "Logon failure - Unknown user or bad password", ["windows", "authentication_failed"], ("T1110", "Brute Force", "Credential Access")),
    ("60204", 10, "Multiple Windows logon failures", ["windows", "authentication_failures"], ("T1110", "Brute Force", "Credential Access")),
    ("31103", 7, "SQL injection attempt", ["web", "attack", "sql_injection"], ("T1190", "Exploit Public-Facing Application", "Initial Access")),
    ("31151", 10, "Multiple web server 400 error codes from same source ip", ["web", "recon"], ("T1595", "Active Scanning", "Reconnaissance")),
    ("550", 7, "Integrity checksum changed", ["ossec", "syscheck"], ("T1565", "Data Manipulation", "Impact")),
    ("554", 5, "File added to the system", ["ossec", "syscheck"], ("T1105", "Ingress Tool Transfer", "Command and Control")),
    ("92052", 12, "Possible Mimikatz / LSASS memory access", ["windows", "sysmon"], ("T1003", "OS Credential Dumping", "Credential Access")),
    ("92213", 12, "Executable dropped in folder commonly used by malware", ["windows", "sysmon"], ("T1105", "Ingress Tool Transfer", "Command and Control")),
    ("87105", 15, "VirusTotal: Alert - malicious file detected", ["virustotal"], ("T1204", "User Execution", "Execution")),
    ("100002", 15, "Ransomware behaviour: mass file encryption", ["custom", "ransomware"], ("T1486", "Data Encrypted for Impact", "Impact")),
    ("19007", 7, "CIS benchmark check failed", ["sca"], ("T1562", "Impair Defenses", "Defense Evasion")),
    ("5402", 3, "Successful sudo to ROOT executed", ["sudo"], ("T1548", "Abuse Elevation Control Mechanism", "Privilege Escalation")),
    ("80790", 3, "Audit: Command executed", ["audit"], ("T1059", "Command and Scripting Interpreter", "Execution")),
]
_DEMO_WEIGHTS = [30, 6, 25, 18, 4, 5, 6, 10, 9, 0.6, 0.8, 0.25, 0.1, 12, 15, 40]
_DEMO_IPS = ["185.220.101.34", "45.155.205.99", "103.75.190.12", "10.0.4.21", "192.168.1.55", "91.240.118.172"]


def _demo_alerts(rng: str, n: int, seed: int) -> list[dict]:
    rnd = random.Random(seed)
    span = {"1h": 3600, "24h": 86400, "7d": 604800, "30d": 2592000}[rng]
    now = datetime.now(timezone.utc)
    out = []
    for i in range(n):
        r = rnd.choices(_DEMO_RULES, _DEMO_WEIGHTS)[0]
        ag = rnd.choice(_DEMO_AGENTS[:-2] if r[1] < 12 else _DEMO_AGENTS[3:10])
        # burstiness: skew some alerts into a recent "incident" window
        off = rnd.random() ** (1.6 if r[1] >= 10 else 1.0) * span
        ts = now - timedelta(seconds=off)
        ip = rnd.choice(_DEMO_IPS) if "authentication" in " ".join(r[3]) or "web" in r[3] else None
        out.append({"id": f"demo-{seed}-{i}", "timestamp": ts.isoformat(timespec="seconds"),
                    "rule_id": r[0], "level": r[1], "description": r[2], "groups": r[3],
                    "mitre": [r[4][0]], "tactic": r[4][2], "technique": r[4][1],
                    "agent": ag[1], "agent_id": ag[0], "srcip": ip,
                    "srcuser": rnd.choice(["root", "admin", "jdoe", "svc_backup", None]),
                    "full_log": f"{ts:%b %d %H:%M:%S} {ag[1]} {r[2]}" + (f" from {ip}" if ip else "")})
    out.sort(key=lambda x: x["timestamp"], reverse=True)
    return out


def _demo_set(rng: str) -> list[dict]:
    n = {"1h": 180, "24h": 2400, "7d": 6000, "30d": 9000}[rng]
    return _demo_alerts(rng, n, seed=int(time.time() // 60))  # stable per minute


def _sev_of(level: int) -> str:
    return next(k for k, lo, hi in SEVERITY if lo <= level < hi)


def _count(items, key) -> list[dict]:
    c: dict[str, int] = {}
    for it in items:
        v = key(it)
        for x in (v if isinstance(v, list) else [v]):
            if x:
                c[x] = c.get(x, 0) + 1
    return [{"key": k, "count": v} for k, v in sorted(c.items(), key=lambda kv: -kv[1])[:10]]


def demo_overview(rng: str, agent: str | None, min_level: int) -> dict:
    al = [a for a in _demo_set(rng) if a["level"] >= min_level and (not agent or a["agent"] == agent)]
    span, step = {"1h": (3600, 300), "24h": (86400, 3600), "7d": (604800, 21600), "30d": (2592000, 86400)}[rng]
    now = time.time()
    start = (now - span) // step * step
    nb = int((now - start) // step) + 1
    tl = [{"t": int((start + i * step) * 1000), "low": 0, "medium": 0, "high": 0, "critical": 0} for i in range(nb)]
    for a in al:
        t = datetime.fromisoformat(a["timestamp"]).timestamp()
        i = int((t - start) // step)
        if 0 <= i < nb:
            tl[i][_sev_of(a["level"])] += 1
    sev = {k: sum(1 for a in al if _sev_of(a["level"]) == k) for k, *_ in SEVERITY}
    rules: dict[str, dict] = {}
    for a in al:
        r = rules.setdefault(a["rule_id"], {"id": a["rule_id"], "count": 0, "description": a["description"], "level": a["level"]})
        r["count"] += 1
    tech = {}
    for a in al:
        t = tech.setdefault(a["technique"], {"key": a["technique"], "id": a["mitre"][0], "count": 0})
        t["count"] += 1
    return {"total": len(al), "severity": sev,
            "auth_failures": sum(1 for a in al if any(g.startswith("authentication_fail") for g in a["groups"])),
            "timeline": tl, "top_rules": sorted(rules.values(), key=lambda r: -r["count"])[:10],
            "top_agents": _count(al, lambda a: a["agent"]), "groups": _count(al, lambda a: a["groups"]),
            "tactics": _count(al, lambda a: a["tactic"]),
            "techniques": sorted(tech.values(), key=lambda t: -t["count"])[:10],
            "src_ips": _count(al, lambda a: a["srcip"])}


def demo_agents() -> dict:
    rnd = random.Random(7)
    st = ["active"] * 9 + ["disconnected", "disconnected", "never_connected"]
    now = datetime.now(timezone.utc)
    agents = [{"id": i, "name": n, "ip": f"10.0.{rnd.randint(1, 9)}.{rnd.randint(10, 250)}", "status": st[k],
               "os": o, "version": "Wazuh v4.12.0" if k % 4 else "Wazuh v4.9.2",
               "last_keepalive": (now - timedelta(seconds=rnd.randint(5, 60) if st[k] == "active"
                                                  else rnd.randint(4000, 300000))).isoformat(timespec="seconds")
               if st[k] != "never_connected" else None,
               "groups": ["default", "linux" if "Windows" not in o else "windows"]}
              for k, (i, n, o) in enumerate(_DEMO_AGENTS)]
    s = {"total": len(agents), "pending": 0}
    for k in ("active", "disconnected", "never_connected"):
        s[k] = sum(1 for a in agents if a["status"] == k)
    return {"summary": s, "agents": agents}


def demo_vulns(agent: str | None) -> dict:
    cves = [("CVE-2024-6387", "Critical", "openssh-server", 8.1, 6), ("CVE-2024-3094", "Critical", "xz-utils", 10.0, 2),
            ("CVE-2025-21298", "Critical", "Windows OLE", 9.8, 4), ("CVE-2024-38063", "Critical", "Windows TCP/IP", 9.8, 3),
            ("CVE-2023-4863", "High", "libwebp", 8.8, 8), ("CVE-2024-2961", "High", "glibc", 7.3, 7),
            ("CVE-2023-44487", "High", "nginx", 7.5, 3), ("CVE-2024-45490", "High", "expat", 7.5, 9),
            ("CVE-2024-0727", "Medium", "openssl", 5.5, 10), ("CVE-2023-48795", "Medium", "openssh-client", 5.9, 11)]
    k = 0.25 if agent else 1
    return {"total": int(1384 * k),
            "severity": {"critical": int(23 * k), "high": int(187 * k), "medium": int(842 * k), "low": int(332 * k)},
            "top_cves": [{"id": c, "severity": s, "package": p, "score": sc, "count": max(1, int(n * k))}
                         for c, s, p, sc, n in cves],
            "top_agents": [{"key": a[1], "count": int(v * k)} for a, v in
                           zip(_DEMO_AGENTS, [212, 198, 176, 160, 141, 120, 97, 95, 80, 61])]}


# --------------------------------------------------------------------------- routes
def _rng(r: str) -> str:
    if r not in RANGES:
        raise HTTPException(400, f"range must be one of {list(RANGES)}")
    return r


@app.get("/api/status", dependencies=[Depends(auth)])
async def status():
    if DEMO:
        return {"mode": "demo", "manager": {"version": "v4.12.0 (demo)", "name": "demo-manager", "type": "server"},
                "posture": posture()}
    mgr = await cached("manager", live_manager)
    return {"mode": "live", "manager": mgr, "posture": posture()}


@app.get("/api/overview", dependencies=[Depends(auth)])
async def overview(range: str = "24h", agent: str | None = Query(None, max_length=128), min_level: int = Query(0, ge=0, le=16)):
    rng = _rng(range)
    if DEMO:
        return demo_overview(rng, agent, min_level)
    return await cached(f"ov:{rng}:{agent}:{min_level}", lambda: live_overview(rng, agent, min_level))


@app.get("/api/alerts", dependencies=[Depends(auth)])
async def alerts(range: str = "24h", agent: str | None = Query(None, max_length=128), min_level: int = Query(0, ge=0, le=16),
                 q: str | None = Query(None, max_length=200), size: int = Query(100, ge=1, le=500)):
    rng = _rng(range)
    if DEMO:
        al = [a for a in _demo_set(rng) if a["level"] >= min_level and (not agent or a["agent"] == agent)]
        if q:
            ql = q.lower()
            al = [a for a in al if ql in f"{a['description']} {a['agent']} {a['rule_id']} {a['srcip']}".lower()]
        return al[:size]
    return await cached(None if q else f"al:{rng}:{agent}:{min_level}:{size}",
                        lambda: live_alerts(rng, agent, min_level, q, size))


@app.get("/api/agents", dependencies=[Depends(auth)])
async def agents():
    return demo_agents() if DEMO else await cached("agents", live_agents)


@app.get("/api/vulnerabilities", dependencies=[Depends(auth)])
async def vulnerabilities(agent: str | None = Query(None, max_length=128)):
    return demo_vulns(agent) if DEMO else await cached(f"vu:{agent}", lambda: live_vulns(agent))


@app.get("/healthz")
async def healthz():
    return {"ok": True}


STATIC = os.path.join(os.path.dirname(__file__), "static")


@app.get("/", dependencies=[Depends(auth)])
async def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


app.mount("/static", StaticFiles(directory=STATIC), name="static")
