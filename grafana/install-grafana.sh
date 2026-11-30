#!/usr/bin/env bash
# Add the "Wazuh SOC Overview" dashboard to Grafana on Ubuntu 22.04 / 24.04.
#
#   sudo ./grafana/install-grafana.sh
#
# * Installs Grafana OSS from apt.grafana.com if it is not installed yet (HTTPS on port 3000).
#   If Grafana is already installed, it is only extended (port, TLS and admin password are left alone).
# * Installs plugins: grafana-opensearch-datasource (Wazuh indexer) and yesoreyeram-infinity-datasource
#   (agents / vulnerabilities / posture from the SOC dashboard backend; skip with NO_BACKEND=1).
# * Provisions both data sources and the dashboard. Credentials are taken from
#   /etc/wazuh-soc-dashboard/dashboard.env when the SOC dashboard is installed, otherwise asked for.
#
# Env overrides: GRAFANA_PORT (3000), INDEXER_URL, INDEXER_USER, INDEXER_PASSWORD, INDEXER_CA_FILE,
#                SOC_URL (http://127.0.0.1:8080), NO_BACKEND=1
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SOC_ENV=/etc/wazuh-soc-dashboard/dashboard.env
GPROV=/etc/grafana/provisioning
GDASH=/var/lib/grafana/dashboards/wazuh
GRAFANA_PORT=${GRAFANA_PORT:-3000}

ok()  { printf '\033[32m✔\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m!\033[0m %s\n' "$*"; }
err() { printf '\033[31m✘\033[0m %s\n' "$*" >&2; }
step(){ printf '\n\033[1m== %s\033[0m\n' "$*"; }
envval() { sed -n "s/^$1=//p" "$SOC_ENV" 2>/dev/null | tail -1; }    # literal read, no shell expansion
yaml_secret() { printf '%s' "$1" | sed 's/\$/$$/g; s/"/\\"/g'; }      # Grafana expands $VAR in provisioning
ask() { local var=$1 prompt=$2 def=${3:-} secret=${4:-} v
  [ -n "${!var:-}" ] && return
  if [ -n "$secret" ]; then read -rsp "$prompt: " v; echo; else read -rp "$prompt [$def]: " v; fi
  printf -v "$var" '%s' "${v:-$def}"; }

[ "$(id -u)" -eq 0 ] || { err "Run with sudo."; exit 1; }
[ -f "$HERE/dashboards/wazuh-soc.json" ] || { err "dashboards/wazuh-soc.json not found next to this script."; exit 1; }

# ------------------------------------------------------------------ Grafana
step "Grafana"
FRESH=0
if dpkg -s grafana >/dev/null 2>&1 || dpkg -s grafana-enterprise >/dev/null 2>&1; then
  ok "Grafana already installed ($(grafana server -v 2>/dev/null | head -1 || dpkg -s grafana 2>/dev/null | sed -n 's/^Version: //p'))"
else
  if ss -ltnH "sport = :$GRAFANA_PORT" | grep -q .; then
    err "Port $GRAFANA_PORT is in use. Re-run with another port, e.g.: sudo GRAFANA_PORT=3300 $0"; exit 1; fi
  apt-get update -qq && apt-get install -y -qq apt-transport-https wget gpg curl >/dev/null
  mkdir -p /etc/apt/keyrings
  wget -q -O - https://apt.grafana.com/gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/grafana.gpg
  echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" > /etc/apt/sources.list.d/grafana.list
  apt-get update -qq && apt-get install -y -qq grafana >/dev/null
  FRESH=1
  ok "Grafana OSS installed"
fi
GCLI() { if command -v grafana >/dev/null; then grafana cli "$@"; else grafana-cli "$@"; fi; }

step "Plugins"
GCLI plugins install grafana-opensearch-datasource >/dev/null && ok "grafana-opensearch-datasource"
[ "${NO_BACKEND:-}" = 1 ] || { GCLI plugins install yesoreyeram-infinity-datasource >/dev/null && ok "yesoreyeram-infinity-datasource"; }

# ------------------------------------------------------------------ settings
step "Wazuh connection"
if [ -f "$SOC_ENV" ]; then
  ok "Reading credentials from $SOC_ENV"
  INDEXER_URL=${INDEXER_URL:-$(envval WAZUH_INDEXER_URL)}
  INDEXER_USER=${INDEXER_USER:-$(envval WAZUH_INDEXER_USER)}
  INDEXER_PASSWORD=${INDEXER_PASSWORD:-$(envval WAZUH_INDEXER_PASSWORD)}
  v=$(envval WAZUH_INDEXER_VERIFY_TLS); [ -f "$v" ] && INDEXER_CA_FILE=${INDEXER_CA_FILE:-$v}
  [ "$v" = false ] && INDEXER_TLS_SKIP=1
  SOC_USER=$(envval DASHBOARD_USER); SOC_PASSWORD=$(envval DASHBOARD_PASSWORD)
  p=$(grep -oP -- '--port \K[0-9]+' /etc/systemd/system/wazuh-soc-dashboard.service 2>/dev/null || echo 8080)
  SOC_URL=${SOC_URL:-http://127.0.0.1:$p}
else
  warn "$SOC_ENV not found (SOC dashboard not installed here) - asking instead"
  ask INDEXER_URL "Wazuh indexer URL" "https://127.0.0.1:9200"
  ask INDEXER_USER "Indexer user (read-only recommended)" "admin"
  ask INDEXER_PASSWORD "Indexer password" "" secret
  [ -f /etc/wazuh-indexer/certs/root-ca.pem ] && INDEXER_CA_FILE=${INDEXER_CA_FILE:-/etc/wazuh-indexer/certs/root-ca.pem}
  ask INDEXER_CA_FILE "Path to Wazuh root-ca.pem (empty = skip TLS verification)" ""
  [ -n "$INDEXER_CA_FILE" ] || INDEXER_TLS_SKIP=1
  if [ "${NO_BACKEND:-}" != 1 ]; then
    ask SOC_URL "SOC dashboard backend URL (empty = skip agents/vulnerabilities panels)" ""
    [ -z "$SOC_URL" ] && NO_BACKEND=1
    [ "${NO_BACKEND:-}" = 1 ] || { ask SOC_USER "SOC dashboard user" "soc"; ask SOC_PASSWORD "SOC dashboard password" "" secret; }
  fi
fi
[ -n "${INDEXER_URL:-}" ] && [ -n "${INDEXER_PASSWORD:-}" ] || { err "Indexer URL and password are required."; exit 1; }

# Detect the OpenSearch version (the plugin needs it) and test the credentials
CURL=(curl -sS --max-time 15 -u "$INDEXER_USER:$INDEXER_PASSWORD")
if [ -n "${INDEXER_CA_FILE:-}" ]; then CURL+=(--cacert "$INDEXER_CA_FILE"); else CURL+=(-k); fi
if INFO=$("${CURL[@]}" "$INDEXER_URL/" 2>&1) && OS_VERSION=$(python3 -c 'import json,sys;print(json.loads(sys.argv[1])["version"]["number"])' "$INFO" 2>/dev/null); then
  ok "Indexer reachable: OpenSearch $OS_VERSION"
else
  OS_VERSION=2.19.0; warn "Could not read the indexer version ($(head -c 150 <<<"$INFO")); assuming $OS_VERSION"
fi

# ------------------------------------------------------------------ provisioning
step "Provisioning"
mkdir -p "$GPROV/datasources" "$GPROV/dashboards" "$GDASH"
TLS_LINES="      tlsSkipVerify: true"
SECURE_CA=""
if [ -z "${INDEXER_TLS_SKIP:-}" ] && [ -n "${INDEXER_CA_FILE:-}" ]; then
  install -m 640 -o root -g grafana "$INDEXER_CA_FILE" /etc/grafana/wazuh-root-ca.pem
  TLS_LINES="      tlsAuthWithCACert: true"
  SECURE_CA="      tlsCACert: \$__file{/etc/grafana/wazuh-root-ca.pem}"
fi
umask 027
cat > "$GPROV/datasources/wazuh.yaml" <<EOF
# Managed by wazuh-soc-dashboard/grafana/install-grafana.sh
apiVersion: 1
datasources:
  - name: Wazuh indexer
    uid: wazuh-indexer
    type: grafana-opensearch-datasource
    access: proxy
    url: $INDEXER_URL
    basicAuth: true
    basicAuthUser: "$(yaml_secret "$INDEXER_USER")"
    editable: false
    jsonData:
      database: "wazuh-alerts-*"
      timeField: timestamp
      flavor: opensearch
      version: "$OS_VERSION"
      maxConcurrentShardRequests: 5
      logMessageField: full_log
      logLevelField: rule.level
      pplEnabled: true
$TLS_LINES
    secureJsonData:
      basicAuthPassword: "$(yaml_secret "$INDEXER_PASSWORD")"
$SECURE_CA
EOF
if [ "${NO_BACKEND:-}" != 1 ]; then
  cat >> "$GPROV/datasources/wazuh.yaml" <<EOF
  - name: Wazuh SOC backend
    uid: wazuh-soc-backend
    type: yesoreyeram-infinity-datasource
    access: proxy
    basicAuth: true
    basicAuthUser: "$(yaml_secret "$SOC_USER")"
    editable: false
    jsonData:
      auth_method: basicAuth
      allowedHosts: ["$SOC_URL"]
    secureJsonData:
      basicAuthPassword: "$(yaml_secret "$SOC_PASSWORD")"
EOF
fi
umask 022
chown root:grafana "$GPROV/datasources/wazuh.yaml"; chmod 640 "$GPROV/datasources/wazuh.yaml"
ok "Data sources: $GPROV/datasources/wazuh.yaml (mode 640, passwords readable only by root and grafana)"

cat > "$GPROV/dashboards/wazuh.yaml" <<EOF
apiVersion: 1
providers:
  - name: Wazuh
    folder: Wazuh
    type: file
    allowUiUpdates: true
    updateIntervalSeconds: 60
    options:
      path: $GDASH
EOF
python3 - "$HERE/dashboards/wazuh-soc.json" "$GDASH/wazuh-soc.json" "${SOC_URL:-http://127.0.0.1:8080}" "${NO_BACKEND:-}" <<'PY'
import json, sys
src, dst, soc_url, no_backend = sys.argv[1:]
d = json.load(open(src))
d.pop("__requires", None)
for v in d["templating"]["list"]:
    if v["name"] == "soc_url":
        v["query"] = soc_url; v["current"] = {"text": soc_url, "value": soc_url}
if no_backend == "1":   # drop the backend row and its panels
    keep, skipping = [], False
    for p in d["panels"]:
        if p["type"] == "row":
            skipping = "backend" in p["title"]
        if not skipping:
            keep.append(p)
    d["panels"] = keep
    d["templating"]["list"] = [v for v in d["templating"]["list"] if v["name"] not in ("api", "soc_url")]
json.dump(d, open(dst, "w"), indent=2)
PY
chown -R root:grafana "$GDASH"; chmod 750 "$GDASH"; chmod 640 "$GDASH/wazuh-soc.json"
ok "Dashboard: $GDASH/wazuh-soc.json (folder 'Wazuh')"

# ------------------------------------------------------------------ fresh install: HTTPS + admin password
ADMIN_PW=""
if [ $FRESH = 1 ]; then
  step "Securing the new Grafana"
  mkdir -p /etc/grafana/tls
  if [ -f /etc/wazuh-soc-dashboard/tls/server.crt ]; then
    cp /etc/wazuh-soc-dashboard/tls/server.crt /etc/wazuh-soc-dashboard/tls/server.key /etc/grafana/tls/
  else
    openssl req -x509 -nodes -newkey rsa:3072 -days 825 -sha256 -keyout /etc/grafana/tls/server.key \
      -out /etc/grafana/tls/server.crt -subj "/CN=$(hostname)" 2>/dev/null
  fi
  chown -R root:grafana /etc/grafana/tls; chmod 750 /etc/grafana/tls; chmod 640 /etc/grafana/tls/*
  sed -i '/^GF_SERVER_\|^GF_ANALYTICS_\|^GF_SECURITY_\|^GF_USERS_ALLOW_SIGN_UP/d' /etc/default/grafana-server
  cat >> /etc/default/grafana-server <<EOF
GF_SERVER_PROTOCOL=https
GF_SERVER_HTTP_PORT=$GRAFANA_PORT
GF_SERVER_CERT_FILE=/etc/grafana/tls/server.crt
GF_SERVER_CERT_KEY=/etc/grafana/tls/server.key
GF_USERS_ALLOW_SIGN_UP=false
GF_SECURITY_COOKIE_SECURE=true
GF_SECURITY_DISABLE_GRAVATAR=true
GF_ANALYTICS_REPORTING_ENABLED=false
GF_ANALYTICS_CHECK_FOR_UPDATES=false
EOF
  # initial admin password is applied when Grafana creates its database on first start; removed from disk after
  ADMIN_PW=$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-20)
  echo "GF_SECURITY_ADMIN_PASSWORD=$ADMIN_PW" >> /etc/default/grafana-server
  chmod 640 /etc/default/grafana-server; chown root:grafana /etc/default/grafana-server
  ok "HTTPS on port $GRAFANA_PORT, sign-up disabled, random admin password"
fi

# ------------------------------------------------------------------ start + test
step "Starting Grafana"
systemctl daemon-reload; systemctl enable -q grafana-server; systemctl restart grafana-server
PROTO=$(sed -n 's/^GF_SERVER_PROTOCOL=//p' /etc/default/grafana-server | tail -1); PROTO=${PROTO:-http}
PORT=$(sed -n 's/^GF_SERVER_HTTP_PORT=//p' /etc/default/grafana-server | tail -1)
PORT=${PORT:-$(sed -n 's/^[[:space:]]*http_port[[:space:]]*=[[:space:]]*//p' /etc/grafana/grafana.ini 2>/dev/null | tail -1)}; PORT=${PORT:-3000}
for _ in $(seq 1 40); do curl -sk "$PROTO://127.0.0.1:$PORT/api/health" | grep -q '"database": *"ok"' && break; sleep 1; done
curl -sk "$PROTO://127.0.0.1:$PORT/api/health" | grep -q ok && ok "Grafana up on $PROTO://127.0.0.1:$PORT" \
  || { err "Grafana did not start: sudo journalctl -u grafana-server -n 50"; exit 1; }
sed -i '/^GF_SECURITY_ADMIN_PASSWORD=/d' /etc/default/grafana-server   # already stored (hashed) in grafana.db
if [ -n "$ADMIN_PW" ]; then
  for uid in wazuh-indexer wazuh-soc-backend; do
    [ $uid = wazuh-soc-backend ] && [ "${NO_BACKEND:-}" = 1 ] && continue
    r=$(curl -sk -u "admin:$ADMIN_PW" "$PROTO://127.0.0.1:$PORT/api/datasources/uid/$uid/health" || true)
    if grep -q '"status":"OK"' <<<"$r"; then ok "Data source $uid: OK"; else warn "Data source $uid: $(head -c 200 <<<"$r")"; fi
  done
else
  echo "  Test the data sources in Grafana: Connections > Data sources > 'Wazuh indexer' > Save & test"
fi
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then ufw allow "$PORT/tcp" >/dev/null; ok "ufw: $PORT/tcp open"; fi

step "Done"
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo "  Dashboard: $PROTO://${IP:-SERVER_IP}:$PORT/d/wazuh-soc"
[ -n "$ADMIN_PW" ] && { echo "  Login:     admin"; echo "  Password:  $ADMIN_PW   <- save this now (change it in Grafana: Profile > Change password)"; }
exit 0
