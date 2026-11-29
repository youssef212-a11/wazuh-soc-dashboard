#!/usr/bin/env bash
# Wazuh SOC Dashboard - installer for Ubuntu 22.04 / 24.04 (native: Python venv + systemd + nginx TLS)
#
#   sudo ./deploy/install.sh                 # interactive
#   sudo ./deploy/install.sh --demo          # demo data only, no Wazuh needed
#   sudo ./deploy/install.sh --uninstall
#
# Non-interactive: export WAZUH_API_URL, WAZUH_API_USER, WAZUH_API_PASSWORD, WAZUH_INDEXER_URL,
# WAZUH_INDEXER_USER, WAZUH_INDEXER_PASSWORD (and optionally HTTPS_PORT, NO_NGINX=1) before running.
set -euo pipefail

APP=wazuh-soc-dashboard
SVC_USER=socdash
APP_DIR=/opt/$APP
CONF_DIR=/etc/$APP
ENV_FILE=$CONF_DIR/dashboard.env
HTTPS_PORT=${HTTPS_PORT:-8443}     # 443 is usually taken by the official Wazuh dashboard
APP_PORT=8080                      # loopback only
SRC_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DEMO=0; UNINSTALL=0; NO_NGINX=${NO_NGINX:-0}

for a in "$@"; do case $a in
  --demo) DEMO=1 ;; --uninstall) UNINSTALL=1 ;; --no-nginx) NO_NGINX=1 ;;
  -h|--help) sed -n 2,10p "$0"; exit 0 ;; *) echo "unknown option $a"; exit 1 ;; esac; done

c_ok()  { printf '\033[32m✔\033[0m %s\n' "$*"; }
c_warn(){ printf '\033[33m!\033[0m %s\n' "$*"; }
c_err() { printf '\033[31m✘\033[0m %s\n' "$*" >&2; }
step()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
has_systemd() { [ -d /run/systemd/system ]; }
ask() {  # ask VAR "prompt" default [secret]
  local var=$1 prompt=$2 def=${3:-} secret=${4:-} val
  if [ -n "${!var:-}" ]; then return; fi
  if [ ! -t 0 ]; then printf -v "$var" '%s' "$def"; return; fi
  if [ -n "$secret" ]; then read -rsp "$prompt: " val; echo; else read -rp "$prompt [${def}]: " val; fi
  printf -v "$var" '%s' "${val:-$def}"
}
is_loopback() { [[ $1 =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:|/|$) ]]; }

[ "$(id -u)" -eq 0 ] || { c_err "Run with sudo."; exit 1; }

# ------------------------------------------------------------------ uninstall
if [ $UNINSTALL -eq 1 ]; then
  step "Uninstalling"
  has_systemd && { systemctl disable --now $APP 2>/dev/null || true; }
  rm -f /etc/systemd/system/$APP.service /etc/nginx/sites-enabled/$APP /etc/nginx/sites-available/$APP
  has_systemd && systemctl daemon-reload || true
  command -v nginx >/dev/null && nginx -t 2>/dev/null && { systemctl reload nginx 2>/dev/null || true; }
  rm -rf "$APP_DIR"
  c_ok "Removed service, nginx site and $APP_DIR"
  c_warn "Kept config and certificates in $CONF_DIR (delete manually if no longer needed)"
  exit 0
fi

# ------------------------------------------------------------------ checks
step "Checking system"
. /etc/os-release
[ "${ID:-}" = ubuntu ] || c_warn "This script targets Ubuntu; detected ${PRETTY_NAME:-unknown}. Continuing."
[ -f "$SRC_DIR/app.py" ] && [ -d "$SRC_DIR/static" ] || { c_err "Run from the extracted project folder (app.py not found in $SRC_DIR)."; exit 1; }

step "Installing OS packages"
export DEBIAN_FRONTEND=noninteractive
PKGS="python3 python3-venv python3-pip curl openssl ca-certificates"
[ "$NO_NGINX" = 1 ] || PKGS="$PKGS nginx"
apt-get update -qq
# shellcheck disable=SC2086
apt-get install -y -qq $PKGS >/dev/null
# dependencies need Python 3.11+: Ubuntu 24.04 has 3.12; on 22.04 use Ubuntu's python3.11 package
PY=python3
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  apt-get install -y -qq python3.11 python3.11-venv >/dev/null 2>&1 || {
    c_err "Python 3.11+ required (found $(python3 -V)) and python3.11 could not be installed. Use the Docker method."; exit 1; }
  PY=python3.11
fi
c_ok "$($PY -V), packages installed"

# ------------------------------------------------------------------ app files
step "Installing application to $APP_DIR"
id $SVC_USER >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin $SVC_USER
mkdir -p "$APP_DIR" "$CONF_DIR/certs" "$CONF_DIR/tls"
rm -rf "$APP_DIR/static"
cp "$SRC_DIR/app.py" "$SRC_DIR/requirements.txt" "$APP_DIR/"
cp -r "$SRC_DIR/static" "$APP_DIR/static"
if [ -x "$APP_DIR/venv/bin/python" ] && ! "$APP_DIR/venv/bin/python" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  rm -rf "$APP_DIR/venv"; fi
[ -d "$APP_DIR/venv" ] || $PY -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install -q --upgrade pip
"$APP_DIR/venv/bin/pip" install -q -r "$APP_DIR/requirements.txt"
chown -R root:root "$APP_DIR"; chmod -R go-w "$APP_DIR"
c_ok "Code and Python dependencies installed (owned by root, read-only to the service)"

# ------------------------------------------------------------------ configuration
step "Configuration"
if [ -f "$ENV_FILE" ]; then
  c_ok "Keeping existing $ENV_FILE"
  NEW_LOGIN=""
else
  DASH_PW=$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-24)
  NEW_LOGIN=1
  if [ $DEMO -eq 1 ]; then
    cat > "$ENV_FILE" <<EOF
DEMO_MODE=true
DASHBOARD_USER=soc
DASHBOARD_PASSWORD=$DASH_PW
FORWARDED_ALLOW_IPS=127.0.0.1
EOF
  else
    echo "Enter the Wazuh connection details (defaults = Wazuh all-in-one on this server)."
    ask WAZUH_API_URL        "Wazuh API URL"            "https://127.0.0.1:55000"
    ask WAZUH_API_USER       "Wazuh API user (read-only recommended)" "wazuh-wui"
    ask WAZUH_API_PASSWORD   "Wazuh API password" "" secret
    ask WAZUH_INDEXER_URL    "Wazuh indexer URL"        "https://127.0.0.1:9200"
    ask WAZUH_INDEXER_USER   "Indexer user (read-only recommended)" "admin"
    ask WAZUH_INDEXER_PASSWORD "Indexer password" "" secret
    [ -n "$WAZUH_API_PASSWORD" ] && [ -n "$WAZUH_INDEXER_PASSWORD" ] || { c_err "Passwords are required."; exit 1; }

    # --- TLS trust: find Wazuh's certificates (all-in-one paths) or accept a path
    IDX_CA=""; API_CA=""
    for f in /etc/wazuh-indexer/certs/root-ca.pem /etc/wazuh-dashboard/certs/root-ca.pem "${INDEXER_CA_FILE:-}"; do
      [ -n "$f" ] && [ -f "$f" ] && { cp "$f" "$CONF_DIR/certs/root-ca.pem"; IDX_CA=$CONF_DIR/certs/root-ca.pem; break; }; done
    for f in /var/ossec/api/configuration/ssl/server.crt "${API_CA_FILE:-}"; do
      [ -n "$f" ] && [ -f "$f" ] && { cp "$f" "$CONF_DIR/certs/api-server.crt"; API_CA=$CONF_DIR/certs/api-server.crt; break; }; done
    if [ -z "$IDX_CA" ]; then ask INDEXER_CA_FILE "Path to Wazuh root-ca.pem (copy it from the Wazuh server; empty = skip)" ""
      [ -n "$INDEXER_CA_FILE" ] && [ -f "$INDEXER_CA_FILE" ] && { cp "$INDEXER_CA_FILE" "$CONF_DIR/certs/root-ca.pem"; IDX_CA=$CONF_DIR/certs/root-ca.pem; }; fi

    # verify each connection with its CA; fall back to "false" ONLY for loopback URLs
    tls_setting() {  # url cafile user pass path -> echoes setting
      local url=$1 ca=$2 user=$3 pass=$4 path=$5
      if [ -n "$ca" ] && curl -sS -o /dev/null --max-time 10 --cacert "$ca" -u "$user:$pass" "$url$path" 2>/dev/null; then echo "$ca"; return; fi
      if curl -sS -o /dev/null --max-time 10 -u "$user:$pass" "$url$path" 2>/dev/null; then echo true; return; fi
      if is_loopback "$url"; then echo false; else echo "${ca:-true}"; fi
    }
    API_TLS=$(tls_setting "$WAZUH_API_URL" "$API_CA" "$WAZUH_API_USER" "$WAZUH_API_PASSWORD" "/security/user/authenticate")
    IDX_TLS=$(tls_setting "$WAZUH_INDEXER_URL" "$IDX_CA" "$WAZUH_INDEXER_USER" "$WAZUH_INDEXER_PASSWORD" "/")

    umask 077
    cat > "$ENV_FILE" <<EOF
# Wazuh SOC Dashboard configuration (generated $(date -u +%F))
WAZUH_API_URL=$WAZUH_API_URL
WAZUH_API_USER=$WAZUH_API_USER
WAZUH_API_PASSWORD=$WAZUH_API_PASSWORD
WAZUH_API_VERIFY_TLS=$API_TLS
WAZUH_INDEXER_URL=$WAZUH_INDEXER_URL
WAZUH_INDEXER_USER=$WAZUH_INDEXER_USER
WAZUH_INDEXER_PASSWORD=$WAZUH_INDEXER_PASSWORD
WAZUH_INDEXER_VERIFY_TLS=$IDX_TLS
WAZUH_ALERTS_INDEX=wazuh-alerts-*
WAZUH_VULN_INDEX=wazuh-states-vulnerabilities-*
DASHBOARD_USER=soc
DASHBOARD_PASSWORD=$DASH_PW
FORWARDED_ALLOW_IPS=127.0.0.1
CACHE_TTL_SECONDS=15
EOF
    umask 022
    c_ok "API TLS verification: $API_TLS"
    c_ok "Indexer TLS verification: $IDX_TLS"
    [ "$API_TLS" = false ] || [ "$IDX_TLS" = false ] && c_warn "Certificate check is off for a localhost connection (shown as 'low' in the dashboard's Security posture panel)."
  fi
fi
chown root:$SVC_USER "$ENV_FILE"; chmod 640 "$ENV_FILE"
chown -R root:$SVC_USER "$CONF_DIR/certs"; chmod 750 "$CONF_DIR/certs"; find "$CONF_DIR/certs" -type f -exec chmod 640 {} +
c_ok "Config: $ENV_FILE (mode 640, readable only by root and $SVC_USER)"

# ------------------------------------------------------------------ connectivity test
if ! grep -q '^DEMO_MODE=true' "$ENV_FILE"; then
  step "Testing connection to Wazuh"
  if ( cd "$APP_DIR" && ENV_FILE="$ENV_FILE" "$APP_DIR/venv/bin/python" - <<'PY'
import asyncio, os, sys
# load KEY=VALUE literally (like systemd's EnvironmentFile), no shell expansion of passwords
for line in open(os.environ["ENV_FILE"]):
    if "=" in line and not line.lstrip().startswith("#"):
        k, v = line.rstrip("\n").split("=", 1)
        os.environ[k.strip()] = v
import app
async def main():
    try:
        m = await app.live_manager(); print("  API OK      - Wazuh", m["version"])
    except Exception as e:
        print("  API FAILED  -", type(e).__name__, str(e)[:200]); return 1
    try:
        await app.idx.search(app.ALERTS_INDEX, {"size": 0, "query": {"match_all": {}}}); print("  Indexer OK")
    except Exception as e:
        print("  Indexer FAILED -", type(e).__name__, str(e)[:200]); return 1
    return 0
sys.exit(asyncio.run(main()))
PY
  ); then c_ok "Wazuh reachable"; else c_warn "Fix the values in $ENV_FILE, then: sudo systemctl restart $APP"; fi
fi

# ------------------------------------------------------------------ systemd
step "systemd service"
cat > /etc/systemd/system/$APP.service <<EOF
[Unit]
Description=Wazuh SOC Dashboard
After=network-online.target
Wants=network-online.target

[Service]
User=$SVC_USER
Group=$SVC_USER
WorkingDirectory=$APP_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$APP_DIR/venv/bin/uvicorn app:app --host 127.0.0.1 --port $APP_PORT --proxy-headers --no-server-header
Restart=on-failure
RestartSec=5
# hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
MemoryMax=512M
TasksMax=128

[Install]
WantedBy=multi-user.target
EOF
if has_systemd; then
  systemctl daemon-reload
  systemctl enable -q $APP
  systemctl restart $APP
  for _ in $(seq 1 20); do curl -fs "http://127.0.0.1:$APP_PORT/healthz" >/dev/null && break; sleep 1; done
  if curl -fs "http://127.0.0.1:$APP_PORT/healthz" >/dev/null; then c_ok "Service running on 127.0.0.1:$APP_PORT"
  else c_err "Service did not start. Check: sudo journalctl -u $APP -n 50"; exit 1; fi
else
  c_warn "systemd is not running (container?). Start manually:"
  echo "  sudo -u $SVC_USER env \$(grep -v '^#' $ENV_FILE | xargs) $APP_DIR/venv/bin/uvicorn app:app --app-dir $APP_DIR --host 127.0.0.1 --port $APP_PORT"
fi

# ------------------------------------------------------------------ nginx + TLS
if [ "$NO_NGINX" != 1 ]; then
  step "nginx HTTPS reverse proxy on port $HTTPS_PORT"
  if [ ! -f "$CONF_DIR/tls/server.crt" ]; then
    HOST_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
    openssl req -x509 -nodes -newkey rsa:3072 -days 825 -sha256 \
      -keyout "$CONF_DIR/tls/server.key" -out "$CONF_DIR/tls/server.crt" \
      -subj "/CN=$(hostname -f 2>/dev/null || hostname)" \
      -addext "subjectAltName=DNS:$(hostname -f 2>/dev/null || hostname),DNS:localhost${HOST_IP:+,IP:$HOST_IP},IP:127.0.0.1" 2>/dev/null
    chmod 600 "$CONF_DIR/tls/server.key"
    c_ok "Self-signed certificate created (replace $CONF_DIR/tls/server.{crt,key} with a real one any time)"
  fi
  cat > /etc/nginx/sites-available/$APP <<EOF
# Wazuh SOC Dashboard
limit_req_zone \$binary_remote_addr zone=socdash:10m rate=20r/s;
server {
    listen $HTTPS_PORT ssl;
    listen [::]:$HTTPS_PORT ssl;
    http2 on;
    server_name _;
    ssl_certificate     $CONF_DIR/tls/server.crt;
    ssl_certificate_key $CONF_DIR/tls/server.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:socdash_ssl:10m;
    server_tokens off;
    client_max_body_size 16k;
    location / {
        limit_req zone=socdash burst=40 nodelay;
        proxy_pass http://127.0.0.1:$APP_PORT;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 60s;
    }
}
EOF
  # "http2 on;" needs nginx >= 1.25.1 (Ubuntu 24.04 ships 1.24): use the old syntax there
  if ! nginx -V 2>&1 | grep -qE 'nginx/1\.(2[5-9]|[3-9][0-9])'; then
    sed -i -e '/http2 on;/d' -e "s/listen $HTTPS_PORT ssl;/listen $HTTPS_PORT ssl http2;/" -e "s/listen \[::\]:$HTTPS_PORT ssl;/listen [::]:$HTTPS_PORT ssl http2;/" /etc/nginx/sites-available/$APP
  fi
  [ -f /proc/net/if_inet6 ] || sed -i '/listen \[::\]/d' /etc/nginx/sites-available/$APP   # host without IPv6
  ln -sf /etc/nginx/sites-available/$APP /etc/nginx/sites-enabled/$APP
  if nginx -t 2>/tmp/$APP-nginx.err; then
    if has_systemd; then systemctl enable -q nginx; systemctl reload nginx 2>/dev/null || systemctl restart nginx; fi
    c_ok "nginx serving https on port $HTTPS_PORT"
  else
    c_err "nginx config test failed:"; cat /tmp/$APP-nginx.err; rm -f /etc/nginx/sites-enabled/$APP; exit 1
  fi
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "$HTTPS_PORT/tcp" >/dev/null; c_ok "ufw: opened $HTTPS_PORT/tcp"
  fi
fi

# ------------------------------------------------------------------ done
step "Done"
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
if [ "$NO_NGINX" = 1 ]; then echo "  URL:      http://127.0.0.1:$APP_PORT  (local only; add your own TLS proxy)"
else echo "  URL:      https://${IP:-<server-ip>}:$HTTPS_PORT   (self-signed cert: your browser will warn once)"; fi
if [ -n "${NEW_LOGIN:-}" ]; then
  echo "  Login:    soc"
  echo "  Password: $(grep '^DASHBOARD_PASSWORD=' "$ENV_FILE" | cut -d= -f2-)   <- save this now; it is stored in $ENV_FILE"
fi
echo "  Config:   $ENV_FILE    (after editing: sudo systemctl restart $APP)"
echo "  Logs:     sudo journalctl -u $APP -f"
echo "  Check the 'Security posture' panel at the top of the dashboard for remaining configuration issues."
