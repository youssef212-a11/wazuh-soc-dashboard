#!/usr/bin/env bash
# Publish the dashboard under a URL path on port 443, e.g. https://SERVER_IP/wazuh
#
#   sudo ./deploy/setup-path.sh                 # https://SERVER/wazuh
#   sudo PATH_PREFIX=/soc ./deploy/setup-path.sh
#   sudo ./deploy/setup-path.sh --remove
#
# Detects what owns port 443:
#   * nothing      -> creates an nginx HTTPS site on 443 for the dashboard
#   * nginx        -> adds "/wazuh" to that existing site (e.g. OpenCTI behind nginx), with a backup
#   * other/Docker -> stops and explains the options (it cannot route paths for another program)
set -euo pipefail

APP=wazuh-soc-dashboard
PREFIX=${PATH_PREFIX:-/wazuh}; PREFIX=/${PREFIX#/}; PREFIX=${PREFIX%/}
PORT=443
SNIPPET=/etc/nginx/snippets/$APP-path.conf
OWN_SITE=/etc/nginx/sites-available/$APP-443
TLS_DIR=/etc/$APP/tls
BACKUP_DIR=/etc/$APP/nginx-backups
INCLUDE_LINE="include $SNIPPET;  # $APP"

ok()  { printf '\033[32m✔\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m!\033[0m %s\n' "$*"; }
err() { printf '\033[31m✘\033[0m %s\n' "$*" >&2; }
[ "$(id -u)" -eq 0 ] || { err "Run with sudo."; exit 1; }
command -v nginx >/dev/null || { err "nginx not installed (run deploy/install.sh first)."; exit 1; }
[[ $PREFIX =~ ^/[A-Za-z0-9._-]+$ ]] || { err "PATH_PREFIX must look like /wazuh"; exit 1; }

reload_or_restore() {  # $1 = file to restore on failure (optional), $2 = its backup
  if nginx -t 2>/tmp/$APP-nginx.err; then
    systemctl reload nginx 2>/dev/null || nginx -s reload
    sleep 2   # reload is asynchronous; let nginx bind/release ports before anything checks them
    return 0
  fi
  err "nginx config test failed:"; cat /tmp/$APP-nginx.err
  if [ -n "${1:-}" ] && [ -f "${2:-}" ]; then cp -p "$2" "$1"; warn "Restored $1 from backup"; fi
  return 1
}

# ------------------------------------------------------------------ remove
if [ "${1:-}" = "--remove" ]; then
  rm -f /etc/nginx/sites-enabled/$APP-443 "$OWN_SITE" "$SNIPPET"
  for f in $(grep -Rl "# $APP" /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null || true); do
    sed -i "\|# $APP\$|d" "$(readlink -f "$f")"; ok "Removed include from $f"; done
  reload_or_restore && ok "Removed https://…$PREFIX"
  exit 0
fi

# ------------------------------------------------------------------ app port
APP_PORT=$(grep -oP -- '--port \K[0-9]+' /etc/systemd/system/$APP.service 2>/dev/null || echo 8080)
curl -fs "http://127.0.0.1:$APP_PORT/healthz" >/dev/null || {
  err "Dashboard is not running on 127.0.0.1:$APP_PORT. Check: sudo systemctl status $APP"; exit 1; }
ok "Dashboard app running on 127.0.0.1:$APP_PORT"

# ------------------------------------------------------------------ snippet (the /wazuh route)
mkdir -p /etc/nginx/snippets
cat > "$SNIPPET" <<EOF
# Wazuh SOC Dashboard at $PREFIX/ (managed by deploy/setup-path.sh)
location = $PREFIX { return 301 $PREFIX/; }
location ^~ $PREFIX/ {
    proxy_pass http://127.0.0.1:$APP_PORT/;
    proxy_set_header Host \$host;
    proxy_set_header X-Forwarded-For \$remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-Prefix $PREFIX;
    proxy_read_timeout 60s;
    client_max_body_size 16k;
}
EOF
ok "Route written: $SNIPPET"

# ------------------------------------------------------------------ who owns 443?
OWNER=$(ss -ltnpH "sport = :$PORT" 2>/dev/null | grep -oP 'users:\(\("\K[^"]+' | sort -u | head -1 || true)
DOCKER_443=""
command -v docker >/dev/null && DOCKER_443=$(docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E "(:|^)$PORT->" || true)
[ -n "$DOCKER_443" ] && OWNER=docker

case "$OWNER" in
"")
  # ---- port free: own HTTPS site on 443
  [ -f "$TLS_DIR/server.crt" ] || { err "TLS cert not found in $TLS_DIR (run deploy/install.sh first)."; exit 1; }
  cat > "$OWN_SITE" <<EOF
# Wazuh SOC Dashboard on port 443 at $PREFIX/ (managed by deploy/setup-path.sh)
server {
    listen $PORT ssl;
    listen [::]:$PORT ssl;
    server_name _;
    ssl_certificate     $TLS_DIR/server.crt;
    ssl_certificate_key $TLS_DIR/server.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;
    location = / { return 302 $PREFIX/; }
    $INCLUDE_LINE
}
EOF
  [ -f /proc/net/if_inet6 ] || sed -i '/listen \[::\]/d' "$OWN_SITE"
  ln -sf "$OWN_SITE" /etc/nginx/sites-enabled/$APP-443
  reload_or_restore || { rm -f /etc/nginx/sites-enabled/$APP-443; exit 1; }
  ok "nginx now serves port $PORT for the dashboard"
  ;;
nginx)
  # ---- existing nginx site on 443 (e.g. OpenCTI): add the route to it
  mapfile -t FILES < <(grep -RlE "listen[^;]*[^0-9]$PORT([^0-9]|$)" /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null \
                        | while read -r f; do readlink -f "$f"; done | sort -u | grep -v "$OWN_SITE" || true)
  if [ ${#FILES[@]} -eq 0 ]; then err "nginx listens on $PORT but no site file was found in sites-enabled/ or conf.d/."; exit 1; fi
  if [ ${#FILES[@]} -gt 1 ]; then
    echo "Several nginx sites use port $PORT:"; i=1; for f in "${FILES[@]}"; do echo "  $i) $f"; i=$((i+1)); done
    read -rp "Add $PREFIX to which one? [1]: " n; TARGET=${FILES[$(( ${n:-1} - 1 ))]}
  else TARGET=${FILES[0]}; fi
  if grep -q "# $APP" "$TARGET"; then ok "$TARGET already includes the route"; reload_or_restore; else
    echo "Port $PORT is served by nginx site: $TARGET"
    grep -nE "server_name|listen" "$TARGET" | sed 's/^/    /'
    if [ "${ASSUME_YES:-}" != 1 ]; then read -rp "Add $PREFIX to this site? A backup is kept. [y/N]: " a; [[ $a =~ ^[Yy] ]] || exit 1; fi
    mkdir -p "$BACKUP_DIR"; BAK=$BACKUP_DIR/$(basename "$TARGET").$(date +%Y%m%d%H%M%S).bak
    cp -p "$TARGET" "$BAK"
    # insert the include once into every server{} block that listens on 443
    python3 - "$TARGET" "$PORT" "$INCLUDE_LINE" <<'PY'
import re, sys
path, port, inc = sys.argv[1], sys.argv[2], sys.argv[3]
src = open(path).read()
out, i, n = [], 0, 0
for m in re.finditer(r'(?m)^[ \t]*server\s*\{', src):
    start = m.end()
    if start < i:
        continue
    depth, j = 1, start
    while j < len(src) and depth:
        depth += {'{': 1, '}': -1}.get(src[j], 0); j += 1
    body = src[start:j]
    if re.search(rf'(?m)^\s*listen[^;#]*\b{port}\b', body):
        out.append(src[i:start] + f"\n    {inc}")
        i = start; n += 1
out.append(src[i:])
open(path, "w").write("".join(out))
print(f"    added route to {n} server block(s)")
PY
    reload_or_restore "$TARGET" "$BAK" || exit 1
    ok "Added $PREFIX to $TARGET (backup: $BAK)"
  fi
  ;;
docker)
  err "Port $PORT is published by a Docker container:"; echo "    $DOCKER_443"
  cat <<EOF
  nginx cannot add $PREFIX in front of a container that owns port $PORT. Options:
   1) Use the dashboard on its own port instead (simplest), e.g. https://SERVER:10443
   2) Move that container to another port (e.g. "8443:443" in its compose file), re-run this script,
      and add a location for it in $OWN_SITE.
EOF
  exit 1 ;;
*)
  err "Port $PORT is used by '$OWNER', not nginx."
  if [ "$OWNER" = node ] && [ -d /usr/share/wazuh-dashboard ]; then
    cat <<EOF
  This is the official Wazuh dashboard. To put both behind nginx on 443:
   1) In /etc/wazuh-dashboard/opensearch_dashboards.yml set:  server.port: 5602   and  server.host: 127.0.0.1
      then: sudo systemctl restart wazuh-dashboard
   2) Re-run this script (443 is then free), and add to $OWN_SITE:
        location / { proxy_pass https://127.0.0.1:5602; proxy_ssl_verify off; proxy_set_header Host \$host; }
      (replace the "location = /" redirect line)
  Or simply use the dashboard on its own port, e.g. https://SERVER:10443
EOF
  else
    echo "  Free port $PORT from '$OWNER', or use the dashboard on its own port (e.g. https://SERVER:10443)."
  fi
  exit 1 ;;
esac

# ------------------------------------------------------------------ firewall + test
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then ufw allow $PORT/tcp >/dev/null; ok "ufw: $PORT/tcp open"; fi
H=$(curl -sk -D- -o /dev/null "https://127.0.0.1$PREFIX/" | tr -d '\r')
if grep -qi 'realm="soc-dashboard"' <<<"$H"; then ok "https://127.0.0.1$PREFIX/ answers with the dashboard login"
else warn "Unexpected answer from https://127.0.0.1$PREFIX/:"; head -5 <<<"$H" | sed 's/^/    /'; fi
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo; echo "  Open: https://${IP:-SERVER_IP}$PREFIX"
