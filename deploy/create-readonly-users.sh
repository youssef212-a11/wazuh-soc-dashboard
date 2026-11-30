#!/usr/bin/env bash
# Create least-privilege Wazuh accounts for the SOC dashboard and write them into its config.
#
#   sudo ./deploy/create-readonly-users.sh
#
# Creates:
#   * Indexer user  "socdash_ro"  - role "socdash_ro": read on wazuh-alerts-* and wazuh-states-vulnerabilities-*
#   * Wazuh API user "socdash"    - built-in "readonly" role
# Uses your ADMIN credentials once (not stored). Safe to re-run: existing users get a new password.
set -euo pipefail
ENV_FILE=/etc/wazuh-soc-dashboard/dashboard.env
API_URL=${WAZUH_API_URL:-https://127.0.0.1:55000}
IDX_URL=${WAZUH_INDEXER_URL:-https://127.0.0.1:9200}
IDX_RO_USER=socdash_ro
API_RO_USER=socdash

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }
command -v curl >/dev/null && command -v python3 >/dev/null || { echo "Needs curl and python3."; exit 1; }
if [ -f "$ENV_FILE" ]; then  # read only the two URLs (no shell sourcing of password lines)
  v=$(sed -n 's/^WAZUH_API_URL=//p' "$ENV_FILE"); API_URL=${v:-$API_URL}
  v=$(sed -n 's/^WAZUH_INDEXER_URL=//p' "$ENV_FILE"); IDX_URL=${v:-$IDX_URL}
fi

read -rp  "Wazuh API URL [$API_URL]: " v; API_URL=${v:-$API_URL}
read -rp  "Wazuh API admin user [wazuh-wui]: " API_ADMIN; API_ADMIN=${API_ADMIN:-wazuh-wui}
read -rsp "Wazuh API admin password: " API_ADMIN_PW; echo
read -rp  "Indexer URL [$IDX_URL]: " v; IDX_URL=${v:-$IDX_URL}
read -rp  "Indexer admin user [admin]: " IDX_ADMIN; IDX_ADMIN=${IDX_ADMIN:-admin}
read -rsp "Indexer admin password: " IDX_ADMIN_PW; echo

CURL=(curl -sS --max-time 20)
case "${INSECURE:-}" in 1|true) CURL+=(-k) ;; esac   # INSECURE=1 for self-signed certs you have not copied locally
[ -f /etc/wazuh-indexer/certs/root-ca.pem ] && IDX_CURL=("${CURL[@]}" --cacert /etc/wazuh-indexer/certs/root-ca.pem) || IDX_CURL=("${CURL[@]}" -k)
API_CURL=("${CURL[@]}" -k)  # API uses a self-signed cert by default; admin creds go only to the URL you typed

# Passwords that satisfy both Wazuh API and indexer policies (upper, lower, digit, symbol, 8-64 chars)
genpw() { python3 -c 'import secrets,string;a=string.ascii_letters+string.digits;print("".join(secrets.choice(a) for _ in range(20))+secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ")+secrets.choice("abcdefghijkmnpqrstuvwxyz")+secrets.choice("23456789")+secrets.choice(".*+?-"))'; }
IDX_RO_PW=$(genpw); API_RO_PW=$(genpw)
json() { python3 -c "import json,sys; print(json.dumps($1))"; }
check() { python3 -c "import json,sys
d=json.load(sys.stdin)
ok=('error' not in d or d.get('error')==0) and d.get('status','OK') not in ('BAD_REQUEST','FORBIDDEN','UNAUTHORIZED','error')
print('   ', d.get('message') or d.get('status') or 'ok'); sys.exit(0 if ok else 1)"; }

echo; echo "== Indexer: role + user + mapping"
"${IDX_CURL[@]}" -u "$IDX_ADMIN:$IDX_ADMIN_PW" -H 'Content-Type: application/json' -X PUT "$IDX_URL/_plugins/_security/api/roles/$IDX_RO_USER" \
  -d '{"description":"Read-only access for the SOC dashboard","cluster_permissions":["cluster_composite_ops_ro","cluster:monitor/main"],"index_permissions":[{"index_patterns":["wazuh-alerts-*","wazuh-states-vulnerabilities-*"],"allowed_actions":["read","indices:admin/mappings/get","indices:admin/resolve/index"]}]}' | check
"${IDX_CURL[@]}" -u "$IDX_ADMIN:$IDX_ADMIN_PW" -H 'Content-Type: application/json' -X PUT "$IDX_URL/_plugins/_security/api/internalusers/$IDX_RO_USER" \
  -d "$(json "{'password': '$IDX_RO_PW', 'description': 'SOC dashboard (read-only)'}")" | check
"${IDX_CURL[@]}" -u "$IDX_ADMIN:$IDX_ADMIN_PW" -H 'Content-Type: application/json' -X PUT "$IDX_URL/_plugins/_security/api/rolesmapping/$IDX_RO_USER" \
  -d "{\"users\":[\"$IDX_RO_USER\"]}" | check

echo "== Wazuh API: user with the built-in 'readonly' role"
TOKEN=$("${API_CURL[@]}" -u "$API_ADMIN:$API_ADMIN_PW" -X POST "$API_URL/security/user/authenticate?raw=true")
[ ${#TOKEN} -gt 50 ] || { echo "    API login failed: $TOKEN"; exit 1; }
H=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json')
UID_=$("${API_CURL[@]}" "${H[@]}" "$API_URL/security/users?search=$API_RO_USER" | python3 -c "import json,sys;print(next((str(u['id']) for u in json.load(sys.stdin)['data']['affected_items'] if u['username']=='$API_RO_USER'),''))")
if [ -z "$UID_" ]; then
  UID_=$("${API_CURL[@]}" "${H[@]}" -X POST "$API_URL/security/users" -d "$(json "{'username':'$API_RO_USER','password':'$API_RO_PW'}")" \
    | python3 -c "import json,sys;d=json.load(sys.stdin);print(d['data']['affected_items'][0]['id']) if d['data']['affected_items'] else sys.exit(d.get('message') or str(d))")
  echo "    created user id $UID_"
else
  "${API_CURL[@]}" "${H[@]}" -X PUT "$API_URL/security/users/$UID_" -d "$(json "{'password':'$API_RO_PW'}")" | check
  echo "    existing user id $UID_: password rotated"
fi
RID=$("${API_CURL[@]}" "${H[@]}" "$API_URL/security/roles?search=readonly&limit=50" | python3 -c "import json,sys;print(next(str(r['id']) for r in json.load(sys.stdin)['data']['affected_items'] if r['name']=='readonly'))")
"${API_CURL[@]}" "${H[@]}" -X POST "$API_URL/security/users/$UID_/roles?role_ids=$RID" | check || true

echo "== Updating $ENV_FILE"
if [ -f "$ENV_FILE" ]; then
  python3 - "$ENV_FILE" "$API_RO_USER" "$API_RO_PW" "$IDX_RO_USER" "$IDX_RO_PW" <<'PY'
import sys, re
path, au, ap, iu, ip = sys.argv[1:]
s = open(path).read()
for k, v in {"WAZUH_API_USER": au, "WAZUH_API_PASSWORD": ap, "WAZUH_INDEXER_USER": iu, "WAZUH_INDEXER_PASSWORD": ip}.items():
    s = re.sub(rf"^{k}=.*$", lambda m: f"{k}={v}", s, flags=re.M) if re.search(rf"^{k}=", s, re.M) else s + f"\n{k}={v}\n"
open(path, "w").write(s)
PY
  systemctl restart wazuh-soc-dashboard 2>/dev/null && echo "    dashboard restarted with read-only accounts" || true
else
  echo "    $ENV_FILE not found - put these into your config:"
  echo "    WAZUH_API_USER=$API_RO_USER  WAZUH_API_PASSWORD=$API_RO_PW"
  echo "    WAZUH_INDEXER_USER=$IDX_RO_USER  WAZUH_INDEXER_PASSWORD=$IDX_RO_PW"
fi
echo "Done. The two 'administrator account' warnings in the Security posture panel should now be gone."
