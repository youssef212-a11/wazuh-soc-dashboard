# Install on Ubuntu

Supported: **Ubuntu 22.04 and 24.04** (server or desktop), on the Wazuh server itself or on a separate machine.

| Method | Best for | What it sets up |
|---|---|---|
| **A. Installer script** (recommended) | Most setups, especially Wazuh all-in-one | Python venv, hardened systemd service, nginx with HTTPS on port **8443**, auto-detected Wazuh certificates |
| **B. Docker** | Hosts that already run Docker | One container behind your own reverse proxy |

Port **8443** is used because the official Wazuh dashboard already uses 443.

---

## Before you start

| You need | Where to find it |
|---|---|
| Wazuh API URL, user and password | Port `55000`. All-in-one default user: `wazuh-wui`. Passwords are in `wazuh-install-files.tar` → `wazuh-passwords.txt` |
| Wazuh indexer URL, user and password | Port `9200`. Default user: `admin` (password in the same file) |
| `root-ca.pem` (separate server only) | On the Wazuh server: `/etc/wazuh-indexer/certs/root-ca.pem` |
| Network access from the dashboard server | To Wazuh on TCP **55000** and **9200** |
| Internet during install | apt and PyPI packages (or use Docker with a prebuilt image) |

To read the all-in-one passwords on the Wazuh server:
```bash
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```

---

## Method A: Installer script (recommended)

### 1. Copy the project to the server
From your PC:
```bash
scp wazuh-soc-dashboard.tar.gz user@SERVER_IP:~
```

On the server:
```bash
tar xzf wazuh-soc-dashboard.tar.gz && cd wazuh-dashboard
```

### 2. Run the installer
```bash
sudo ./deploy/install.sh
```

It asks for the Wazuh URLs, users and passwords. Press Enter to accept the defaults, which are correct for a Wazuh **all-in-one** server (`https://127.0.0.1:55000` and `https://127.0.0.1:9200`).

What it does:

| Step | Result |
|---|---|
| Installs packages | `python3-venv`, `nginx`, `openssl`, `curl` (plus `python3.11` on Ubuntu 22.04) |
| Creates a system user | `socdash` (no shell, no home) |
| Installs the app | `/opt/wazuh-soc-dashboard` (owned by root, read-only to the service) |
| Writes the config | `/etc/wazuh-soc-dashboard/dashboard.env` (mode 640) with a **random dashboard password** |
| Finds the certificates | Copies `/etc/wazuh-indexer/certs/root-ca.pem` and tests each connection. Certificate checking is only turned off for `127.0.0.1` URLs, where traffic never leaves the server |
| Tests the connection | Prints `API OK` / `Indexer OK`, or the exact error |
| Starts the service | `wazuh-soc-dashboard.service`, listening on `127.0.0.1:8080` only, with systemd sandboxing |
| Sets up nginx | HTTPS on **8443** with a self-signed certificate and rate limiting; opens the port in `ufw` if it is active |

At the end it prints:
```
  URL:      https://192.168.1.50:8443
  Login:    soc
  Password: xxxxxxxxxxxxxxxxxxxxxxxx   <- save this now
```

### 3. Open it
Browse to `https://SERVER_IP:8443`. The browser warns once because of the self-signed certificate. Then log in as `soc`.

### 4. Switch to read-only Wazuh accounts (recommended)
The *Security posture* panel at the top of the dashboard warns while admin accounts are in use. To fix it:
```bash
sudo ./deploy/create-readonly-users.sh
```
It asks for the admin credentials **once** (they are not stored) and then:
- creates indexer user `socdash_ro`, with read access only to `wazuh-alerts-*` and `wazuh-states-vulnerabilities-*`;
- creates API user `socdash` with Wazuh's built-in `readonly` role;
- writes both into the config with random passwords and restarts the dashboard.

### Options

| Command | Purpose |
|---|---|
| `sudo ./deploy/install.sh --demo` | Try it with generated data and no Wazuh |
| `sudo HTTPS_PORT=9443 ./deploy/install.sh` | Use a different HTTPS port |
| `sudo ./deploy/install.sh --no-nginx` | Skip nginx if you have your own reverse proxy (the app stays on `127.0.0.1:8080`) |
| `sudo ./deploy/install.sh` (again) | Upgrade the code and keep the existing config |
| `sudo ./deploy/install.sh --uninstall` | Remove the app, service and nginx site (keeps `/etc/wazuh-soc-dashboard`) |

Non-interactive install, for automation:
```bash
sudo WAZUH_API_URL=https://10.0.0.5:55000 WAZUH_API_USER=socdash WAZUH_API_PASSWORD='...' \
     WAZUH_INDEXER_URL=https://10.0.0.5:9200 WAZUH_INDEXER_USER=socdash_ro WAZUH_INDEXER_PASSWORD='...' \
     INDEXER_CA_FILE=/root/root-ca.pem ./deploy/install.sh
```

### Serve it at `https://SERVER_IP/wazuh` (port 443, next to other apps)
```bash
sudo ./deploy/setup-path.sh
```
The script checks what owns port 443 and acts accordingly:

| Port 443 is used by | What the script does |
|---|---|
| Nothing | Creates an nginx HTTPS site on 443 and redirects `/` to `/wazuh/` |
| **nginx** (e.g. OpenCTI or another app behind nginx) | Adds only `/wazuh` to that site, after asking you. A backup goes to `/etc/wazuh-soc-dashboard/nginx-backups/`. The other app's pages are not changed |
| A Docker container | Stops and explains the options (nginx can't route paths for a container that owns 443) |
| The official Wazuh dashboard (`node`) | Stops and shows how to move it behind nginx, or use a separate port |

Use a different path with `sudo PATH_PREFIX=/soc ./deploy/setup-path.sh`, and undo with `sudo ./deploy/setup-path.sh --remove`. The dashboard also stays available on its own port (e.g. `:8443`).

---

## Method B: Docker

Install Docker:
```bash
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2
```

Set up the config and certificate:
```bash
cd wazuh-dashboard && cp .env.example .env && mkdir -p certs
```
```bash
sudo cp /etc/wazuh-indexer/certs/root-ca.pem certs/
```
```bash
nano .env
```

Start it:
```bash
sudo docker compose up -d --build
```

- Inside a container, `127.0.0.1` is the container itself. Use the Wazuh server's **IP or hostname** in `.env`, and it must match the indexer certificate. If Wazuh runs in `wazuh-docker`, use `https://wazuh.manager:55000` and `https://wazuh.indexer:9200` and uncomment the `networks` block in `docker-compose.yml`.
- Compose publishes the app only on `127.0.0.1:8080`, so put nginx with HTTPS in front. The `server { … }` block inside `deploy/install.sh` is a ready-made nginx configuration you can copy.

---

## Day-to-day

| Task | Command |
|---|---|
| Status | `sudo systemctl status wazuh-soc-dashboard` |
| Live logs | `sudo journalctl -u wazuh-soc-dashboard -f` |
| Change settings | `sudo nano /etc/wazuh-soc-dashboard/dashboard.env` then `sudo systemctl restart wazuh-soc-dashboard` |
| Show dashboard password | `sudo grep DASHBOARD_PASSWORD /etc/wazuh-soc-dashboard/dashboard.env` |
| Use a real TLS certificate | Replace `/etc/wazuh-soc-dashboard/tls/server.crt` and `server.key`, then run `sudo systemctl reload nginx` |
| Health check | `curl -s http://127.0.0.1:8080/healthz` |
| Which app answers a URL | `curl -sk -D- -o /dev/null https://SERVER_IP/wazuh/` shows `realm="soc-dashboard"` for this dashboard (use GET, not `curl -I`) |

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `API FAILED - ConnectError` | Port 55000 is blocked or the URL is wrong. Test with `curl -k https://WAZUH:55000` from the dashboard server, and open the port in Wazuh's firewall |
| `CERTIFICATE_VERIFY_FAILED` … `hostname mismatch` | The URL's host is not in the certificate. Use the same name or IP as Wazuh's `config.yml`, or (localhost only) set `*_VERIFY_TLS=false` |
| `Wazuh returned HTTP 401` | Wrong user or password in `dashboard.env` |
| `Wazuh returned HTTP 403` from the indexer | The user lacks read rights on `wazuh-alerts-*`. Re-run `create-readonly-users.sh` |
| Vulnerabilities panel empty | Wazuh older than 4.8, or the vulnerability detector is disabled in `ossec.conf` |
| Service won't start: `requires DASHBOARD_USER` | Live mode requires a dashboard login; check `dashboard.env` |
| Browser: 429 Too Many Requests | 10 failed logins in 5 minutes from that IP. Wait 5 minutes |
| Port 8443 not reachable | `sudo ufw allow 8443/tcp`, plus any cloud security group or firewall |
| `nginx: [emerg] … Address family not supported` | IPv6 disabled on the host: remove the `listen [::]` lines in `/etc/nginx/sites-available/default` |
