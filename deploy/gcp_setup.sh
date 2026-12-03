#!/usr/bin/env bash
# One-command setup script for WebSweep Full Stack on GCP Compute Engine (Ubuntu 24.04)
# Supports both e2-micro (Always Free $0, auto-adds 2GB swap) and e2-medium ($0 w/ Free Trial).

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_USER="${USER}"

echo "=== [1/6] Checking RAM & Configuring Swap (if needed for e2-micro) ==="
TOTAL_RAM_MB=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)
echo "Detected RAM: ${TOTAL_RAM_MB} MB"

if [ "${TOTAL_RAM_MB}" -lt 2500 ] && [ ! -f /swapfile ]; then
  echo "RAM < 2.5 GB detected (e2-micro). Creating 2 GB swapfile for Playwright stability..."
  sudo fallocate -l 2G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile
  sudo swapon /swapfile
  if ! grep -q '/swapfile' /etc/fstab; then
    echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
  fi
fi

echo "=== [2/6] Installing System Packages ==="
sudo apt-get update -y
sudo apt-get install -y python3 python3-venv python3-pip git curl

echo "=== [3/6] Creating Python Virtualenv & Installing WebSweep Full Stack ==="
cd "${REPO_DIR}"
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[browser]"

echo "=== [4/6] Installing Playwright Chromium & System Dependencies ==="
playwright install chromium
sudo "${REPO_DIR}/.venv/bin/playwright" install-deps chromium

echo "=== [5/6] Preparing .env Configuration ==="
if [ ! -f "${REPO_DIR}/.env" ]; then
  cp "${REPO_DIR}/.env.example" "${REPO_DIR}/.env"
  echo "Created .env from .env.example. Edit ${REPO_DIR}/.env to add LLM_API_KEY when ready."
fi

echo "=== [6/6] Installing 24/7 systemd Services (websweep-worker & websweep-web) ==="
sudo tee /etc/systemd/system/websweep-worker.service >/dev/null <<EOF
[Unit]
Description=WebSweep Autonomous Crawler & AI Worker (Team Hitogiri)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${APP_USER}
WorkingDirectory=${REPO_DIR}
ExecStart=${REPO_DIR}/.venv/bin/websweep-worker
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/websweep-web.service >/dev/null <<EOF
[Unit]
Description=WebSweep Team Hitogiri Submit Hub Dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${APP_USER}
WorkingDirectory=${REPO_DIR}
ExecStart=${REPO_DIR}/.venv/bin/websweep-web
Restart=always
RestartSec=3
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now websweep-worker.service websweep-web.service

PUBLIC_IP=$(curl -s --max-time 3 -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip || echo "<VM_EXTERNAL_IP>")

echo ""
echo "================================================================"
echo "WebSweep Full Stack is RUNNING 24/7!"
echo "Dashboard URL : http://${PUBLIC_IP}:8000"
echo "Team PIN      : CWGTTQ (ubah di ${REPO_DIR}/.env jika perlu)"
echo "Edit API Key  : nano ${REPO_DIR}/.env && sudo systemctl restart websweep-worker websweep-web"
echo "Live Logs     : journalctl -u websweep-worker -f"
echo "================================================================"
