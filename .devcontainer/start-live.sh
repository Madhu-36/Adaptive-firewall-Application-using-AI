#!/usr/bin/env bash
set -euo pipefail

mkdir -p data logs models

if pgrep -f "run.py --simulation --port 8050" >/dev/null 2>&1; then
  echo "Adaptive Firewall server is already running on port 8050."
  exit 0
fi

nohup python run.py --simulation --port 8050 > logs/codespace_server.log 2>&1 &

for _ in $(seq 1 90); do
  if python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8050/api/health', timeout=2)" >/dev/null 2>&1; then
    echo "Nexus SOC Dashboard is live on port 8050."
    exit 0
  fi
  sleep 1
done

echo "Firewall server launched in background; inspect logs/codespace_server.log if still initializing."
