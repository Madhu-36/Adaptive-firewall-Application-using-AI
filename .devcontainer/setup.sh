#!/usr/bin/env bash
set -euo pipefail

if command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
else
  SUDO=""
fi

$SUDO apt-get update -qq
$SUDO apt-get install -y --no-install-recommends libpcap-dev nftables

grep -v '^bcc' requirements.txt > /tmp/requirements-codespace.txt
python -m pip install --no-cache-dir --upgrade pip
python -m pip install --no-cache-dir --extra-index-url https://download.pytorch.org/whl/cpu -r /tmp/requirements-codespace.txt
rm -f /tmp/requirements-codespace.txt

mkdir -p data logs models

if [ ! -f models/classifier_model.pt ] || [ ! -f models/ppo_firewall.zip ]; then
  FW_SIMULATION=true python -c "import main; o = main.FirewallOrchestrator(); o._initialize_models()"
fi
