# Deployment Guide

## 1. Windows / macOS (Simulation Mode)

Windows and macOS automatically activate `FW_SIMULATION=true` inside `main.py` and `run.py`, running the full ML/DRL pipeline with synthetic flows and dry-run kernel rules.

```bash
python -m venv venv
# Windows PowerShell: .\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

Or use the CLI runner with custom host/port or standalone dashboard mode:

```bash
python run.py --port 8050 --simulation
python run.py --dashboard-only --port 8050
```

Open the console at `http://localhost:8050`.

## 2. Ubuntu 22.04+ (Production `nftables` / eBPF Mode)

Live packet sniffing and Linux Netfilter kernel enforcement require root privileges:

```bash
chmod +x setup_and_run.sh
sudo ./setup_and_run.sh --interface eth0 --train
```

To install and enable a persistent `systemd` service (`firewall-ai.service`):

```bash
sudo ./setup_and_run.sh --interface eth0 --service
systemctl status firewall-ai
```

## 3. Docker Container Deployment

Build the image from the repository root:

```bash
docker build -t adaptive-firewall-ai .
```

Run in simulation mode:

```bash
docker run -d --name firewall-ai -p 8050:8050 -e FW_SIMULATION=true adaptive-firewall-ai
```

Run with host networking and `NET_ADMIN`/`NET_RAW` capabilities for live `nftables` + packet sniffing on Linux:

```bash
docker run -d --name firewall-ai \
  --network host \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  -e FW_INTERFACE=eth0 \
  -e FW_SIMULATION=false \
  adaptive-firewall-ai
```
