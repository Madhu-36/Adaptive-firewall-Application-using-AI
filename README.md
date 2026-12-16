# A Next-Generation Adaptive Firewall: Real-Time Anomaly Detection & Kernel-Level Rule Automation

An autonomous AI-driven network firewall combining asynchronous flow telemetry (`sniffer.py`), unsupervised deep learning anomaly detection (`classifier.py`), Proximal Policy Optimization Deep Reinforcement Learning (`drl_agent.py`), Linux `nftables` / optional eBPF XDP kernel enforcement (`kernel_enforcer.py`, `ebpf_core.py`), live port quarantine (`port_sentinel.py`), and a Flask SOC dashboard (`app_dashboard.py`).

## Core Capabilities

- **Real-Time Flow Sniffing (`sniffer.py`)**: Captures ingress IPv4 packets via Scapy `AsyncSniffer` (or synthetic traffic in simulation mode) and aggregates 15-dimensional flow vectors over configurable sliding windows (`1.0s` / `5.0s`, up to `50,000` concurrent flows).
- **LSTM-Autoencoder Detection (`classifier.py`)**: Encodes 15 flow features into a 64-dim latent representation and normalizes reconstruction MSE against the calibrated 95th-percentile baseline, paired with multi-class classification (`NORMAL`, `SYN_FLOOD`, `PORT_SCAN`, `UDP_BURST`, `ZERO_DAY_ANOMALY`).
- **PPO Reinforcement Learning (`drl_agent.py`)**: Evaluates 8-dimensional security state vectors to select `ALLOW`, `DROP_IP`, `RATE_LIMIT_IP`, or `REMOVE_RULE`, with a false-positive self-healing override and rule-based fallback.
- **Kernel-Level Enforcement (`kernel_enforcer.py` & `ebpf_core.py`)**: Executes `nftables` blackhole drops (`RULE_TTL_DEFAULT=300s`), per-IP rate limits (`RATE_LIMIT_PPS=100`), port quarantines, and optional BCC XDP driver hooks on Linux (automatically switching to dry-run mode on Windows/macOS).
- **Port Sentinel (`port_sentinel.py`)**: Enumerates live sockets (`psutil`), fingerprints services, supports text/status search, and blocks or restores ports via `/api/ports/*`.
- **Enrichment, XAI & Audit (`xai_explainer.py`, `threat_intel.py`, `geo_intel.py`, `mitre_mapper.py`, `logger_db.py`)**: Combines OSINT IoC multipliers, SHAP/heuristic feature explanations, deterministic Geo-IP lookup, MITRE ATT&CK mapping, SQLite WAL persistence, NIST/SOC 2 JSON audit exports, and Prometheus `/api/metrics`.

## Quick Start

### Windows / macOS (Simulation Mode)

Windows automatically enables `FW_SIMULATION=true`:

```bash
pip install -r requirements.txt
python main.py
```

Or launch with CLI overrides (`run.py`):

```bash
python run.py --port 8050 --simulation
python run.py --dashboard-only --port 8050
```

Open the **Nexus SOC Dashboard** at `http://localhost:8050`.

### Ubuntu 22.04+ (Live `nftables` / eBPF Mode)

```bash
chmod +x setup_and_run.sh
sudo ./setup_and_run.sh --interface eth0 --train
```

### Docker

```bash
docker build -t adaptive-firewall-ai .
docker run -d -p 8050:8050 -e FW_SIMULATION=true adaptive-firewall-ai
```

## Documentation

- [System Architecture](docs/architecture.md)
- [REST API Reference](docs/api.md)
- [Data Flow & Inference Pipeline](docs/data_flow.md)
- [Deployment Guide](docs/deployment.md)
- [Advanced Configuration](docs/advanced_config.md)
- [Operator User Manual](docs/user_manual.md)
- [Configured Targets & Benchmarks](docs/benchmarks.md)

## Testing

```bash
pytest tests/ -v
```

## Configured Operational Targets (`config.py`)

| Parameter | Value | Description |
| :--- | :--- | :--- |
| Feature Vector Width | `15` | Per-flow behavioral metrics extracted in `sniffer.py` |
| Latent Embedding Size | `64` | LSTM-Autoencoder bottleneck (`LSTM_HIDDEN=128`, `LSTM_LAYERS=2`) |
| Max Concurrent Flows | `50,000` | Bounded hash table (`FLOW_IDLE_TIMEOUT=60s`) |
| Max Active Kernel Rules | `10,000` | Capacity threshold before lowest-score emergency cleanup |
| Mitigation Latency Target | `< 50 ms` | Kernel rule injection target (`MITIGATION_LATENCY_TARGET_MS`) |
| False Positive Tolerance | `< 3.0%` | Tuned via `FALSE_POSITIVE_TOLERANCE` and self-healing override |
