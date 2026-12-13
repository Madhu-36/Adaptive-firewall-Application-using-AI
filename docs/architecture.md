# System Architecture

The Next-Generation Adaptive Firewall combines asynchronous packet inspection, sequence-based unsupervised anomaly detection, Deep Reinforcement Learning (PPO) policy selection, and Linux kernel-level enforcement (`nftables` / optional eBPF XDP) alongside an interactive Flask SOC dashboard.

## Core Modules

| Module | File | Responsibility |
| :--- | :--- | :--- |
| Orchestrator | `main.py` | Coordinates `FirewallOrchestrator` lifecycle, model initialization, async inference/enforcement loops, and graceful signal handling. |
| CLI Runner | `run.py` | Parses `--host`, `--port`, `--interface`, `--simulation`, and `--dashboard-only` flags and exports runtime overrides. |
| Configuration | `config.py` | Centralizes network, ML, DRL, `nftables`, database, logging, whitelist, and dashboard settings. |
| Packet Sniffer | `sniffer.py` | `PacketSniffer` + `FlowTable` + `FlowRecord`; captures ingress IP/TCP/UDP/ICMP packets via Scapy (`AsyncSniffer`) or synthetic simulation and extracts 15-dimensional flow vectors. |
| Anomaly Classifier | `classifier.py` | `LSTMAutoencoder` (`15 -> 128` LSTM -> `64` latent -> decoder + classification head) wrapped by `AnomalyClassifier` with `StandardScaler`. |
| DRL Agent | `drl_agent.py` | `FirewallEnv` (8-dim state, 4 discrete actions) and `FirewallPPOAgent` (Stable-Baselines3 PPO) with rule-based fallback and self-healing false-positive override. |
| Kernel Enforcer | `kernel_enforcer.py` | `KernelEnforcer` and `RuleRegistry`; manages `inet firewall_ai` tables, `blackhole` timeout sets, per-IP rate limits, port drops, TTL pruning, and cross-platform dry-run logging. |
| eBPF / XDP Module | `ebpf_core.py` | Optional `eBPFEnforcer` attaching a C XDP program via `bcc` on Linux to drop source IPs at the NIC driver level (`XDP_DROP`). |
| Port Sentinel | `port_sentinel.py` | `PortSentinel`; enumerates live listening sockets via `psutil`, merges with `WELL_KNOWN_PORTS`, filters/searches services, and quarantines/unblocks ports. |
| Threat Intelligence | `threat_intel.py` | `ThreatIntelligenceFeed`; supplies OSINT IoC IP multipliers (`2.5x`) and background sync loops. |
| Explainable AI | `xai_explainer.py` | `AnomalyExplainer`; computes SHAP `KernelExplainer` feature attributions when `shap` is fitted, falling back to an $O(1)$ heuristic explainer. |
| Geo-IP Intelligence | `geo_intel.py` | `GeoIPIntelligence`; CIDR prefix lookup and deterministic CRC32 geolocation/ASN pooling. |
| MITRE Mapper | `mitre_mapper.py` | `MitreAttackMapper`; maps threat labels (`SYN_FLOOD`, `PORT_SCAN`, `UDP_BURST`, `ZERO_DAY_ANOMALY`, `OSINT_FLAGGED_IP`, `BRUTE_FORCE_SSH`) to ATT&CK techniques. |
| Audit Logger | `logger_db.py` | `DatabaseManager`; background batch writer into SQLite WAL (`data/firewall_events.db`) and rotating logs (`logs/firewall.log`). |
| SOC Dashboard | `app_dashboard.py` | Flask UI and REST endpoints on port `8050` with live polling, canvas chart fallbacks, Port Sentinel controls, and audit exports. |
| Attack Simulator | `attack_generator.py` | `CyberAttackSimulator`; injects labeled synthetic threat vectors into `feature_queue` for controlled validation. |

## Runtime Component Topology

```text
  [PacketSniffer / Simulation]
              │ (15-dim Flow Features via asyncio.Queue)
              ▼
  [ThreatIntelligenceFeed + LSTMAutoencoder] ──► [AnomalyExplainer (SHAP / Heuristic)]
              │ (anomaly_score, threat_label, latent_vec)
              ▼
  [FirewallPPOAgent (8-dim state -> 4 actions)] ──► Self-Healing FP Check
              │
              ├──────────────────────────────┐
              ▼                              ▼
  [KernelEnforcer (nftables / dry-run)]   [GeoIP + MITRE Enrichment]
              │                              │
              └──────────────┬───────────────┘
                             ▼
                [DatabaseManager (SQLite WAL)]
                             │
                             ▼
                [Flask SOC Dashboard (:8050)] ◄──► [PortSentinel (psutil + nft)]
```
