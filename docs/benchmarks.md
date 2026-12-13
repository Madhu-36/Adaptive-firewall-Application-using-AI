# Performance Benchmarks & Design Targets

## Configured System Targets (`config.py` / SLA Panel)

| Metric | Target / Constant | Reference |
| :--- | :--- | :--- |
| Flow Vector Dimensionality | `15` features per flow | `config.FEATURE_DIM` |
| Autoencoder Latent Bottleneck | `64` dimensions (`LSTM_HIDDEN=128`, `LSTM_LAYERS=2`) | `config.LATENT_DIM` |
| Concurrent Tracked Flows | `50,000` active flows | `config.MAX_CONCURRENT_FLOWS` |
| Maximum Active Kernel Rules | `10,000` rules (`TTL 300s - 3600s`) | `config.MAX_KERNEL_RULES` |
| Mitigation Latency Target | `< 50 ms` | `config.MITIGATION_LATENCY_TARGET_MS` |
| False Positive Tolerance | `< 3.0%` (Dashboard SLA `< 5.0%`) | `config.FALSE_POSITIVE_TOLERANCE` |
| Detection Accuracy SLA Target | `> 95.0%` | `app_dashboard.py` (`/api/sla`) |

## Automated Verification Coverage

Functional verification is performed via `pytest tests/ -v` (`tests/test_firewall.py`), validating:
- Default configuration bounds and whitelist initialization.
- SQLite WAL concurrent queue initialization and stats retrieval.
- `LSTMAutoencoder` initialization and normalized `[0.0, 1.0]` output shape & latent embeddings.
- OSINT threat feed matching and score multiplier application.
- XAI explanation generation (`AnomalyExplainer`), Geo-IP lookup (`GeoIPIntelligence`), and MITRE ATT&CK mapping (`MitreAttackMapper`).
- `KernelEnforcer` dry-run rules, port quarantine validation, and `PortSentinel` live socket scan/search/quarantine endpoints.
