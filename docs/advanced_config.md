# Advanced Configuration

All core parameters are defined in `config.py` and can be customized directly or via environment variables.

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `FW_INTERFACE` | `eth0` | Target NIC for Scapy `AsyncSniffer` in live Linux mode. |
| `FW_SIMULATION` | `false` | Set `"true"` for synthetic flow generation and `nft` dry-run mode (auto-enabled on Windows). |
| `FW_DASHBOARD_HOST` | `0.0.0.0` | HTTP bind host for Flask SOC dashboard. |
| `FW_DASHBOARD_PORT` | `8050` | HTTP port for Flask SOC dashboard. |
| `FW_MODEL_PATH` | `models/classifier_model.pt` | Path to saved PyTorch `LSTMAutoencoder` weights and threshold. |
| `FW_SCALER_PATH` | `models/scaler.pkl` | Path to pickled scikit-learn `StandardScaler`. |
| `FW_RL_MODEL` | `models/ppo_firewall.zip` | Path to Stable-Baselines3 PPO zip archive. |
| `FW_DB_PATH` | `data/firewall_events.db` | SQLite WAL event storage location. |
| `FW_LOG_FILE` | `logs/firewall.log` | Rotating log file path (`10 MB` max, 5 backups). |
| `FW_LOG_LEVEL` | `INFO` | Python logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`). |

## Key Tunables in `config.py`

### Anomaly Detection & Flow Timing
- `ANOMALY_SCORE_THRESHOLD = 0.85`: Anomaly score threshold triggering `DROP_IP` in rule fallback.
- `RATE_LIMIT_THRESHOLD = 0.65`: Score threshold triggering rate-limiting and XAI explanation generation.
- `FLOW_WINDOW_SHORT = 1.0`, `FLOW_WINDOW_LONG = 5.0`, `FLOW_IDLE_TIMEOUT = 60.0`: Sliding-window inference and expiration timing.
- `MAX_CONCURRENT_FLOWS = 50000`, `FEATURE_QUEUE_MAXSIZE = 10000`: Queue and hash-table bounds.

### Kernel (`nftables`) Rule Governance
- `NFT_TABLE_NAME = "firewall_ai"`, `NFT_SET_BLACKHOLE = "blackhole"`.
- `RULE_TTL_DEFAULT = 300`, `RULE_TTL_MAX = 3600`: Initial rule expiry and cap on repeat-offender refreshes (`1.5x` per repeat hit).
- `RATE_LIMIT_PPS = 100`: Token bucket limit per rate-limited source IP.
- `MAX_KERNEL_RULES = 10000`: Triggers emergency eviction of the lowest-scoring 20% of rules when reached.
- `WHITELIST_IPS`: Always contains `["127.0.0.1", "::1"]` to prevent self-lockout.

### Startup Validation & Diagnostics
- `config.validate_config()`: Invoked automatically during `FirewallOrchestrator.__init__`; validates `0 < RATE_LIMIT_THRESHOLD < ANOMALY_SCORE_THRESHOLD <= 1.0`, `DASHBOARD_PORT` bounds (`1..65535`), `0 < RULE_TTL_DEFAULT <= RULE_TTL_MAX`, and positive capacity limits (`MAX_CONCURRENT_FLOWS`, `MAX_KERNEL_RULES`), raising `ValueError` on invalid settings.
- `config.get_config_summary()`: Returns a non-sensitive runtime configuration dictionary (`interface`, `simulation_mode`, thresholds, `feature_dim`, `latent_dim`, capacity limits, `rule_ttl_default`, and `dashboard_port`) surfaced by `FirewallOrchestrator.get_system_status()`.
