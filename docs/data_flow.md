# Data Flow & Inference Pipeline

Each network flow traverses a decoupled, asynchronous pipeline from packet ingress to kernel mitigation and SOC persistence.

## 1. Flow Aggregation (`sniffer.py`)
1. Raw packets are captured by `AsyncSniffer` (`filter="ip"`) or synthesized when `SIMULATION_MODE=true`.
2. `_on_packet()` parses the 5-tuple `(src_ip, dst_ip, src_port, dst_port, protocol)` and updates `FlowTable` (`FlowRecord`).
3. Background tasks (`_window_extraction_loop` every `FLOW_WINDOW_SHORT = 1.0s` over `FLOW_WINDOW_LONG = 5.0s`, and `_flow_expiry_loop` on `FLOW_IDLE_TIMEOUT = 60.0s`) emit 15-dimensional feature vectors into `feature_queue`:
   - `0..4`: `src_ip_int`, `dst_ip_int`, `src_port`, `dst_port`, `protocol`
   - `5..8`: `pkt_count`, `byte_count`, `avg_pkt_len`, `std_pkt_len`
   - `9..12`: `min_iat`, `max_iat`, `avg_iat`, `flow_duration`
   - `13..14`: `syn_flag_ratio`, `rst_flag_ratio`

## 2. Anomaly Detection & Enrichment (`main.py`, `classifier.py`, `threat_intel.py`, `xai_explainer.py`)
1. `_classifier_loop` pops flow records from `feature_queue`.
2. `ThreatIntelligenceFeed.check_ip(src_ip)` checks OSINT indicators and applies a `2.5x` multiplier when matched.
3. `AnomalyClassifier.predict()` scales the 15-dim vector via `StandardScaler` and passes it through `LSTMAutoencoder`:
   - Computes MSE reconstruction error normalized against the 95th-percentile training baseline (`_threshold_error`).
   - Evaluates the Softmax threat class (`NORMAL`, `SYN_FLOOD`, `PORT_SCAN`, `UDP_BURST`, `ZERO_DAY_ANOMALY`).
4. Scores above `RATE_LIMIT_THRESHOLD` (`0.65`) or OSINT matches invoke `AnomalyExplainer.explain_anomaly()`.
5. Flows are enriched with `GeoIPIntelligence.lookup()` and `MitreAttackMapper.map_threat()`.

## 3. DRL Policy & Self-Healing (`drl_agent.py`)
1. `FirewallPPOAgent.decide()` constructs the 8-dimensional observation vector (`anomaly_score`, `connection_rate`, `packet_loss_rate`, `fp_count`, `active_rule_count`, `threat_class`, `flow_duration`, `avg_latency`).
2. PPO outputs discrete action `0..3` (`ALLOW`, `DROP_IP`, `RATE_LIMIT_IP`, `REMOVE_RULE`), falling back to `_rule_based_fallback()` if no `.zip` policy is loaded.
3. `_self_healing_check()` monitors recent per-IP decisions and converts repeated blocks with falling scores into `REMOVE_RULE`.

## 4. Kernel Enforcement & Audit Persistence (`kernel_enforcer.py`, `logger_db.py`)
1. `_enforcer_loop` pops decisions from `action_queue`.
2. `KernelEnforcer.apply_action()` validates IP addresses, skips `WHITELIST_IPS` (`127.0.0.1`, `::1`), deduplicates or escalates rules in `RuleRegistry`, and injects `nftables` commands into `inet firewall_ai` (`blackhole` set or `rate_limits` chain) — or logs `[DRY-RUN]` commands when `dry_run=True`.
3. `DatabaseManager.log_event()` enqueues records into a non-blocking queue flushed in batches (up to 100 rows / 0.5s) into SQLite WAL (`data/firewall_events.db`).
