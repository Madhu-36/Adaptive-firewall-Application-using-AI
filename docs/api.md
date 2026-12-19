# REST API Reference

The Flask SOC dashboard (`app_dashboard.py`) listens on `http://0.0.0.0:8050` by default (configurable via `FW_DASHBOARD_HOST` and `FW_DASHBOARD_PORT`).

## System & Health

### `GET /`
Returns the rendered Nexus SOC HTML web dashboard with pre-rendered initial telemetry counts and port catalog JSON.

### `GET /api/health`
Returns liveness, uptime, simulation state, configured port, and dashboard version.

Example response:
```json
{
  "status": "healthy",
  "startup_time": 1700000000.0,
  "uptime_seconds": 14.2,
  "simulation_mode": true,
  "dashboard_port": 8050,
  "version": "2.0"
}
```

### `GET /api/metrics`
Exposes Prometheus-compatible text metrics (`text/plain; version=0.0.4`) including `firewall_events_total`, `firewall_threats_total`, `firewall_active_blocks`, `firewall_active_kernel_rules`, `firewall_active_port_rules`, `firewall_avg_latency_ms`, and `firewall_uptime_seconds`.

## Telemetry & Auditing

### `GET /api/stats`
Returns aggregated event counts, total threats, active blocks, average mitigation latency (ms), estimated false positive rate, plus live sniffer and kernel rule counts when attached.

### `GET /api/events?limit=50`
Returns the most recent firewall events from `DatabaseManager`, enriched with `geo` (`GeoIPIntelligence`) and `mitre` (`MitreAttackMapper`) objects. `limit` is clamped between `1` and `500`.

### `GET /api/events/ip/<ip_addr>?limit=50`
Returns recent firewall events filtered for a validated IPv4/IPv6 address (`400` if invalid).

### `GET /api/events/export.csv?limit=200`
Exports recent audit events as formula-injection-safe CSV (`text/csv` attachment `firewall_events.csv`, limit clamped `1..1000`).

### `GET /api/distribution`
Returns event counts grouped by `threat_type`.

### `GET /api/geo-distribution`
Aggregates country counts across the 100 most recent firewall events.

### `GET /api/export-incident-report`
Generates a downloadable JSON audit attachment (`firewall_incident_audit.json`) containing SLA benchmarks, recent events, active kernel rules, and a `sha256_cryptographic_audit_signature`.

## Pipeline, AI & Intelligence

### `GET /api/pipeline`
Returns live status and metrics for the 5 pipeline stages: Live Data Reader, Smart Threat Finder, Intelligent Decision Maker, Automatic Rule Enforcer, and Helpful Extra Tools.

### `GET /api/sla`
Returns non-functional compliance indicators (Detection Accuracy, False Positive Rate, Mitigation Response Time, Connection Scalability, Forwarding Overhead).

### `GET /api/baseline`
Returns autoencoder configuration and calibrated 95th-percentile reconstruction threshold (`reconstruction_p95_error`).

### `GET /api/self-healing`
Returns `FirewallPPOAgent` false-positive tracking counts (`fp_tracker`) and recent action distribution.

### `GET /api/threat-intel`
Returns OSINT threat feed status, tracked IoC count, sources, and sample malicious IPs.

### `POST /api/threat-intel/sync`
Triggers an immediate refresh of `ThreatIntelligenceFeed` indicators.

### `POST /api/threat-intel/add`
Validates an IPv4/IPv6 address (`{"ip": "<address>"}`) and registers it in the custom OSINT indicator set (`2.5x` anomaly multiplier). Returns `400` on missing or invalid IP.

### `GET /api/mitre`
Returns the monitored enterprise MITRE ATT&CK techniques from `MitreAttackMapper`.

### `POST /api/retrain`
Starts an asynchronous background thread running `train_autoencoder(..., epochs=10)` and saves updated weights.

## Kernel Rule Control

### `GET /api/rules`
Lists active `KernelRule` entries from `KernelEnforcer`, enriched with Geo-IP metadata.

### `POST /api/unblock`
Removes an active kernel rule for an IP and updates its database status to `MANUALLY_REMOVED`.

Request body:
```json
{"ip": "185.112.98.44"}
```
Returns `400` if `ip` is missing or invalid.

### `POST /api/flush`
Flushes all active rules in `inet firewall_ai` via `KernelEnforcer.flush_all()`.

### `GET /api/ebpf`
Returns `eBPFEnforcer` runtime XDP status (`interface`, `simulation_mode`, `xdp_attached`, `active_blocked_ips`, `total_blocks`, `total_unblocks`).

### `GET | POST | DELETE /api/whitelist`
Inspects or updates the runtime bypass whitelist on `KernelEnforcer` (`{"ip": "<address>"}`). Loopback entries (`127.0.0.1`, `::1`) cannot be deleted (`400`).

## Port Sentinel

### `GET /api/ports`
Scans active OS sockets (`psutil`) merged with `WELL_KNOWN_PORTS` and active port drops, returning summary counts (`total`, `active_count`, `closed_count`, `blocked_count`) and `ports`.

### `GET /api/ports/summary`
Returns aggregate counts (`total`, `active_count`, `closed_count`, `blocked_count`) without enumerating full row payloads.

### `GET /api/ports/search?q=<query>&status=<ALL|OPEN|CLOSED|ACTIVE|BLOCKED>&risk=<LOW|MEDIUM|SENSITIVE|HIGH|CORE>`
Filters ports by substring match (port, service, description, protocol, process, risk, state), operational status, and optional risk tier.

### `POST /api/ports/close`
Quarantines traffic to a port (`1..65535`) for `TCP`, `UDP`, `UDP/TCP`, or `TCP/UDP`. Returns `400` on invalid input.

Request body:
```json
{"port": 23, "protocol": "TCP", "reason": "Disable insecure plaintext Telnet"}
```

### `POST /api/ports/open`
Removes quarantine from a blocked port. Returns `400` on invalid input.

Request body:
```json
{"port": 23, "protocol": "TCP"}
```

## Cyberattack Simulator

### `GET /api/attack/status`
Returns active campaign status (`is_active`, `current_vector`, `attacker_ip`, `packets_injected`, `duration_seconds`, `intensity_pps`).

### `GET /api/attack/vectors`
Returns metadata (`name`, `mitre_id`, `default_intensity`, `description`) for all supported synthetic attack vectors.

### `POST /api/attack/start`
Launches a background attack campaign. Valid `vector` values: `SYN_FLOOD`, `STEALTH_PORT_SCAN`, `UDP_AMPLIFICATION`, `ZERO_DAY_ANOMALY`, `BRUTE_FORCE_SSH`. `intensity` is clamped to `1..1000` and `duration` to `1..300`. Returns `400` on invalid parameters or concurrent campaign conflict.

### `POST /api/attack/stop`
Aborts the running attack campaign and returns packet count injected.
