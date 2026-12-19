# Changelog

All notable changes to the Next-Generation Adaptive Firewall project are documented in this file.

## [2.8.0] - 2026-12-19
### Added
- `config.validate_config()` startup invariant checks and `config.get_config_summary()` snapshot helper in `config.py`.
- IPv6 loopback prefix (`::1/128`), `classify_risk()` severity tiering (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`), and `"risk_tier"` enrichment in `GeoIPIntelligence`.
- `get_action_distribution()` and `prune_events(keep_latest=10000)` event-retention helper in `DatabaseManager` (`logger_db.py`).
- `get_port_details(port)` inspection and `risk_level` filtering in `PortSentinel.search()`.
- `find_rules_by_threat(threat_type)` and synchronous `prune_expired_sync()` cleanup in `KernelEnforcer`.
- Dashboard API endpoints in `app_dashboard.py`: `/api/ebpf`, `/api/whitelist` (`GET`/`POST`/`DELETE`), `/api/attack/vectors`, `/api/events/ip/<ip_addr>`, `/api/events/export.csv`, and `?risk=` filtering on `/api/ports/search`.
- `FirewallOrchestrator` startup `config.validate_config()`, `eBPFEnforcer` initialization (`self.ebpf`) wired into `create_dashboard_app()`, and `get_system_status()` in `main.py`.
- Updated `docs/api.md` and `docs/architecture.md` with the new endpoints and topology.

### Changed
- Extracted static `_build_observation()` helper from `FirewallPPOAgent.decide()` and added `reset_self_healing_stats()` in `drl_agent.py`.

## [2.7.0] - 2026-12-13
### Fixed
- Track active port quarantine rules and validate port/protocol inputs in `KernelEnforcer` and `PortSentinel`, adding Linux nftables rule handle lookup for `remove_port_drop`.
- Replaced process-seeded `hash()` with `zlib.crc32()` in `GeoIPIntelligence` for deterministic geolocation fallbacks across restarts.
- Hardened Flask dashboard endpoints (`/api/events`, `/api/unblock`, `/api/attack/start`, `/api/ports/close`, `/api/ports/open`) with strict input validation and shared helper extraction.
- Repaired `run.py` CLI runner and updated `setup_and_run.sh` to match `main.py`, `config.py`, and port `8050`.

### Added
- Production multi-package `Dockerfile` with healthcheck, updated `.dockerignore`, and CI lint/test GitHub Actions workflow.
- Full technical documentation across `docs/` (`architecture.md`, `api.md`, `data_flow.md`, `deployment.md`, `advanced_config.md`, `benchmarks.md`, `user_manual.md`).

## [2.6.0] - 2026-10-12
- Resolved dashboard JS template literal escaping, pre-rendered Port Sentinel telemetry counts, and added HTML5 canvas fallback charts.
- Added Network Port Sentinel (`port_sentinel.py`) with live socket scanning, service lookup, and kernel quarantine controls.

## [2.5.0] - 2026-10-11
- Added cyberattack simulation suite (`attack_generator.py`), MITRE ATT&CK mapper (`mitre_mapper.py`), Geo-IP intelligence (`geo_intel.py`), and NIST/SOC 2 forensic audit exports.
- Integrated OSINT `ThreatIntelligenceFeed` and SHAP/heuristic `AnomalyExplainer` (`xai_explainer.py`).

## [2.0.0] - 2026-10-09
- Consolidated runtime modules into streamlined root architecture (`main.py`, `classifier.py`, `drl_agent.py`, `kernel_enforcer.py`, `sniffer.py`, `logger_db.py`, `app_dashboard.py`).
