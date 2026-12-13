# Changelog

All notable changes to the Next-Generation Adaptive Firewall project are documented in this file.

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
