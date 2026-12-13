"""
run.py
======
Unified CLI entrypoint for the Next-Generation Adaptive Firewall.

Supports running the full asynchronous orchestrator (`main.py`) or launching the
Flask SOC Dashboard standalone, with optional host, port, interface, and
simulation mode overrides.
"""

import argparse
import importlib
import os
import sys
from typing import List, Optional


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Parse command-line options for running the firewall or SOC console."""
    parser = argparse.ArgumentParser(
        description="Next-Generation Adaptive AI Firewall Runner",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Override dashboard bind host (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Override dashboard HTTP port (default: 8050)",
    )
    parser.add_argument(
        "--interface",
        default=None,
        help="Network interface to monitor in live mode (default: eth0)",
    )
    parser.add_argument(
        "--simulation",
        action="store_true",
        help="Force synthetic traffic simulation and dry-run kernel enforcement",
    )
    parser.add_argument(
        "--dashboard-only",
        action="store_true",
        help="Launch only the SOC web dashboard without packet capture or ML training",
    )
    return parser.parse_args(argv)


def _apply_env_overrides(args: argparse.Namespace) -> None:
    """Export CLI flags to environment variables consumed by config.py."""
    if args.host:
        os.environ["FW_DASHBOARD_HOST"] = args.host
    if args.port is not None:
        os.environ["FW_DASHBOARD_PORT"] = str(args.port)
    if args.interface:
        os.environ["FW_INTERFACE"] = args.interface
    if args.simulation or sys.platform == "win32" or os.name == "nt":
        os.environ.setdefault("FW_SIMULATION", "true")
        if args.simulation:
            os.environ["FW_SIMULATION"] = "true"


def main(argv: Optional[List[str]] = None) -> None:
    """Apply configuration overrides and start the firewall runtime."""
    args = parse_args(argv)
    _apply_env_overrides(args)

    import config
    importlib.reload(config)

    if args.dashboard_only:
        from app_dashboard import create_dashboard_app
        from geo_intel import GeoIPIntelligence
        from kernel_enforcer import KernelEnforcer
        from logger_db import DatabaseManager, setup_logging
        from mitre_mapper import MitreAttackMapper
        from port_sentinel import PortSentinel
        from threat_intel import ThreatIntelligenceFeed
        from xai_explainer import AnomalyExplainer

        setup_logging()
        db = DatabaseManager()
        enforcer = KernelEnforcer()
        app = create_dashboard_app(
            db_manager=db,
            kernel_enforcer=enforcer,
            threat_intel=ThreatIntelligenceFeed(),
            explainer=AnomalyExplainer(),
            geo_intel=GeoIPIntelligence(),
            mitre_mapper=MitreAttackMapper(),
            port_sentinel=PortSentinel(kernel_enforcer=enforcer, db_manager=db),
        )
        app.run(
            host=config.DASHBOARD_HOST,
            port=config.DASHBOARD_PORT,
            debug=False,
            use_reloader=False,
        )
        return

    import main as firewall_main
    firewall_main.main()


if __name__ == "__main__":
    main()
