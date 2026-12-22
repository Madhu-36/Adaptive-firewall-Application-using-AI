import pytest
import os
import tempfile
import numpy as np
import config
from logger_db import DatabaseManager

def test_config_defaults():
    assert config.DASHBOARD_PORT == 8050
    assert config.FEATURE_DIM == 15
    assert len(config.WHITELIST_IPS) > 0

def test_database_manager():
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name
    try:
        db = DatabaseManager(db_path)
        stats = db.get_stats()
        assert isinstance(stats, dict)
        assert "total_events" in stats
    finally:
        if os.path.exists(db_path):
            os.remove(db_path)

def test_classifier_initialization():
    from classifier import AnomalyClassifier
    clf = AnomalyClassifier()
    assert clf.model.feature_dim == 15
    assert clf.model.latent_dim == 64

def test_classifier_prediction_shape():
    from classifier import AnomalyClassifier
    clf = AnomalyClassifier()
    dummy_features = np.zeros(15, dtype=np.float32)
    score, threat_label, latent = clf.predict(dummy_features)
    assert 0.0 <= score <= 1.0
    assert isinstance(threat_label, str)
    assert latent.shape == (64,)

def test_threat_intelligence():
    from threat_intel import ThreatIntelligenceFeed
    feed = ThreatIntelligenceFeed()
    stats = feed.get_stats()
    assert stats["is_active"] is True
    assert stats["total_tracked"] > 0
    # Check threat multiplier on known malicious IP
    assert feed.check_ip("185.112.98.44") == 2.5
    assert feed.check_ip("192.168.1.1") == 1.0

def test_xai_explainer():
    from xai_explainer import AnomalyExplainer
    explainer = AnomalyExplainer()
    # Test high SYN ratio flow
    dummy = np.zeros((1, 15), dtype=np.float32)
    dummy[0, 13] = 0.95  # SYN ratio
    exp = explainer.explain_anomaly(dummy)
    assert "[XAI]" in exp or "XAI" in exp
    assert "SYN" in exp

def test_dashboard_endpoints():
    from app_dashboard import create_dashboard_app
    app = create_dashboard_app()
    client = app.test_client()

    resp_health = client.get("/api/health")
    assert resp_health.status_code == 200

    resp_sla = client.get("/api/sla")
    assert resp_sla.status_code == 200
    sla_data = resp_sla.get_json()
    assert "metrics" in sla_data

    resp_pipe = client.get("/api/pipeline")
    assert resp_pipe.status_code == 200
    pipe_data = resp_pipe.get_json()
    assert "stages" in pipe_data
    assert len(pipe_data["stages"]) == 5

    resp_threat = client.get("/api/threat-intel")
    assert resp_threat.status_code == 200

    resp_self = client.get("/api/self-healing")
    assert resp_self.status_code == 200

    resp_base = client.get("/api/baseline")
    assert resp_base.status_code == 200

    resp_mitre = client.get("/api/mitre")
    assert resp_mitre.status_code == 200
    assert "tactics" in resp_mitre.get_json()

    resp_export = client.get("/api/export-incident-report")
    assert resp_export.status_code == 200
    export_data = resp_export.get_json()
    assert "sha256_cryptographic_audit_signature" in export_data

def test_geo_intelligence():
    from geo_intel import GeoIPIntelligence
    geo = GeoIPIntelligence()
    res_ru = geo.lookup("185.112.98.44")
    assert res_ru["cc"] == "RU"
    assert res_ru["flag"] == "🇷🇺"
    assert "Selectel" in res_ru["org"]

    res_lan = geo.lookup("192.168.1.50")
    assert res_lan["cc"] == "LAN"

def test_mitre_mapping():
    from mitre_mapper import MitreAttackMapper
    m = MitreAttackMapper()
    syn_map = m.map_threat("SYN_FLOOD")
    assert syn_map["technique_id"] == "T1498.001"
    assert syn_map["tactic"] == "Impact"

    scan_map = m.map_threat("PORT_SCAN")
    assert scan_map["technique_id"] == "T1046"

    all_tactics = m.get_all_matrix_tactics()
    assert len(all_tactics) >= 5

def test_cyberattack_simulator():
    from attack_generator import CyberAttackSimulator
    sim = CyberAttackSimulator()
    status = sim.get_status()
    assert status["is_active"] is False

    vec = sim._synthesize_attack_vector("SYN_FLOOD")
    assert len(vec) == 15
    assert vec[13] > 0.9  # SYN flag ratio > 90%

def test_port_sentinel():
    from port_sentinel import PortSentinel
    ps = PortSentinel()
    ports = ps.scan_ports()
    assert len(ports) > 0
    p80 = next((p for p in ports if p["port"] == 80), None)
    assert p80 is not None
    assert "HTTP" in p80["service"]
    assert "description" in p80

    # Test closing port
    close_res = ps.close_port(80, "TCP")
    assert close_res["success"] is True
    assert close_res["status"] == "CLOSED"

    # Search for port 80
    search_res = ps.search(query="80")
    assert any(p["port"] == 80 for p in search_res)

    # Re-open port 80
    open_res = ps.open_port(80, "TCP")
    assert open_res["success"] is True
    assert open_res["status"] == "OPEN"

def test_port_endpoints():
    from app_dashboard import create_dashboard_app
    app = create_dashboard_app()
    client = app.test_client()

    resp_ports = client.get("/api/ports")
    assert resp_ports.status_code == 200
    data = resp_ports.get_json()
    assert "ports" in data
    assert "total" in data
    assert data["total"] > 0

    resp_search = client.get("/api/ports/search?q=HTTP")
    assert resp_search.status_code == 200
    search_data = resp_search.get_json()
    assert search_data["count"] > 0

    resp_close = client.post("/api/ports/close", json={"port": 80, "protocol": "TCP"})
    assert resp_close.status_code == 200
    assert resp_close.get_json()["success"] is True

    resp_open = client.post("/api/ports/open", json={"port": 80, "protocol": "TCP"})
    assert resp_open.status_code == 200
    assert resp_open.get_json()["success"] is True

    # Validation error paths return HTTP 400
    assert client.post("/api/ports/close", json={"port": "invalid"}).status_code == 400
    assert client.post("/api/ports/close", json={"port": 70000}).status_code == 400
    assert client.post("/api/ports/close", json={"port": 80, "protocol": "ICMP"}).status_code == 400
    assert client.post("/api/ports/open", json={"port": 0}).status_code == 400


def test_kernel_enforcer_rules_and_ports(monkeypatch):
    import asyncio
    from kernel_enforcer import KernelEnforcer

    monkeypatch.setattr(config, "SIMULATION_MODE", True)
    enforcer = KernelEnforcer()
    assert enforcer.dry_run is True
    assert enforcer.setup_tables() is True

    # Whitelist and invalid IPs are ignored cleanly
    assert asyncio.run(enforcer.apply_action("127.0.0.1", "DROP_IP", "SYN_FLOOD", 0.99)) == 0.0
    assert asyncio.run(enforcer.apply_action("not-an-ip", "DROP_IP", "SYN_FLOOD", 0.99)) == 0.0
    assert len(enforcer.registry) == 0

    # Inject, refresh, escalate, and remove IP rules
    lat = asyncio.run(enforcer.apply_action("203.0.113.50", "RATE_LIMIT_IP", "PORT_SCAN", 0.75, "probe"))
    assert lat >= 0.0
    assert "203.0.113.50" in enforcer.registry
    asyncio.run(enforcer.apply_action("203.0.113.50", "DROP_IP", "SYN_FLOOD", 0.95, "escalated"))
    assert enforcer.registry.get("203.0.113.50").action == "DROP_IP"

    # Port quarantine tracking and input validation
    assert enforcer.inject_port_drop(53, "UDP/TCP") is True
    assert len(enforcer.list_port_rules()) == 2
    assert enforcer.inject_port_drop(0, "TCP") is False
    assert enforcer.inject_port_drop(80, "ICMP") is False
    assert enforcer.remove_port_drop(53, "UDP/TCP") is True
    assert len(enforcer.list_port_rules()) == 0

    stats = enforcer.get_stats()
    assert stats["active_rules"] == 1
    assert enforcer.flush_all() is True
    assert len(enforcer.registry) == 0


def test_port_sentinel_validation_and_summary():
    from kernel_enforcer import KernelEnforcer
    from port_sentinel import PortSentinel

    enforcer = KernelEnforcer()
    ps = PortSentinel(kernel_enforcer=enforcer)

    bad_port = ps.close_port("abc", "TCP")
    assert bad_port["success"] is False

    out_of_range = ps.close_port(65536, "TCP")
    assert out_of_range["success"] is False

    bad_proto = ps.close_port(80, "ICMP")
    assert bad_proto["success"] is False

    bool_port = ps.open_port(True, "TCP")
    assert bool_port["success"] is False

    res = ps.close_port(53, "UDP/TCP", reason="Lock DNS")
    assert res["success"] is True
    assert len(ps.search(filter_status="BLOCKED")) == 1
    summary = ps.get_summary()
    assert summary["blocked_count"] == 1
    ps.open_port(53, "UDP/TCP")


def test_sniffer_flow_table_and_feature_vector():
    import time
    from sniffer import FlowTable

    ft = FlowTable(max_flows=2, idle_timeout=0.05)
    k1 = ("192.168.1.10", "10.0.0.1", 50000, 80, 6)
    ft.update_or_create(k1, pkt_size=60, is_syn=True, is_rst=False)
    ft.update_or_create(k1, pkt_size=140, is_syn=False, is_rst=True)

    windowed = ft.collect_windowed(window_sec=5.0)
    assert len(windowed) == 1
    vec = windowed[0][1].to_feature_vector()
    assert vec.shape == (15,)
    assert vec.dtype == np.float32
    assert vec[5] == 2.0  # pkt_count
    assert vec[6] == 200.0  # byte_count
    assert pytest.approx(vec[13], rel=1e-5) == 0.5  # syn_flag_ratio
    assert pytest.approx(vec[14], rel=1e-5) == 0.5  # rst_flag_ratio

    # Capacity eviction when exceeding max_flows=2
    k2 = ("192.168.1.11", "10.0.0.1", 50001, 443, 6)
    k3 = ("192.168.1.12", "10.0.0.1", 50002, 22, 6)
    ft.update_or_create(k2, pkt_size=100)
    ft.update_or_create(k3, pkt_size=100)
    assert ft.active_count == 2

    time.sleep(0.08)
    expired = ft.collect_expired()
    assert len(expired) == 2
    assert ft.active_count == 0


def test_drl_env_fallback_and_self_healing():
    from drl_agent import FirewallEnv, FirewallPPOAgent

    env = FirewallEnv()
    obs, info = env.reset(seed=123)
    assert obs.shape == (8,)
    assert isinstance(info, dict)
    next_obs, reward, terminated, truncated, step_info = env.step(config.ACTION_ALLOW)
    assert next_obs.shape == (8,)
    assert isinstance(reward, float)
    assert terminated is False
    assert truncated is False
    assert "result" in step_info

    agent = FirewallPPOAgent()
    assert agent.decide(anomaly_score=0.95, src_ip="127.0.0.1") == (config.ACTION_ALLOW, "ALLOW")
    assert agent.decide(anomaly_score=0.92, src_ip="45.154.99.10") == (config.ACTION_DROP, "DROP_IP")
    assert agent.decide(anomaly_score=0.72, src_ip="45.154.99.10") == (config.ACTION_RATE_LIMIT, "RATE_LIMIT_IP")

    # Simulate repeated blocks triggering self-healing rule removal
    agent._recent_decisions.extend([
        {"action": config.ACTION_DROP, "anomaly_score": 0.90, "src_ip": "198.51.100.77"},
        {"action": config.ACTION_DROP, "anomaly_score": 0.88, "src_ip": "198.51.100.77"},
    ])
    healed = agent._self_healing_check(
        config.ACTION_DROP, "DROP_IP", anomaly_score=0.30, src_ip="198.51.100.77"
    )
    assert healed == (config.ACTION_REMOVE_RULE, "REMOVE_RULE")


def test_geo_determinism_and_dashboard_validation():
    from geo_intel import GeoIPIntelligence
    from attack_generator import CyberAttackSimulator
    from app_dashboard import create_dashboard_app
    import run

    geo_a = GeoIPIntelligence()
    geo_b = GeoIPIntelligence()
    assert geo_a.lookup("8.8.4.4") == geo_b.lookup("8.8.4.4")
    assert geo_a.lookup("invalid-ip")["cc"] == "UNK"

    sim = CyberAttackSimulator()
    app = create_dashboard_app(attack_sim=sim)
    client = app.test_client()

    assert client.get("/api/stats").status_code == 200
    assert client.get("/api/rules").status_code == 200
    assert client.get("/api/distribution").status_code == 200
    assert client.get("/api/geo-distribution").status_code == 200
    assert client.post("/api/unblock", json={"ip": "bad-ip"}).status_code == 400
    assert client.post("/api/attack/start", json={"vector": "BAD_VECTOR"}).status_code == 400

    cli_args = run.parse_args(["--host", "127.0.0.1", "--port", "9050", "--simulation", "--dashboard-only"])
    assert cli_args.host == "127.0.0.1"
    assert cli_args.port == 9050
    assert cli_args.simulation is True
    assert cli_args.dashboard_only is True


def test_ebpf_enforcer_simulation_tracking():
    from ebpf_core import eBPFEnforcer

    ebpf = eBPFEnforcer(interface="eth0", simulation_mode=True)
    assert ebpf.block_ip_str("198.51.100.15") is True
    assert ebpf.block_ip_str("invalid-ip") is False
    assert ebpf.block_ip(-1) is False
    assert len(ebpf.list_blocked()) == 1

    ip_u32 = ebpf._ip_to_u32("198.51.100.15")
    assert ebpf.unblock_ip(ip_u32) is True
    assert ebpf.unblock_ip(ip_u32) is False
    stats = ebpf.get_stats()
    assert stats["active_blocked_ips"] == 0
    assert stats["total_blocks"] == 1
    assert stats["total_unblocks"] == 1


def test_threat_intel_custom_iocs():
    from threat_intel import ThreatIntelligenceFeed

    feed = ThreatIntelligenceFeed()
    assert feed.add_indicator("203.0.113.42") is True
    assert feed.add_indicator("not-an-ip") is False
    assert feed.check_ip("203.0.113.42") == 2.5
    assert "203.0.113.42" in feed.list_indicators()
    assert feed.get_stats()["custom_indicators"] == 1
    assert feed.remove_indicator("203.0.113.42") is True
    assert feed.check_ip("203.0.113.42") == 1.0


def test_xai_structured_details_and_sanitization():
    from xai_explainer import AnomalyExplainer

    explainer = AnomalyExplainer()
    vec = np.zeros(15, dtype=np.float32)
    vec[5] = 800.0
    vec[11] = 0.0002
    vec[13] = 0.92
    details = explainer.explain_details(vec)
    assert details["factor_count"] == 3

    nan_msg = explainer.explain_anomaly(np.array([np.nan, np.inf, 0.0]))
    assert "[XAI]" in nan_msg


def test_mitre_normalization_and_tactic_summary():
    from mitre_mapper import MitreAttackMapper

    assert MitreAttackMapper.map_threat("stealth-port-scan")["technique_id"] == "T1046"
    assert MitreAttackMapper.map_threat("udp burst")["technique_id"] == "T1498.002"
    summary = MitreAttackMapper.get_tactic_summary()
    assert summary["Impact"] == 2
    assert summary["Reconnaissance"] == 2


def test_database_ip_query_and_csv_export():
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name
    try:
        db = DatabaseManager(db_path)
        db.start()
        db.log_event("198.51.100.88", "SYN_FLOOD", 0.96, "DROP_IP", 0.7, "ACTIVE", "=HYPERLINK()")
        db.stop()

        rows = db.get_events_by_ip("198.51.100.88")
        assert len(rows) == 1
        assert rows[0]["threat_type"] == "SYN_FLOOD"

        csv_text = db.export_csv(limit=10)
        assert "198.51.100.88" in csv_text
        assert "'=HYPERLINK()" in csv_text
    finally:
        if os.path.exists(db_path):
            os.remove(db_path)


def test_kernel_whitelist_helpers(monkeypatch):
    from kernel_enforcer import KernelEnforcer

    monkeypatch.setattr(config, "SIMULATION_MODE", True)
    enforcer = KernelEnforcer()
    assert enforcer.add_whitelist_ip("10.20.30.40") is True
    assert "10.20.30.40" in enforcer.list_whitelist()
    assert enforcer.add_whitelist_ip("invalid") is False
    assert enforcer.remove_whitelist_ip("127.0.0.1") is False
    assert enforcer.remove_whitelist_ip("::1") is False
    assert enforcer.remove_whitelist_ip("10.20.30.40") is True
    assert "10.20.30.40" not in enforcer.list_whitelist()


def test_port_sentinel_extended_catalog():
    from port_sentinel import WELL_KNOWN_PORTS

    for expected_port in (1883, 5672, 9090, 9200, 11211):
        assert expected_port in WELL_KNOWN_PORTS
        assert "service" in WELL_KNOWN_PORTS[expected_port]
        assert "description" in WELL_KNOWN_PORTS[expected_port]


def test_attack_simulator_supported_vectors():
    from attack_generator import CyberAttackSimulator

    catalog = CyberAttackSimulator.get_supported_vectors()
    assert set(catalog.keys()) == {
        "SYN_FLOOD",
        "STEALTH_PORT_SCAN",
        "UDP_AMPLIFICATION",
        "ZERO_DAY_ANOMALY",
        "BRUTE_FORCE_SSH",
    }
    sim = CyberAttackSimulator()
    bad = sim.start_attack("NON_EXISTENT")
    assert bad["status"] == "error"


def test_classifier_empty_and_bad_dimension():
    from classifier import AnomalyClassifier

    clf = AnomalyClassifier()
    assert clf.predict_batch(np.empty((0, 15), dtype=np.float32)) == []
    with pytest.raises(ValueError):
        clf.predict_batch(np.zeros((1, 10), dtype=np.float32))
    stats = clf.get_stats()
    assert stats["feature_dim"] == 15
    assert stats["latent_dim"] == 64


def test_dashboard_metrics_and_ioc_endpoints():
    from app_dashboard import create_dashboard_app
    from kernel_enforcer import KernelEnforcer
    from threat_intel import ThreatIntelligenceFeed

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name

    try:
        db = DatabaseManager(db_path)
        kernel = KernelEnforcer()
        feed = ThreatIntelligenceFeed()
        app = create_dashboard_app(db_manager=db, kernel_enforcer=kernel, threat_intel=feed)
        client = app.test_client()

        resp_metrics = client.get("/api/metrics")
        assert resp_metrics.status_code == 200
        body = resp_metrics.get_data(as_text=True)
        assert "firewall_events_total" in body
        assert "firewall_active_port_rules" in body

        resp_summary = client.get("/api/ports/summary")
        assert resp_summary.status_code == 200
        summary_json = resp_summary.get_json()
        assert "total" in summary_json and summary_json["total"] > 0

        resp_add = client.post("/api/threat-intel/add", json={"ip": "203.0.113.200"})
        assert resp_add.status_code == 200
        assert resp_add.get_json()["status"] == "added"
        assert client.post("/api/threat-intel/add", json={"ip": "invalid"}).status_code == 400
    finally:
        if os.path.exists(db_path):
            os.remove(db_path)


def test_sniffer_stats_summary():
    from sniffer import PacketSniffer

    sniffer = PacketSniffer()
    stats = sniffer.get_stats()
    assert stats["packets_captured"] == 0
    assert stats["flows_finalized"] == 0
    assert stats["active_flows"] == 0
    assert stats["running"] is False


def test_config_validation_and_summary(monkeypatch):
    config.validate_config()
    summary = config.get_config_summary()
    assert summary["dashboard_port"] == config.DASHBOARD_PORT
    assert "anomaly_threshold" in summary
    assert "rate_limit_threshold" in summary

    monkeypatch.setattr(config, "RATE_LIMIT_THRESHOLD", config.ANOMALY_SCORE_THRESHOLD + 0.05)
    with pytest.raises(ValueError):
        config.validate_config()


def test_geo_ipv6_and_risk_tiers():
    from geo_intel import GeoIPIntelligence

    geo = GeoIPIntelligence()
    loopback = geo.lookup("::1")
    assert loopback["cc"] == "LNK"
    assert loopback["risk_tier"] == "LOW"
    assert geo.classify_risk(0.85) == "CRITICAL"
    assert geo.classify_risk(0.65) == "HIGH"
    assert geo.classify_risk(0.40) == "MEDIUM"
    assert geo.classify_risk(0.10) == "LOW"
    assert geo.lookup("185.112.98.44")["risk_tier"] == "CRITICAL"


def test_database_action_dist_and_pruning():
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name

    try:
        db = DatabaseManager(db_path)
        db.start()
        db.log_event("198.51.100.1", "SYN_FLOOD", 0.95, "DROP_IP", 1.2, "ACTIVE", "test drop")
        db.log_event("198.51.100.2", "NORMAL", 0.12, "ALLOW", 0.4, "NONE", "ok")
        db.log_event("198.51.100.3", "PORT_SCAN", 0.72, "RATE_LIMIT_IP", 0.9, "ACTIVE", "scan")
        db.stop()

        dist = db.get_action_distribution()
        assert dist["DROP_IP"] == 1
        assert dist["ALLOW"] == 1
        assert dist["RATE_LIMIT_IP"] == 1

        deleted = db.prune_events(keep_latest=1)
        assert deleted == 2
        assert len(db.get_recent_events(10)) == 1
    finally:
        if os.path.exists(db_path):
            os.remove(db_path)


def test_port_details_and_risk_search():
    from port_sentinel import PortSentinel

    sentinel = PortSentinel()
    d8050 = sentinel.get_port_details(8050)
    assert d8050["port"] == 8050
    assert isinstance(d8050["service"], str)

    custom = sentinel.get_port_details(44444)
    assert custom["port"] == 44444
    assert custom["risk_level"] == "MEDIUM"

    with pytest.raises(ValueError):
        sentinel.get_port_details(70000)

    high_ports = sentinel.search(risk_level="HIGH")
    assert len(high_ports) > 0
    assert all(p["risk_level"] == "HIGH" for p in high_ports)


def test_kernel_prune_and_threat_lookup():
    import asyncio
    from kernel_enforcer import KernelEnforcer

    kernel = KernelEnforcer()
    asyncio.run(kernel.apply_action("198.51.100.10", "DROP_IP", "SYN_FLOOD", 0.95, "unit test"))

    matches = kernel.find_rules_by_threat("syn_flood")
    assert len(matches) == 1
    assert matches[0]["src_ip"] == "198.51.100.10"

    rule = kernel.registry.get("198.51.100.10")
    assert rule is not None
    rule.ttl_sec = -1.0

    pruned = kernel.prune_expired_sync()
    assert pruned == 1
    assert kernel.registry.get("198.51.100.10") is None


def test_dashboard_csv_ip_whitelist_ebpf_vectors():
    from app_dashboard import create_dashboard_app
    from ebpf_core import eBPFEnforcer
    from kernel_enforcer import KernelEnforcer

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name

    try:
        db = DatabaseManager(db_path)
        db.start()
        db.log_event("198.51.100.77", "SYN_FLOOD", 0.94, "DROP_IP", 1.1, "ACTIVE", "syn flood test")
        db.stop()

        ebpf = eBPFEnforcer(interface="eth0")
        assert ebpf.block_ip_str("198.51.100.77") is True
        kernel = KernelEnforcer()
        app = create_dashboard_app(db_manager=db, kernel_enforcer=kernel, ebpf_enforcer=ebpf)
        client = app.test_client()

        csv_resp = client.get("/api/events/export.csv")
        assert csv_resp.status_code == 200
        assert csv_resp.mimetype == "text/csv"
        assert "attachment; filename=firewall_events.csv" in csv_resp.headers.get("Content-Disposition", "")
        assert "198.51.100.77" in csv_resp.get_data(as_text=True)

        ip_resp = client.get("/api/events/ip/198.51.100.77")
        assert ip_resp.status_code == 200
        ip_data = ip_resp.get_json()
        assert ip_data["ip"] == "198.51.100.77"
        assert ip_data["count"] == 1
        assert client.get("/api/events/ip/not-an-ip").status_code == 400

        wl_get = client.get("/api/whitelist")
        assert wl_get.status_code == 200
        assert "127.0.0.1" in wl_get.get_json()["whitelist"]

        wl_add = client.post("/api/whitelist", json={"ip": "203.0.113.55"})
        assert wl_add.status_code == 200
        assert wl_add.get_json()["status"] == "added"
        assert "203.0.113.55" in wl_add.get_json()["whitelist"]
        assert client.post("/api/whitelist", json={"ip": "bad-ip"}).status_code == 400

        wl_del = client.delete("/api/whitelist", json={"ip": "203.0.113.55"})
        assert wl_del.status_code == 200
        assert wl_del.get_json()["status"] == "removed"
        assert client.delete("/api/whitelist", json={"ip": "127.0.0.1"}).status_code == 400

        ebpf_resp = client.get("/api/ebpf")
        assert ebpf_resp.status_code == 200
        ebpf_data = ebpf_resp.get_json()
        assert ebpf_data["active_blocked_ips"] == 1
        assert ebpf_data["total_blocks"] == 1

        vec_resp = client.get("/api/attack/vectors")
        assert vec_resp.status_code == 200
        assert "SYN_FLOOD" in vec_resp.get_json()["vectors"]

        risk_resp = client.get("/api/ports/search?risk=HIGH")
        assert risk_resp.status_code == 200
        risk_data = risk_resp.get_json()
        assert risk_data["risk_filter"] == "HIGH"
        assert risk_data["count"] > 0
        assert all(p["risk_level"] == "HIGH" for p in risk_data["ports"])
    finally:
        if os.path.exists(db_path):
            os.remove(db_path)


def test_drl_observation_and_self_healing_reset():
    from drl_agent import FirewallPPOAgent

    obs = FirewallPPOAgent._build_observation(1.5, -0.2, 0.4, 250, 50, 0.8, 0.5, 0.25)
    assert obs.shape == (8,)
    assert obs.dtype == np.float32
    assert obs[0] == 1.0
    assert obs[1] == 0.0
    assert obs[3] == 1.0

    agent = FirewallPPOAgent()
    assert agent.decide(anomaly_score=0.92, src_ip="198.51.100.99") == (config.ACTION_DROP, "DROP_IP")
    agent._recent_decisions.extend([
        {"action": config.ACTION_DROP, "anomaly_score": 0.90, "src_ip": "198.51.100.99"},
        {"action": config.ACTION_DROP, "anomaly_score": 0.88, "src_ip": "198.51.100.99"},
    ])
    agent._self_healing_check(config.ACTION_DROP, "DROP_IP", anomaly_score=0.30, src_ip="198.51.100.99")
    stats = agent.get_self_healing_stats()
    assert stats["total_recent_decisions"] >= 2
    assert stats["fp_tracker"].get("198.51.100.99") == 1

    agent.reset_self_healing_stats()
    cleared = agent.get_self_healing_stats()
    assert cleared["total_recent_decisions"] == 0
    assert cleared["fp_tracker"] == {}






