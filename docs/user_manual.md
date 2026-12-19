# Operator User Manual

## Starting the Application

Start the full firewall pipeline (Sniffer, ML Classifier, DRL Agent, Kernel Enforcer, Database Writer, and SOC Dashboard):

```bash
python main.py
```

Or use the CLI wrapper:

```bash
python run.py --port 8050 --simulation
```

Access the **Nexus SOC Dashboard** at `http://localhost:8050`.

## Dashboard Panels & Controls

### 1. Real-Time Charts & Telemetry
- **Flow Anomaly Scores (Rolling Window):** Live line visualization highlighting threshold bands (`DROP >= 0.85`, `RATE >= 0.65`). Includes native HTML5 canvas fallback if external Chart.js CDN is unreachable offline.
- **Attack Vector Distribution:** Breakdown of detected traffic classes (`NORMAL`, `SYN_FLOOD`, `PORT_SCAN`, `UDP_BURST`, `ZERO_DAY_ANOMALY`, `OSINT_FLAGGED_IP`).

### 2. Network Port Activity & Service Sentinel
- Displays active listening sockets detected on the host alongside well-known service ports (`20..27017`, plus `8050`).
- **Search & Filter:** Filter by `All Ports`, `Open / Active`, `Closed / Inactive`, or `Quarantined`, or type a port number, process name, or protocol (e.g., `8050`, `HTTP`, `SSH`).
- **Quarantine / Re-Open:** Click **Close Port** to block inbound traffic to a port (`POST /api/ports/close`), or **Re-Open Port** (`POST /api/ports/open`) to restore access.

### 3. Active Kernel Mitigations
- Shows Model Training Level & Mitigation Efficiency badges alongside currently enforced IP `DROP_IP` / `RATE_LIMIT_IP` rules.
- Click **Unblock** on any rule to invoke `/api/unblock` or **Flush All Rules** (`/api/flush`) in an emergency.

### 4. Audit & Compliance Export
- Export a timestamped JSON incident log signed with a SHA-256 hash (`sha256_cryptographic_audit_signature`) directly via `/api/export-incident-report`.
- Export a tabular CSV log of recent firewall events via `GET /api/events/export.csv` (`Content-Disposition: attachment; filename=firewall_events.csv`).
- Query telemetry for an individual IPv4/IPv6 address using `GET /api/events/ip/<ip_addr>`.

### 5. Runtime Allowlist, Risk Search & eBPF Telemetry
- Manage trusted IPs dynamically via `GET | POST | DELETE /api/whitelist` (loopback addresses `127.0.0.1` and `::1` remain protected against removal).
- Filter listening and well-known ports by risk tier via `/api/ports/search?risk=HIGH`.
- Inspect eBPF/XDP attachment state and blocked-IP counts via `GET /api/ebpf`, and list available synthetic simulation vectors via `GET /api/attack/vectors`.
