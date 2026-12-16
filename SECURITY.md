# Security Policy

## Reporting a Vulnerability

This project handles packet inspection, automated kernel filtering rules (`nftables` / eBPF), and administrative web APIs. If you discover a security vulnerability (for example: command injection in rule enforcement, firewall bypass, XSS in the SOC dashboard, or unsafe deserialization):

1. **Do not** disclose exploit details publicly in open issues or pull requests until a fix is available.
2. Open a private security advisory on GitHub or contact the repository maintainers directly with:
   - Affected file(s), endpoint(s), and reproduction steps.
   - Impact assessment (e.g., RCE, privilege escalation, denial of service, self-lockout).
   - Suggested remediation if available.

## Operational Hardening Notes

- Run the SOC dashboard behind a reverse proxy or localhost SSH tunnel in production; bind only to trusted management interfaces using `FW_DASHBOARD_HOST`.
- Loopback addresses (`127.0.0.1`, `::1`) are protected in `config.WHITELIST_IPS` and cannot be dropped or removed at runtime to prevent accidental self-lockout.
- On Linux hosts using live `nftables` mode, verify `iptables`/`nft` emergency recovery procedures before enabling aggressive drop thresholds.
