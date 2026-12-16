---
name: Bug report
about: Report a reproducible defect in detection, kernel enforcement, or dashboard UI
title: "[BUG] "
labels: bug
assignees: ""
---

## Describe the Bug
A clear and concise description of what happened vs. expected behavior.

## Environment
- OS & Kernel (e.g., Windows 11, Ubuntu 22.04 `uname -r`):
- Python Version:
- Mode (`SIMULATION` or `LIVE` with `nftables`/`eBPF`):

## Steps to Reproduce
1. Start the firewall (`python main.py` or `python run.py ...`)
2. Trigger action / endpoint / flow vector
3. Observe error or unexpected behavior

## Logs / Traceback
Paste relevant excerpts from `logs/firewall.log` or terminal output.
