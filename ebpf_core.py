"""
ebpf_core.py
============
eBPF / XDP (eXpress Data Path) Kernel Mitigation Module.

This represents the 'Ultimate Tier' of network security. Instead of using
standard iptables/nftables which process packets in the OS network stack,
XDP attaches a compiled C program directly to the Network Interface Card (NIC) driver.
This allows the firewall to drop malicious packets at wire-speed (10M+ packets/sec)
before the CPU even processes them.
"""

import ctypes
import ipaddress
import logging
import platform
import struct
import threading
import time
from typing import Dict, List

logger = logging.getLogger(__name__)

XDP_C_PROGRAM = """
#include <uapi/linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>

BPF_HASH(drop_list, u32, u64);

int xdp_firewall(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;

    u32 src_ip = ip->saddr;
    u64 *value = drop_list.lookup(&src_ip);

    if (value) {
        // Wire-speed drop at the NIC level
        return XDP_DROP;
    }

    return XDP_PASS;
}
"""


class eBPFEnforcer:
    """
    Manages XDP kernel drop-map lifecycle and cross-platform simulation tracking.
    """

    def __init__(self, interface: str = "eth0", simulation_mode: bool = False):
        self.interface = interface
        self.simulation_mode = simulation_mode
        self.bpf = None
        self.drop_list = None
        self._attached = False
        self._lock = threading.RLock()
        self._blocked_ips: Dict[int, dict] = {}
        self._total_blocks = 0
        self._total_unblocks = 0

        if not self.simulation_mode and platform.system() == "Linux":
            self._compile_and_attach()
        else:
            logger.warning("eBPF Enforcer running in DRY-RUN/Simulation mode (Windows/Mac).")

    def _compile_and_attach(self) -> None:
        try:
            from bcc import BPF
            logger.info("Compiling eBPF/XDP C program...")
            self.bpf = BPF(text=XDP_C_PROGRAM)
            fn = self.bpf.load_func("xdp_firewall", BPF.XDP)
            self.bpf.attach_xdp(self.interface, fn, 0)
            self.drop_list = self.bpf.get_table("drop_list")
            self._attached = True
            logger.info("eBPF XDP program successfully attached to %s!", self.interface)
        except Exception as e:
            self._attached = False
            logger.error("Failed to load eBPF (requires root and bcc): %s", e)

    @staticmethod
    def _ip_to_u32(ip_str: str) -> int:
        """Convert dotted-quad IPv4 string to network-byte-order integer."""
        addr = ipaddress.IPv4Address(ip_str)
        return struct.unpack("=I", addr.packed)[0]

    @staticmethod
    def _u32_to_ip(ip_int: int) -> str:
        """Convert unsigned 32-bit integer back to IPv4 string."""
        return str(ipaddress.IPv4Address(ip_int & 0xFFFFFFFF))

    def block_ip(self, ip_int: int) -> bool:
        """Insert a 32-bit IPv4 key into the XDP drop map or simulation ledger."""
        if isinstance(ip_int, bool) or not isinstance(ip_int, int) or ip_int < 0 or ip_int > 0xFFFFFFFF:
            logger.warning("Rejected invalid eBPF IP integer: %r", ip_int)
            return False

        with self._lock:
            self._blocked_ips[ip_int] = {
                "ip_int": ip_int,
                "blocked_at": time.time(),
            }
            self._total_blocks += 1

        if self.simulation_mode or not self._attached:
            logger.debug("[eBPF SIMULATION] Wire-speed drop engaged for IP int: %d", ip_int)
            return True
        if self.drop_list is not None:
            self.drop_list[ctypes.c_uint(ip_int)] = ctypes.c_ulong(1)
            logger.info("[eBPF] IP %d added to XDP NIC drop map.", ip_int)
            return True
        return False

    def block_ip_str(self, ip_str: str) -> bool:
        """Validate an IPv4 string and register it in the XDP drop map."""
        try:
            ip_int = self._ip_to_u32(ip_str)
        except (ipaddress.AddressValueError, ValueError):
            logger.warning("Rejected non-IPv4 eBPF block target: %r", ip_str)
            return False
        return self.block_ip(ip_int)

    def unblock_ip(self, ip_int: int) -> bool:
        """Remove a 32-bit IPv4 key from the XDP drop map or simulation ledger."""
        with self._lock:
            existed = self._blocked_ips.pop(ip_int, None) is not None
            if existed:
                self._total_unblocks += 1

        if not self.simulation_mode and self._attached and self.drop_list is not None:
            try:
                del self.drop_list[ctypes.c_uint(ip_int)]
            except KeyError:
                pass
        return existed

    def list_blocked(self) -> List[dict]:
        """Return currently blocked XDP map entries."""
        with self._lock:
            return list(self._blocked_ips.values())

    def get_stats(self) -> dict:
        """Return runtime status and XDP counter summary."""
        with self._lock:
            return {
                "interface": self.interface,
                "simulation_mode": self.simulation_mode or not self._attached,
                "xdp_attached": self._attached,
                "active_blocked_ips": len(self._blocked_ips),
                "total_blocks": self._total_blocks,
                "total_unblocks": self._total_unblocks,
            }
