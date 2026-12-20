"""
sandbox_logger.py — tcpdump-based traffic capture for sandbox sessions
Captures all traffic on the sandbox interface and stores PCAP files.
"""

import subprocess
import os
import signal
import time
import threading
import logging
from datetime import datetime

log = logging.getLogger(__name__)

PCAP_DIR = os.path.join(os.path.dirname(__file__), "pcaps")


class SandboxLogger:
    """
    Runs tcpdump in a background thread to capture all traffic
    to/from the sandboxed meter IP.
    """

    def __init__(self, meter_ip: str, session_id: int, interface: str = "lo"):
        self.meter_ip   = meter_ip
        self.session_id = session_id
        self.interface  = interface
        self.pcap_path  = None
        self._proc      = None
        self._thread    = None
        self._running   = False

        os.makedirs(PCAP_DIR, exist_ok=True)

    def start(self) -> str:
        """Start capturing. Returns path to PCAP file."""
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        self.pcap_path = os.path.join(PCAP_DIR, f"session_{self.session_id}_{ts}.pcap")

        cmd = [
            "tcpdump",
            "-i", self.interface,
            "-w", self.pcap_path,
            "-n",                        # no DNS resolution
            f"host {self.meter_ip}",
        ]

        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            self._running = True
            log.info(f"[SandboxLogger] tcpdump started → {self.pcap_path}")
            return self.pcap_path
        except FileNotFoundError:
            log.warning("[SandboxLogger] tcpdump not found — capture skipped")
            return None
        except PermissionError:
            log.warning("[SandboxLogger] tcpdump needs root — capture skipped")
            return None

    def stop(self) -> str:
        """Stop capture. Returns PCAP path."""
        if self._proc and self._running:
            self._proc.send_signal(signal.SIGTERM)
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            self._running = False
            log.info(f"[SandboxLogger] Capture stopped. PCAP: {self.pcap_path}")
        return self.pcap_path

    def is_running(self) -> bool:
        return self._running

    def get_summary(self) -> dict:
        """Return basic PCAP file stats."""
        if not self.pcap_path or not os.path.exists(self.pcap_path):
            return {"pcap_path": None, "size_bytes": 0}
        return {
            "pcap_path": self.pcap_path,
            "size_bytes": os.path.getsize(self.pcap_path),
        }


def parse_pcap_summary(pcap_path: str) -> dict:
    """
    Use tcpdump to read PCAP and return basic packet stats.
    Returns dict with packet_count, protocols seen.
    """
    if not pcap_path or not os.path.exists(pcap_path):
        return {"packet_count": 0, "error": "no pcap"}

    try:
        result = subprocess.run(
            ["tcpdump", "-r", pcap_path, "-nn", "-q"],
            capture_output=True, text=True, timeout=10
        )
        lines = [l for l in result.stdout.splitlines() if l.strip()]
        protocols = set()
        for line in lines:
            if "TCP" in line:  protocols.add("TCP")
            if "UDP" in line:  protocols.add("UDP")
            if "ICMP" in line: protocols.add("ICMP")

        return {
            "packet_count": len(lines),
            "protocols": list(protocols),
            "pcap_path": pcap_path,
        }
    except Exception as e:
        return {"packet_count": 0, "error": str(e)}
