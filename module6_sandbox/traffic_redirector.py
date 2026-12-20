"""
traffic_redirector.py — iptables DNAT rules for sandbox redirection
Redirects traffic destined for a compromised meter IP to the Docker emulator.
"""

import subprocess
import logging
import os

log = logging.getLogger(__name__)

EMULATOR_IP   = "127.0.0.1"
EMULATOR_PORT = 4059       # DLMS standard port
DLMS_PORT     = 4059


def _run(cmd: list, check: bool = True) -> bool:
    """Run a shell command. Returns True on success."""
    log.debug(f"[iptables] {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=check)
        if result.returncode != 0 and result.stderr:
            log.warning(f"[iptables] stderr: {result.stderr.strip()}")
        return result.returncode == 0
    except subprocess.CalledProcessError as e:
        log.error(f"[iptables] Command failed: {e.stderr}")
        return False
    except FileNotFoundError:
        log.error("[iptables] iptables not found — are you root?")
        return False


def apply_isolation_rules(meter_ip: str) -> bool:
    """
    Block the compromised meter from reaching the production network.
    1. DROP all forwarded traffic from meter_ip
    2. DROP all forwarded traffic to meter_ip
    """
    log.info(f"[Redirector] Isolating meter {meter_ip} from production network")

    rules = [
        # Block outbound traffic from compromised meter
        ["iptables", "-I", "FORWARD", "-s", meter_ip, "-j", "DROP"],
        # Block inbound traffic to compromised meter from production
        ["iptables", "-I", "FORWARD", "-d", meter_ip, "-j", "DROP"],
        # Block meter from reaching internet directly
        ["iptables", "-I", "OUTPUT", "-s", meter_ip, "-j", "DROP"],
    ]

    success = True
    for rule in rules:
        if not _run(rule, check=False):
            success = False

    if success:
        log.info(f"[Redirector] ✓ Isolation rules applied for {meter_ip}")
    else:
        log.warning(f"[Redirector] ⚠  Some isolation rules failed for {meter_ip}")

    return success


def apply_dnat_redirect(meter_ip: str) -> bool:
    """
    Redirect DLMS traffic (port 4059) from compromised meter to Docker emulator.
    Uses DNAT in PREROUTING to transparently redirect connections.
    """
    log.info(f"[Redirector] Setting DNAT redirect {meter_ip}:{DLMS_PORT} → {EMULATOR_IP}:{EMULATOR_PORT}")

    # Enable IP forwarding
    _run(["sysctl", "-w", "net.ipv4.ip_forward=1"], check=False)

    rules = [
        # DNAT: redirect DLMS connections FROM the meter to emulator
        [
            "iptables", "-t", "nat", "-I", "PREROUTING",
            "-s", meter_ip,
            "-p", "tcp", "--dport", str(DLMS_PORT),
            "-j", "DNAT",
            "--to-destination", f"{EMULATOR_IP}:{EMULATOR_PORT}"
        ],
        # DNAT: redirect DLMS connections TO the meter to emulator
        [
            "iptables", "-t", "nat", "-I", "PREROUTING",
            "-d", meter_ip,
            "-p", "tcp", "--dport", str(DLMS_PORT),
            "-j", "DNAT",
            "--to-destination", f"{EMULATOR_IP}:{EMULATOR_PORT}"
        ],
        # MASQUERADE for return traffic
        [
            "iptables", "-t", "nat", "-I", "POSTROUTING",
            "-d", EMULATOR_IP,
            "-p", "tcp", "--dport", str(EMULATOR_PORT),
            "-j", "MASQUERADE"
        ],
    ]

    success = True
    for rule in rules:
        if not _run(rule, check=False):
            success = False

    if success:
        log.info(f"[Redirector] ✓ DNAT rules applied — traffic redirected to emulator")
    else:
        log.warning(f"[Redirector] ⚠  Some DNAT rules failed")

    return success


def remove_rules(meter_ip: str) -> bool:
    """
    Remove all isolation and DNAT rules for a meter.
    Called when sandbox session ends.
    """
    log.info(f"[Redirector] Removing rules for {meter_ip}")

    rules_to_delete = [
        ["iptables", "-D", "FORWARD", "-s", meter_ip, "-j", "DROP"],
        ["iptables", "-D", "FORWARD", "-d", meter_ip, "-j", "DROP"],
        ["iptables", "-D", "OUTPUT",  "-s", meter_ip, "-j", "DROP"],
        [
            "iptables", "-t", "nat", "-D", "PREROUTING",
            "-s", meter_ip, "-p", "tcp", "--dport", str(DLMS_PORT),
            "-j", "DNAT", "--to-destination", f"{EMULATOR_IP}:{EMULATOR_PORT}"
        ],
        [
            "iptables", "-t", "nat", "-D", "PREROUTING",
            "-d", meter_ip, "-p", "tcp", "--dport", str(DLMS_PORT),
            "-j", "DNAT", "--to-destination", f"{EMULATOR_IP}:{EMULATOR_PORT}"
        ],
    ]

    for rule in rules_to_delete:
        _run(rule, check=False)   # ignore errors — rule may not exist

    log.info(f"[Redirector] ✓ Rules removed for {meter_ip}")
    return True


def list_rules() -> str:
    """Return current iptables rules as string (for diagnostics)."""
    result = subprocess.run(
        ["iptables", "-L", "-n", "-v", "--line-numbers"],
        capture_output=True, text=True
    )
    nat_result = subprocess.run(
        ["iptables", "-t", "nat", "-L", "-n", "-v", "--line-numbers"],
        capture_output=True, text=True
    )
    return result.stdout + "\n--- NAT ---\n" + nat_result.stdout
