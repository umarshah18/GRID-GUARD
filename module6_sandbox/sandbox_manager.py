"""
sandbox_manager.py — Main orchestrator for Module 6: Sandboxing & Isolation
Coordinates: Docker emulator, iptables rules, traffic capture, threat intel storage.

Integration point: called by Module 3 (response_engine.py) when T4 ISOLATE is triggered.
"""

import subprocess
import logging
import os
import time
import threading
import json
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler

from threat_intel_store import init_db, create_session, close_session, log_interaction, log_indicator, get_session_report
from traffic_redirector   import apply_isolation_rules, apply_dnat_redirect, remove_rules
from sandbox_logger       import SandboxLogger, parse_pcap_summary

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [SandboxMgr] %(message)s"
)
log = logging.getLogger(__name__)

EMULATOR_IMAGE = "gridguard-meter-emulator"
EMULATOR_PORT  = 4059
CALLBACK_PORT  = 7070    # local HTTP server for emulator callbacks
MODULE6_DIR    = os.path.dirname(os.path.abspath(__file__))

# Active sandbox sessions: meter_ip → session context
_active_sessions: dict = {}


# ── Callback HTTP server ──────────────────────────────────────────────────────

class _CallbackHandler(BaseHTTPRequestHandler):
    """Receives JSON callbacks from the Docker emulator."""

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body   = self.rfile.read(length)
        self.send_response(200)
        self.end_headers()

        try:
            payload    = json.loads(body)
            session_id = int(payload.get("session_id", 0))
            event      = payload.get("event", "")
            data       = payload.get("data", {})
            _handle_emulator_event(session_id, event, data)
        except Exception as e:
            log.error(f"Callback parse error: {e}")

    def log_message(self, *args):
        pass   # silence HTTP access log


def _handle_emulator_event(session_id: int, event: str, data: dict):
    if event == "meter_read":
        log_interaction(
            session_id,
            direction="inbound",
            protocol="DLMS",
            raw_command=data.get("raw_cmd", ""),
            decoded_obis=data.get("obis"),
            response_sent=f"{data.get('field')}={data.get('value')}"
        )
    elif event == "threat_indicator":
        log_indicator(
            session_id,
            indicator_type=data.get("type", "unknown"),
            value=data.get("raw", ""),
            severity=data.get("severity", "medium")
        )
    elif event == "unknown_command":
        log_interaction(session_id, "inbound", "DLMS_UNKNOWN", data.get("raw", ""))
    elif event == "connection_opened":
        log.info(f"[Session {session_id}] Attacker connected from {data.get('client_ip')}")
    elif event == "connection_closed":
        log.info(f"[Session {session_id}] Connection closed after {data.get('interactions')} interactions")


def _start_callback_server():
    server = HTTPServer(("127.0.0.1", CALLBACK_PORT), _CallbackHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    log.info(f"Callback server listening on port {CALLBACK_PORT}")
    return server


# ── Docker emulator ───────────────────────────────────────────────────────────

def _build_emulator_image() -> bool:
    emulator_dir = os.path.join(MODULE6_DIR, "meter_emulator")
    log.info(f"Building emulator image '{EMULATOR_IMAGE}'...")
    result = subprocess.run(
        ["docker", "build", "-t", EMULATOR_IMAGE, emulator_dir],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        log.error(f"Image build failed:\n{result.stderr}")
        return False
    log.info("✓ Emulator image built")
    return True


def _start_emulator_container(session_id: int) -> str:
    """Start Docker container. Returns container ID or None."""
    container_name = f"gridguard-sandbox-{session_id}"
    callback_url   = f"http://127.0.0.1:{CALLBACK_PORT}/"

    cmd = [
        "docker", "run", "-d",
        "--name", container_name,
        "--network", "host",          # host network so iptables DNAT reaches it
        "-e", f"SESSION_ID={session_id}",
        "-e", f"CALLBACK_URL={callback_url}",
        "-e", f"LISTEN_PORT={EMULATOR_PORT}",
        EMULATOR_IMAGE
    ]

    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        log.error(f"Container start failed: {result.stderr}")
        return None

    container_id = result.stdout.strip()[:12]
    log.info(f"✓ Emulator container started: {container_name} ({container_id})")
    return container_name


def _stop_emulator_container(container_name: str):
    subprocess.run(["docker", "stop", container_name], capture_output=True)
    subprocess.run(["docker", "rm",   container_name], capture_output=True)
    log.info(f"✓ Container {container_name} stopped and removed")


# ── Public API ────────────────────────────────────────────────────────────────

def sandbox_meter(meter_ip: str, risk_score: float = 100.0, tier: int = 4) -> dict:
    """
    Main entry point. Called by Module 3 when T4 ISOLATE triggers.

    Steps:
      1. Create threat intel session
      2. Apply iptables isolation rules
      3. Apply DNAT redirect to emulator
      4. Start Docker emulator container
      5. Start tcpdump capture
      Returns session context dict.
    """
    if meter_ip in _active_sessions:
        log.warning(f"{meter_ip} already sandboxed (session {_active_sessions[meter_ip]['session_id']})")
        return _active_sessions[meter_ip]

    log.info(f"━━━ SANDBOXING {meter_ip} (risk={risk_score:.1f}%, tier=T{tier}) ━━━")

    # 1. DB session
    session_id = create_session(meter_ip, risk_score, tier)

    # 2. Network isolation
    apply_isolation_rules(meter_ip)

    # 3. DNAT redirect
    apply_dnat_redirect(meter_ip)

    # 4. Docker emulator
    container_name = _start_emulator_container(session_id)

    # Give container a moment to start
    time.sleep(1)

    # 5. tcpdump capture
    logger = SandboxLogger(meter_ip, session_id, interface="lo")
    pcap_path = logger.start()

    ctx = {
        "session_id":     session_id,
        "meter_ip":       meter_ip,
        "risk_score":     risk_score,
        "tier":           tier,
        "container_name": container_name,
        "logger":         logger,
        "pcap_path":      pcap_path,
        "started_at":     datetime.utcnow().isoformat(),
    }
    _active_sessions[meter_ip] = ctx

    log.info(f"✓ Meter {meter_ip} sandboxed. Session ID: {session_id}")
    return ctx


def release_meter(meter_ip: str) -> dict:
    """
    End sandbox session for a meter:
      1. Stop tcpdump
      2. Stop Docker container
      3. Remove iptables rules
      4. Close DB session with report
    Returns final session report.
    """
    if meter_ip not in _active_sessions:
        log.warning(f"{meter_ip} is not in an active sandbox session")
        return {}

    ctx = _active_sessions.pop(meter_ip)
    session_id = ctx["session_id"]

    log.info(f"━━━ RELEASING {meter_ip} (session {session_id}) ━━━")

    # 1. Stop capture
    pcap_path = ctx["logger"].stop()
    pcap_summary = parse_pcap_summary(pcap_path)

    # 2. Stop container
    if ctx.get("container_name"):
        _stop_emulator_container(ctx["container_name"])

    # 3. Remove iptables rules
    remove_rules(meter_ip)

    # 4. Close DB session
    notes = json.dumps(pcap_summary)
    close_session(session_id, pcap_path=pcap_path, notes=notes)

    report = get_session_report(session_id)
    log.info(f"✓ Meter {meter_ip} released. Report: {len(report['interactions'])} interactions, "
             f"{len(report['indicators'])} indicators")
    return report


def get_active_sandboxes() -> list:
    return [
        {
            "meter_ip":   ip,
            "session_id": ctx["session_id"],
            "started_at": ctx["started_at"],
            "risk_score": ctx["risk_score"],
        }
        for ip, ctx in _active_sessions.items()
    ]


# ── Module initialisation ─────────────────────────────────────────────────────

_callback_server = None

def initialize():
    """Call once at startup to prepare DB and callback server."""
    global _callback_server
    init_db()
    _callback_server = _start_callback_server()

    # Build Docker image if not already built
    result = subprocess.run(
        ["docker", "image", "inspect", EMULATOR_IMAGE],
        capture_output=True
    )
    if result.returncode != 0:
        _build_emulator_image()
    else:
        log.info(f"✓ Emulator image '{EMULATOR_IMAGE}' already built")

    log.info("Module 6 — Sandboxing & Isolation ready")
