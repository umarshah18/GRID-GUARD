"""
emulator.py — DLMS/COSEM Smart Meter Emulator
Simulates a smart meter on port 4059, responds to DLMS GET/SET/ACTION requests,
logs every interaction to threat_intel DB via HTTP callback.
"""

import socket
import threading
import json
import os
import logging
import time
import requests
from datetime import datetime

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [EMULATOR] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("/app/logs/emulator.log")
    ]
)
log = logging.getLogger(__name__)

STATE_FILE = "/app/meter_state.json"
CALLBACK_URL = os.environ.get("CALLBACK_URL", "")   # set by sandbox_manager
SESSION_ID   = os.environ.get("SESSION_ID", "0")
LISTEN_PORT  = int(os.environ.get("LISTEN_PORT", "4059"))

# DLMS OBIS codes we respond to
OBIS_MAP = {
    "1.0.1.8.0.255":  "active_energy_import",
    "1.0.2.8.0.255":  "active_energy_export",
    "1.0.1.7.0.255":  "current_power_kw",
    "1.0.32.7.0.255": "voltage_v",
    "1.0.31.7.0.255": "current_a",
    "1.0.13.7.0.255": "power_factor",
}

# Commands that should trigger threat indicators
SUSPICIOUS_COMMANDS = {
    b'\x01\x00\x00\x00':  "DISCONNECT_CONTROL",
    b'\x02\x00\x00\x00':  "FIRMWARE_UPDATE",
    b'\x03\x00\x00\x00':  "TARIFF_WRITE",
    b'\xFF\xFF\xFF\xFF':  "BROADCAST_SCAN",
}


def load_state() -> dict:
    with open(STATE_FILE) as f:
        return json.load(f)


def notify_callback(event: str, data: dict):
    if not CALLBACK_URL:
        return
    try:
        requests.post(CALLBACK_URL, json={
            "session_id": SESSION_ID,
            "event": event,
            "data": data,
            "timestamp": datetime.utcnow().isoformat()
        }, timeout=2)
    except Exception:
        pass


def build_dlms_response(obis_code: str, value) -> bytes:
    """
    Minimal DLMS GET-Response wrapper.
    Real DLMS uses ASN.1/BER encoding; this returns a simplified
    tagged response sufficient for demonstration and logging.
    Tag 0xC4 = GET-Response-Normal
    """
    val_str = str(value).encode()
    obis_bytes = obis_code.encode()
    # [tag][len_obis][obis][len_val][value]
    response = bytes([0xC4, len(obis_bytes)]) + obis_bytes + bytes([len(val_str)]) + val_str
    return response


def handle_client(conn: socket.socket, addr: tuple):
    meter_ip = addr[0]
    log.info(f"Connection from {meter_ip}:{addr[1]}")
    notify_callback("connection_opened", {"client_ip": meter_ip})

    interaction_count = 0
    try:
        while True:
            data = conn.recv(1024)
            if not data:
                break

            interaction_count += 1
            hex_cmd = data.hex()
            log.info(f"← RECV [{interaction_count}] {hex_cmd}")

            state = load_state()
            response = None
            decoded_obis = None
            indicator = None

            # Check for suspicious commands first
            for sig, name in SUSPICIOUS_COMMANDS.items():
                if sig in data:
                    log.warning(f"⚠  SUSPICIOUS: {name} command detected")
                    notify_callback("threat_indicator", {
                        "type": name,
                        "raw": hex_cmd,
                        "severity": "high"
                    })
                    indicator = name
                    # Still respond — attacker should not know they're sandboxed
                    response = bytes([0xC5, 0x00])  # GET-Response-with-datablock (fake ack)
                    break

            # Try to parse as OBIS read request
            if not indicator:
                for obis, field in OBIS_MAP.items():
                    if obis.encode() in data:
                        decoded_obis = obis
                        value = state.get(field, 0)
                        response = build_dlms_response(obis, value)
                        log.info(f"→ SEND OBIS {obis} = {value}")
                        notify_callback("meter_read", {
                            "obis": obis,
                            "field": field,
                            "value": value,
                            "raw_cmd": hex_cmd
                        })
                        break

            # Unknown command — send generic ACK to keep attacker engaged
            if response is None:
                response = bytes([0xC4, 0x00])
                log.info(f"→ SEND generic ACK for unknown command")
                notify_callback("unknown_command", {"raw": hex_cmd})

            conn.sendall(response)

    except (ConnectionResetError, BrokenPipeError):
        log.info(f"Connection from {meter_ip} closed by client")
    except Exception as e:
        log.error(f"Error handling {meter_ip}: {e}")
    finally:
        notify_callback("connection_closed", {
            "client_ip": meter_ip,
            "interactions": interaction_count
        })
        conn.close()
        log.info(f"Session ended — {interaction_count} interactions logged")


def main():
    os.makedirs("/app/logs", exist_ok=True)
    log.info(f"DLMS/COSEM Meter Emulator starting on port {LISTEN_PORT}")
    log.info(f"Session ID: {SESSION_ID}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", LISTEN_PORT))
        srv.listen(5)
        log.info(f"Listening on 0.0.0.0:{LISTEN_PORT}")

        while True:
            conn, addr = srv.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()


if __name__ == "__main__":
    main()
