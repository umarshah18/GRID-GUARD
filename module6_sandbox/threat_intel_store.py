"""
threat_intel_store.py — SQLite-backed threat intelligence storage
Stores sandbox session results for later analysis and reporting.
"""

import sqlite3
import json
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "threat_intel.db")


def _get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _get_conn() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS sandbox_sessions (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                meter_ip        TEXT NOT NULL,
                started_at      TEXT NOT NULL,
                ended_at        TEXT,
                risk_score      REAL,
                tier            INTEGER,
                status          TEXT DEFAULT 'active',
                pcap_path       TEXT,
                notes           TEXT
            );

            CREATE TABLE IF NOT EXISTS meter_interactions (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id      INTEGER NOT NULL,
                timestamp       TEXT NOT NULL,
                direction       TEXT,          -- 'inbound' | 'outbound'
                protocol        TEXT,
                raw_command     TEXT,
                decoded_obis    TEXT,
                response_sent   TEXT,
                FOREIGN KEY (session_id) REFERENCES sandbox_sessions(id)
            );

            CREATE TABLE IF NOT EXISTS threat_indicators (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id      INTEGER NOT NULL,
                indicator_type  TEXT,          -- 'obis_enum', 'write_attempt', 'disconnect_cmd'
                value           TEXT,
                severity        TEXT,
                detected_at     TEXT,
                FOREIGN KEY (session_id) REFERENCES sandbox_sessions(id)
            );
        """)
    print(f"[ThreatIntel] DB initialised at {DB_PATH}")


def create_session(meter_ip: str, risk_score: float, tier: int) -> int:
    with _get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO sandbox_sessions (meter_ip, started_at, risk_score, tier, status) VALUES (?,?,?,?,?)",
            (meter_ip, datetime.utcnow().isoformat(), risk_score, tier, "active")
        )
        session_id = cur.lastrowid
    print(f"[ThreatIntel] Session {session_id} created for meter {meter_ip}")
    return session_id


def close_session(session_id: int, pcap_path: str = None, notes: str = None):
    with _get_conn() as conn:
        conn.execute(
            "UPDATE sandbox_sessions SET ended_at=?, status='closed', pcap_path=?, notes=? WHERE id=?",
            (datetime.utcnow().isoformat(), pcap_path, notes, session_id)
        )
    print(f"[ThreatIntel] Session {session_id} closed")


def log_interaction(session_id: int, direction: str, protocol: str,
                    raw_command: str, decoded_obis: str = None, response_sent: str = None):
    with _get_conn() as conn:
        conn.execute(
            """INSERT INTO meter_interactions
               (session_id, timestamp, direction, protocol, raw_command, decoded_obis, response_sent)
               VALUES (?,?,?,?,?,?,?)""",
            (session_id, datetime.utcnow().isoformat(), direction, protocol,
             raw_command, decoded_obis, response_sent)
        )


def log_indicator(session_id: int, indicator_type: str, value: str, severity: str = "medium"):
    with _get_conn() as conn:
        conn.execute(
            "INSERT INTO threat_indicators (session_id, indicator_type, value, severity, detected_at) VALUES (?,?,?,?,?)",
            (session_id, indicator_type, value, severity, datetime.utcnow().isoformat())
        )
    print(f"[ThreatIntel] ⚠  Indicator [{severity.upper()}] {indicator_type}: {value}")


def get_session_report(session_id: int) -> dict:
    with _get_conn() as conn:
        session = dict(conn.execute(
            "SELECT * FROM sandbox_sessions WHERE id=?", (session_id,)
        ).fetchone() or {})
        interactions = [dict(r) for r in conn.execute(
            "SELECT * FROM meter_interactions WHERE session_id=? ORDER BY timestamp", (session_id,)
        ).fetchall()]
        indicators = [dict(r) for r in conn.execute(
            "SELECT * FROM threat_indicators WHERE session_id=? ORDER BY detected_at", (session_id,)
        ).fetchall()]
    return {"session": session, "interactions": interactions, "indicators": indicators}


def list_sessions() -> list:
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT id, meter_ip, started_at, ended_at, risk_score, tier, status FROM sandbox_sessions ORDER BY id DESC"
        ).fetchall()
    return [dict(r) for r in rows]


if __name__ == "__main__":
    init_db()
    sid = create_session("192.168.1.100", 97.5, 4)
    log_interaction(sid, "inbound", "DLMS", "0F 00 28 00", "1.0.1.8.0.255", "Energy read")
    log_indicator(sid, "obis_enum", "1.0.1.8.0.255", "low")
    log_indicator(sid, "write_attempt", "DISCONNECT_CONTROL", "high")
    close_session(sid, notes="Test session")
    import pprint
    pprint.pprint(get_session_report(sid))
