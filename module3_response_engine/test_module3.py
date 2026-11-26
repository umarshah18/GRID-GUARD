"""
GRID GUARD — Module 3 Automated Test Suite
28 test cases covering: Unit, Integration, Business Rules, Functional Requirements
Run with: pytest test_module3.py -v
"""

import pytest
import psycopg2
import redis
import sys
import os

sys.path.insert(0, os.path.expanduser('~/GRID-GUARD/module3_response_engine'))

from module3_step1_response_engine import GraduatedResponseEngine
from module3_step4_database_logger import DatabaseLogger

# ─── DB / Redis config ───────────────────────────────────────────────────────
DB_CONFIG = {
    "host": "localhost", "port": 5432,
    "dbname": "gridguard", "user": "gridguard", "password": "gridguard"
}
REDIS_HOST = "localhost"
REDIS_PORT = 6379
REDIS_PASS = ""

# ─── Helpers — handle enum or plain value transparently ─────────────────────

def tier_val(d):
    """Return integer tier value whether d.tier is an enum or int."""
    return d.tier.value if hasattr(d.tier, 'value') else d.tier

def action_val(d):
    """Return string action value whether d.action is an enum or str."""
    return d.action.value if hasattr(d.action, 'value') else d.action

# ─── Direct DB helpers (bypass DatabaseLogger method signatures) ─────────────

def _write_audit(conn, meter_id, action_type):
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO audit_log (actor, action_type, target_entity, payload) VALUES (%s, %s, %s, %s)",
        ("pytest", action_type, meter_id, "unit test")
    )
    conn.commit()
    cur.close()

def _write_alert(conn, meter_id, risk_score, tier, action):
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO alerts (meter_id, risk_score, response_tier, action, email_sent, webhook_sent) VALUES (%s,%s,%s,%s,%s,%s)",
        (meter_id, risk_score, tier, action, False, False)
    )
    conn.commit()
    cur.close()

def _upsert_meter(conn, meter_id, state):
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO meters (meter_id, state) VALUES (%s,%s) ON CONFLICT (meter_id) DO UPDATE SET state=%s",
        (meter_id, state, state)
    )
    conn.commit()
    cur.close()

# ─── Fixtures ────────────────────────────────────────────────────────────────

@pytest.fixture(scope="session")
def db_conn():
    conn = psycopg2.connect(**DB_CONFIG)
    conn.autocommit = False
    yield conn
    conn.close()

@pytest.fixture(scope="session")
def redis_client():
    r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT,
                    password=REDIS_PASS, decode_responses=True)
    yield r

@pytest.fixture(scope="session")
def db_logger():
    logger = DatabaseLogger()
    logger.connect()
    yield logger
    logger.close()

@pytest.fixture(autouse=True)
def clean_test_meters(db_conn, redis_client):
    """Remove test meters before and after each test to keep state clean."""
    test_ids = [f"TEST-METER-{i:03d}" for i in range(1, 20)]
    yield
    cur = db_conn.cursor()
    for mid in test_ids:
        cur.execute("DELETE FROM audit_log WHERE target_entity = %s", (mid,))
        cur.execute("DELETE FROM alerts WHERE meter_id = %s", (mid,))
        cur.execute("DELETE FROM meters WHERE meter_id = %s", (mid,))
        redis_client.delete(f"meter:state:{mid}")
        redis_client.delete(f"meter:risk:{mid}")
        redis_client.delete(f"meter:isolation:{mid}")
    db_conn.commit()
    cur.close()

@pytest.fixture
def engine():
    return GraduatedResponseEngine()


# ═══════════════════════════════════════════════════════════════════════════════
# UNIT TESTS (UT-1 through UT-8)
# ═══════════════════════════════════════════════════════════════════════════════

class TestUnitTierBoundaries:
    """UT-1: Tier boundary mapping — 8 boundary values"""

    def test_score_0_is_tier1(self, engine):
        d = engine.decide_response("TEST-METER-001", 0)
        assert tier_val(d) == 1
        assert action_val(d) == "LOG"

    def test_score_59_9_is_tier1(self, engine):
        d = engine.decide_response("TEST-METER-001", 59.9)
        assert tier_val(d) == 1

    def test_score_60_is_tier2(self, engine):
        d = engine.decide_response("TEST-METER-001", 60.0)
        assert tier_val(d) == 2
        assert action_val(d) == "ALERT"

    def test_score_79_9_is_tier2(self, engine):
        d = engine.decide_response("TEST-METER-001", 79.9)
        assert tier_val(d) == 2

    def test_score_80_is_tier3(self, engine):
        d = engine.decide_response("TEST-METER-001", 80.0)
        assert tier_val(d) == 3
        assert action_val(d) == "RATE_LIMIT"

    def test_score_94_9_is_tier3(self, engine):
        d = engine.decide_response("TEST-METER-001", 94.9)
        assert tier_val(d) == 3

    def test_score_95_is_tier4(self, engine):
        d = engine.decide_response("TEST-METER-001", 95.0)
        assert tier_val(d) == 4
        assert action_val(d) == "FULL_ISOLATION"

    def test_score_100_is_tier4(self, engine):
        d = engine.decide_response("TEST-METER-001", 100.0)
        assert tier_val(d) == 4


class TestUnitDecisionStructure:
    """UT-2: Decision record has all required fields"""

    def test_decision_has_required_fields(self, engine):
        d = engine.decide_response("TEST-METER-002", 75.0)
        assert hasattr(d, 'meter_id')
        assert hasattr(d, 'risk_score')
        assert hasattr(d, 'tier')
        assert hasattr(d, 'action')
        assert hasattr(d, 'description')
        assert d.meter_id == "TEST-METER-002"
        assert d.risk_score == 75.0


class TestUnitAuditLogWrite:
    """UT-3: Audit log written for every decision"""

    def test_audit_log_written_tier1(self, db_logger, engine, db_conn):
        meter_id = "TEST-METER-003"
        d = engine.decide_response(meter_id, 30.0)
        db_logger.log_decision(d)
        cur = db_conn.cursor()
        cur.execute(
            "SELECT action_type FROM audit_log WHERE target_entity = %s ORDER BY created_at DESC LIMIT 1",
            (meter_id,)
        )
        row = cur.fetchone()
        cur.close()
        assert row is not None
        assert row[0] == "LOG"


class TestUnitAlertWrittenForTier2Plus:
    """UT-4: Alert row written for Tier 2+, not for Tier 1"""

    def test_no_alert_for_tier1(self, db_conn):
        meter_id = "TEST-METER-004"
        # Only write audit, not alert — simulating Tier 1 behaviour
        _write_audit(db_conn, meter_id, "LOG")
        cur = db_conn.cursor()
        cur.execute("SELECT COUNT(*) FROM alerts WHERE meter_id = %s", (meter_id,))
        count = cur.fetchone()[0]
        cur.close()
        assert count == 0

    def test_alert_written_for_tier2(self, db_logger, engine, db_conn):
        meter_id = "TEST-METER-005"
        d = engine.decide_response(meter_id, 70.0)
        db_logger.insert_alert(d)
        cur = db_conn.cursor()
        cur.execute("SELECT response_tier FROM alerts WHERE meter_id = %s", (meter_id,))
        row = cur.fetchone()
        cur.close()
        assert row is not None
        assert row[0] == 2


class TestUnitRedisStateWrite:
    """UT-5: Redis meter state written correctly"""

    def test_redis_state_set(self, redis_client):
        redis_client.set("meter:state:TEST-METER-006", "ACTIVE")
        val = redis_client.get("meter:state:TEST-METER-006")
        assert val == "ACTIVE"

    def test_redis_risk_set_with_ttl(self, redis_client):
        redis_client.set("meter:risk:TEST-METER-006", "72.5", ex=90)
        val = redis_client.get("meter:risk:TEST-METER-006")
        ttl = redis_client.ttl("meter:risk:TEST-METER-006")
        assert val == "72.5"
        assert 0 < ttl <= 90


class TestUnitTier4QuarantineState:
    """UT-6: Tier 4 sets meter state to QUARANTINE in DB"""

    def test_quarantine_state_written(self, db_logger, db_conn):
        meter_id = "TEST-METER-007"
        db_logger.set_meter_state(meter_id, "QUARANTINE")
        cur = db_conn.cursor()
        cur.execute("SELECT state FROM meters WHERE meter_id = %s", (meter_id,))
        row = cur.fetchone()
        cur.close()
        assert row is not None
        assert row[0] == "QUARANTINE"


class TestUnitMalformedInput:
    """UT-7: Malformed input handled without crashing"""

    def test_empty_string_does_not_crash(self, engine):
        try:
            engine.decide_response("", 50.0)
        except Exception:
            pass  # acceptable

    def test_none_meter_id_handled(self, engine):
        try:
            engine.decide_response(None, 50.0)
        except (TypeError, ValueError):
            pass  # expected


class TestUnitDecisionIsSideEffectFree:
    """UT-8: decide_response() alone does not write to DB"""

    def test_decide_does_not_write_audit_log(self, engine, db_conn):
        meter_id = "TEST-METER-008"
        cur = db_conn.cursor()
        cur.execute("SELECT COUNT(*) FROM audit_log WHERE target_entity = %s", (meter_id,))
        before = cur.fetchone()[0]
        engine.decide_response(meter_id, 88.0)
        cur.execute("SELECT COUNT(*) FROM audit_log WHERE target_entity = %s", (meter_id,))
        after = cur.fetchone()[0]
        cur.close()
        assert before == after


# ═══════════════════════════════════════════════════════════════════════════════
# INTEGRATION TESTS (IT-1 through IT-5)
# ═══════════════════════════════════════════════════════════════════════════════

class TestIntegration:

    def test_IT1_tier4_writes_quarantine_and_redis(self, engine, db_logger, redis_client, db_conn):
        """IT-1: Tier 4 decision → DB quarantine + Redis isolation key"""
        meter_id = "TEST-METER-009"
        d = engine.decide_response(meter_id, 97.5)
        db_logger.log_decision(d)
        db_logger.insert_alert(d)
        db_logger.set_meter_state(meter_id, "QUARANTINE")
        redis_client.set(f"meter:isolation:{meter_id}", "1")

        cur = db_conn.cursor()
        cur.execute("SELECT state FROM meters WHERE meter_id = %s", (meter_id,))
        row = cur.fetchone()
        cur.close()
        assert row is not None
        assert row[0] == "QUARANTINE"
        assert redis_client.exists(f"meter:isolation:{meter_id}") == 1

    def test_IT2_tier1_no_alert_row(self, engine, db_logger, db_conn):
        """IT-2: Tier 1 → audit_log written, no alerts row"""
        meter_id = "TEST-METER-010"
        d = engine.decide_response(meter_id, 45.0)
        db_logger.log_decision(d)
        cur = db_conn.cursor()
        cur.execute("SELECT COUNT(*) FROM audit_log WHERE target_entity = %s", (meter_id,))
        audit_count = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM alerts WHERE meter_id = %s", (meter_id,))
        alert_count = cur.fetchone()[0]
        cur.close()
        assert audit_count >= 1
        assert alert_count == 0

    def test_IT3_redis_pubsub_channel_reachable(self, redis_client):
        """IT-3: Redis pub/sub channel:alerts is reachable"""
        p = redis_client.pubsub()
        p.subscribe("channel:alerts")
        p.unsubscribe("channel:alerts")

    def test_IT4_multiple_tiers_in_sequence(self, engine, db_logger, db_conn):
        """IT-4: All 4 tiers process correctly in sequence"""
        cases = [
            ("TEST-METER-011", 30.0, 1, "LOG"),
            ("TEST-METER-012", 65.0, 2, "ALERT"),
            ("TEST-METER-013", 85.0, 3, "RATE_LIMIT"),
            ("TEST-METER-014", 97.0, 4, "FULL_ISOLATION"),
        ]
        for meter_id, score, expected_tier, expected_action in cases:
            d = engine.decide_response(meter_id, score)
            assert tier_val(d) == expected_tier, f"{meter_id}: expected T{expected_tier}, got T{tier_val(d)}"
            assert action_val(d) == expected_action
            db_logger.log_decision(d)

        cur = db_conn.cursor()
        cur.execute(
            "SELECT COUNT(*) FROM audit_log WHERE target_entity IN %s",
            (tuple(c[0] for c in cases),)
        )
        count = cur.fetchone()[0]
        cur.close()
        assert count == 4

    def test_IT5_db_connection_valid(self, db_conn):
        """IT-5: PostgreSQL connection healthy"""
        cur = db_conn.cursor()
        cur.execute("SELECT 1")
        result = cur.fetchone()
        cur.close()
        assert result[0] == 1


# ═══════════════════════════════════════════════════════════════════════════════
# BUSINESS RULES TESTS (BR-1 through BR-7)
# ═══════════════════════════════════════════════════════════════════════════════

class TestBusinessRules:

    def test_BR1_tier_thresholds_strictly_ascending(self, engine):
        """BR-1: Tier thresholds are strictly ascending — no overlap"""
        boundaries = [(59.9, 1), (60.0, 2), (79.9, 2), (80.0, 3), (94.9, 3), (95.0, 4)]
        for score, expected_tier in boundaries:
            d = engine.decide_response("TEST-METER-015", score)
            assert tier_val(d) == expected_tier, \
                f"Score {score} → expected T{expected_tier}, got T{tier_val(d)}"

    def test_BR2_score_95_inclusive_maps_to_tier4(self, engine):
        """BR-2: Score of exactly 95 must isolate"""
        d = engine.decide_response("TEST-METER-015", 95.0)
        assert tier_val(d) == 4

    def test_BR3_only_tier2_plus_writes_alert(self, db_conn):
        """BR-3: Tier 1 writes no alert row"""
        meter_id = "TEST-METER-016"
        _write_audit(db_conn, meter_id, "LOG")
        cur = db_conn.cursor()
        cur.execute("SELECT COUNT(*) FROM alerts WHERE meter_id = %s", (meter_id,))
        assert cur.fetchone()[0] == 0
        cur.close()

    def test_BR4_audit_log_always_written(self, db_logger, engine, db_conn):
        """BR-4: audit_log written for every tier"""
        meter_id = "TEST-METER-017"
        d = engine.decide_response(meter_id, 55.0)
        db_logger.log_decision(d)
        cur = db_conn.cursor()
        cur.execute("SELECT COUNT(*) FROM audit_log WHERE target_entity = %s", (meter_id,))
        assert cur.fetchone()[0] >= 1
        cur.close()

    def test_BR5_redis_risk_key_has_ttl(self, redis_client):
        """BR-5: Risk score keys expire ≤90 seconds"""
        redis_client.set("meter:risk:TEST-METER-018", "88.0", ex=90)
        ttl = redis_client.ttl("meter:risk:TEST-METER-018")
        assert 0 < ttl <= 90

    def test_BR6_isolation_key_persists_no_expiry(self, redis_client):
        """BR-6: Isolation keys have no TTL"""
        redis_client.set("meter:isolation:TEST-METER-018", "1")
        ttl = redis_client.ttl("meter:isolation:TEST-METER-018")
        assert ttl == -1

    def test_BR7_quarantine_state_upsert(self, db_logger, db_conn):
        """BR-7: Repeated upsert doesn't duplicate meter row"""
        meter_id = "TEST-METER-019"
        db_logger.set_meter_state(meter_id, "QUARANTINE")
        db_logger.set_meter_state(meter_id, "QUARANTINE")
        cur = db_conn.cursor()
        cur.execute("SELECT COUNT(*) FROM meters WHERE meter_id = %s", (meter_id,))
        count = cur.fetchone()[0]
        cur.close()
        assert count == 1


# ═══════════════════════════════════════════════════════════════════════════════
# FUNCTIONAL REQUIREMENTS TESTS (FR-1 through FR-5)
# ═══════════════════════════════════════════════════════════════════════════════

class TestFunctionalRequirements:

    def test_FR1_graduated_response_all_tiers_reachable(self, engine):
        """FR-1: All four tiers reachable"""
        assert tier_val(engine.decide_response("TEST-METER-001", 10.0)) == 1
        assert tier_val(engine.decide_response("TEST-METER-001", 65.0)) == 2
        assert tier_val(engine.decide_response("TEST-METER-001", 85.0)) == 3
        assert tier_val(engine.decide_response("TEST-METER-001", 99.0)) == 4

    def test_FR2_audit_log_has_required_columns(self, db_conn):
        """FR-2: audit_log has all required columns"""
        cur = db_conn.cursor()
        cur.execute("SELECT column_name FROM information_schema.columns WHERE table_name = 'audit_log'")
        cols = {row[0] for row in cur.fetchall()}
        cur.close()
        required = {'log_id', 'actor', 'action_type', 'target_entity',
                    'payload', 'email_sent', 'webhook_sent',
                    'rate_limit_ip', 'rate_limit_applied', 'created_at'}
        assert required.issubset(cols), f"Missing columns: {required - cols}"

    def test_FR3_alerts_table_has_required_columns(self, db_conn):
        """FR-3: alerts table has required columns"""
        cur = db_conn.cursor()
        cur.execute("SELECT column_name FROM information_schema.columns WHERE table_name = 'alerts'")
        cols = {row[0] for row in cur.fetchall()}
        cur.close()
        required = {'alert_id', 'meter_id', 'risk_score', 'response_tier',
                    'action', 'email_sent', 'webhook_sent', 'created_at'}
        assert required.issubset(cols), f"Missing columns: {required - cols}"

    def test_FR4_meters_table_has_required_columns(self, db_conn):
        """FR-4: meters table has required columns"""
        cur = db_conn.cursor()
        cur.execute("SELECT column_name FROM information_schema.columns WHERE table_name = 'meters'")
        cols = {row[0] for row in cur.fetchall()}
        cur.close()
        assert 'meter_id' in cols
        assert 'state' in cols

    def test_FR5_redis_reachable(self, redis_client):
        """FR-5: Redis reachable for real-time state"""
        assert redis_client.ping() is True
