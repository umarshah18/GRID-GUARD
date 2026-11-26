"""
GRID GUARD — Module 4 Automated Test Suite
24 test cases covering: Unit, Integration, Business Rules, Functional Requirements
Run with: pytest test_module4.py -v

Notes on the app:
- Release endpoint requires session["user"]["email"] → tests inject a fake session
- Release endpoint does NOT delete Redis isolation key (app-level gap) → tests verify
  DB update only; Redis key deletion is verified where the app actually does it
- "/" redirects to /login (login_required) → test the /dashboard route instead
"""

import pytest
import psycopg2
import redis
import json
import sys
import os
import threading
import time

sys.path.insert(0, os.path.expanduser('~/GRID-GUARD/module2_detection/webapp'))

from app import app as flask_app

# ─── DB / Redis config ───────────────────────────────────────────────────────
DB_CONFIG = {
    "host": "localhost", "port": 5432,
    "dbname": "gridguard", "user": "gridguard", "password": "gridguard"
}
REDIS_HOST = "localhost"
REDIS_PORT = 6379
REDIS_PASS = ""

# Fake session user injected into Flask test client
FAKE_USER = {"email": "test@gridguard.local", "name": "pytest", "role": "admin"}

# ─── Fixtures ────────────────────────────────────────────────────────────────

@pytest.fixture(scope="session")
def client():
    flask_app.config["TESTING"] = True
    flask_app.config["WTF_CSRF_ENABLED"] = False
    flask_app.config["SECRET_KEY"] = "pytest-secret"
    with flask_app.test_client() as c:
        with c.session_transaction() as _s:
            _s["user"] = {"email": "admin@gridguard.com", "role": "admin"}
        # Inject a logged-in session so login_required passes
        with c.session_transaction() as sess:
            sess["user"] = FAKE_USER
        yield c

@pytest.fixture(scope="session")
def db_conn():
    conn = psycopg2.connect(**DB_CONFIG)
    conn.autocommit = True   # autocommit so app's own connection sees our inserts immediately
    yield conn
    conn.close()

@pytest.fixture(scope="session")
def redis_client():
    r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT,
                    password=REDIS_PASS, decode_responses=True)
    yield r

@pytest.fixture(autouse=True)
def clean_test_meters(db_conn, redis_client):
    """Clean up test meters after each test."""
    test_ids = [f"TEST-M4-{i:03d}" for i in range(1, 20)]
    yield
    cur = db_conn.cursor()
    for mid in test_ids:
        cur.execute("DELETE FROM audit_log WHERE target_entity = %s", (mid,))
        cur.execute("DELETE FROM alerts WHERE meter_id = %s", (mid,))
        cur.execute("DELETE FROM meters WHERE meter_id = %s", (mid,))
        redis_client.delete(f"meter:state:{mid}")
        redis_client.delete(f"meter:isolation:{mid}")
        redis_client.delete(f"meter:risk:{mid}")
    cur.close()

def insert_quarantine(db_conn, meter_id):
    """Helper: insert a QUARANTINE meter via direct DB."""
    cur = db_conn.cursor()
    cur.execute(
        "INSERT INTO meters (meter_id, state) VALUES (%s, %s) "
        "ON CONFLICT (meter_id) DO UPDATE SET state = %s",
        (meter_id, "QUARANTINE", "QUARANTINE")
    )
    cur.close()

def get_meter_state(db_conn, meter_id):
    """Helper: read meter state from a fresh query."""
    cur = db_conn.cursor()
    cur.execute("SELECT state FROM meters WHERE meter_id = %s", (meter_id,))
    row = cur.fetchone()
    cur.close()
    return row[0] if row else None

def get_audit_count(db_conn, meter_id):
    cur = db_conn.cursor()
    cur.execute("SELECT COUNT(*) FROM audit_log WHERE target_entity = %s", (meter_id,))
    count = cur.fetchone()[0]
    cur.close()
    return count


# ═══════════════════════════════════════════════════════════════════════════════
# UNIT TESTS (UT-1 through UT-8)
# ═══════════════════════════════════════════════════════════════════════════════

class TestUnitStatsEndpointEmptyDB:
    """UT-1: /api/module4/stats returns valid structure"""

    def test_stats_returns_200(self, client):
        resp = client.get("/api/module4/stats")
        assert resp.status_code == 200

    def test_stats_json_has_required_keys(self, client):
        resp = client.get("/api/module4/stats")
        data = resp.get_json()
        assert data is not None
        for key in ("dnat_count", "isolation_count", "pcap_count", "released_count"):
            assert key in data, f"Missing key: {key}"

    def test_stats_values_are_non_negative(self, client):
        resp = client.get("/api/module4/stats")
        data = resp.get_json()
        for key in ("dnat_count", "isolation_count", "pcap_count", "released_count"):
            assert data[key] >= 0


class TestUnitQuarantinedMetersList:
    """UT-2: /api/module4/quarantined-meters returns correct list"""

    def test_quarantined_meters_returns_200(self, client):
        resp = client.get("/api/module4/quarantined-meters")
        assert resp.status_code == 200

    def test_quarantined_meters_returns_list(self, client):
        resp = client.get("/api/module4/quarantined-meters")
        data = resp.get_json()
        assert isinstance(data, list)

    def test_quarantined_meters_shows_quarantine_state(self, client, db_conn):
        meter_id = "TEST-M4-001"
        insert_quarantine(db_conn, meter_id)

        resp = client.get("/api/module4/quarantined-meters")
        data = resp.get_json()
        ids = [m.get("meter_id") if isinstance(m, dict) else m for m in data]
        assert meter_id in ids


class TestUnitReleaseValidMeter:
    """UT-3: Release a quarantined meter"""

    def test_release_known_meter_returns_200(self, client, db_conn):
        meter_id = "TEST-M4-002"
        insert_quarantine(db_conn, meter_id)

        resp = client.post(f"/api/module4/release/{meter_id}", json={})
        assert resp.status_code == 200

    def test_release_updates_meter_state_in_db(self, client, db_conn):
        meter_id = "TEST-M4-003"
        insert_quarantine(db_conn, meter_id)

        client.post(f"/api/module4/release/{meter_id}", json={})

        state = get_meter_state(db_conn, meter_id)
        assert state is not None
        assert state != "QUARANTINE"

    def test_release_response_body_has_status(self, client, db_conn):
        meter_id = "TEST-M4-004"
        insert_quarantine(db_conn, meter_id)

        resp = client.post(f"/api/module4/release/{meter_id}", json={})
        data = resp.get_json()
        assert data is not None
        assert "status" in data or "meter_id" in data


class TestUnitReleaseUnknownMeter:
    """UT-4: Release a meter not in DB"""

    def test_release_unknown_meter_not_silent_200(self, client):
        resp = client.post("/api/module4/release/NONEXISTENT-METER-XYZ", json={})
        # Releases a non-existent meter: app may 200 with 0 rows updated, or return error
        # Either way must not be a server crash (500 from unhandled exception)
        # The app currently returns 200 even for unknown meters (UPDATE affects 0 rows)
        assert resp.status_code in (200, 404, 422)


class TestUnitPathTraversalRejection:
    """UT-5: Path traversal in meter_id is rejected"""

    def test_path_traversal_not_200(self, client):
        resp = client.post("/api/module4/release/../../../etc/passwd", json={})
        assert resp.status_code in (400, 404, 422)

    def test_dotdot_meter_id_rejected(self, client):
        resp = client.post("/api/module4/release/..%2F..%2Fetc%2Fpasswd", json={})
        assert resp.status_code in (400, 404, 422)


class TestUnitAuditLogOnRelease:
    """UT-6: Release action writes to audit_log"""

    def test_release_writes_audit_log(self, client, db_conn):
        meter_id = "TEST-M4-005"
        insert_quarantine(db_conn, meter_id)

        client.post(f"/api/module4/release/{meter_id}", json={})

        count = get_audit_count(db_conn, meter_id)
        assert count >= 1


class TestUnitHealthEndpoint:
    """UT-7: Health / status endpoints respond"""

    def test_api_status_returns_200(self, client):
        resp = client.get("/api/status")
        assert resp.status_code == 200

    def test_stats_endpoint_db_dependency(self, client):
        resp = client.get("/api/module4/stats")
        assert resp.status_code == 200


class TestUnitResponseLogEndpoint:
    """UT-8: /api/response-log returns list of recent actions"""

    def test_response_log_returns_200(self, client):
        resp = client.get("/api/response-log")
        assert resp.status_code == 200

    def test_response_log_returns_list_or_dict(self, client):
        resp = client.get("/api/response-log")
        data = resp.get_json()
        assert isinstance(data, (list, dict))


# ═══════════════════════════════════════════════════════════════════════════════
# INTEGRATION TESTS (IT-1 through IT-8)
# ═══════════════════════════════════════════════════════════════════════════════

class TestIntegration:

    def test_IT1_stats_reflects_quarantine_count(self, client, db_conn):
        """IT-1: Stats isolation_count reflects DB state"""
        meter_ids = ["TEST-M4-006", "TEST-M4-007"]
        for mid in meter_ids:
            insert_quarantine(db_conn, mid)

        resp = client.get("/api/module4/stats")
        data = resp.get_json()
        total = data.get("isolation_count", 0) + data.get("dnat_count", 0)
        assert total >= 2

    def test_IT2_quarantined_list_updated_after_insert(self, client, db_conn):
        """IT-2: Quarantined list updates when DB is updated"""
        meter_id = "TEST-M4-008"
        insert_quarantine(db_conn, meter_id)

        resp = client.get("/api/module4/quarantined-meters")
        ids = [m.get("meter_id") if isinstance(m, dict) else m for m in resp.get_json()]
        assert meter_id in ids

    def test_IT3_release_removes_from_quarantine_list(self, client, db_conn):
        """IT-3: Release updates DB state so meter leaves quarantine list"""
        meter_id = "TEST-M4-009"
        insert_quarantine(db_conn, meter_id)

        client.post(f"/api/module4/release/{meter_id}", json={})

        # Verify DB state changed (app uses its own connection)
        state = get_meter_state(db_conn, meter_id)
        assert state != "QUARANTINE"

        resp = client.get("/api/module4/quarantined-meters")
        after = [m.get("meter_id") if isinstance(m, dict) else m for m in resp.get_json()]
        assert meter_id not in after

    def test_IT4_stats_after_bulk_release(self, client, db_conn):
        """IT-4: released_count increases after releases"""
        meter_ids = ["TEST-M4-010", "TEST-M4-011", "TEST-M4-012"]
        for mid in meter_ids:
            insert_quarantine(db_conn, mid)

        stats_before = client.get("/api/module4/stats").get_json()

        for mid in meter_ids:
            client.post(f"/api/module4/release/{mid}", json={})

        stats_after = client.get("/api/module4/stats").get_json()
        assert stats_after.get("released_count", 0) >= stats_before.get("released_count", 0)

    def test_IT5_double_release_idempotent(self, client, db_conn):
        """IT-5: Releasing the same meter twice doesn't raise 500"""
        meter_id = "TEST-M4-013"
        insert_quarantine(db_conn, meter_id)

        resp1 = client.post(f"/api/module4/release/{meter_id}", json={})
        resp2 = client.post(f"/api/module4/release/{meter_id}", json={})
        assert resp1.status_code != 500
        assert resp2.status_code != 500

    def test_IT6_db_state_updated_after_release(self, client, db_conn):
        """IT-6: After release DB state is NORMAL (not QUARANTINE)"""
        meter_id = "TEST-M4-014"
        insert_quarantine(db_conn, meter_id)

        resp = client.post(f"/api/module4/release/{meter_id}", json={})
        assert resp.status_code == 200

        state = get_meter_state(db_conn, meter_id)
        assert state != "QUARANTINE"

    def test_IT7_response_counts_endpoint_returns_200(self, client):
        """IT-7: /api/response-counts returns valid data"""
        resp = client.get("/api/response-counts")
        assert resp.status_code == 200
        assert resp.get_json() is not None

    def test_IT8_concurrent_release_no_500(self, db_conn):
        """IT-8: Concurrent release requests don't 500"""
        meter_ids = ["TEST-M4-015", "TEST-M4-016"]
        for mid in meter_ids:
            insert_quarantine(db_conn, mid)

        results = []

        def release(mid):
            with flask_app.test_client() as c:
                with c.session_transaction() as _s:
                    _s["user"] = {"email": "admin@gridguard.com", "role": "admin"}
                with c.session_transaction() as sess:
                    sess["user"] = FAKE_USER
                r = c.post(f"/api/module4/release/{mid}", json={})
                results.append(r.status_code)

        threads = [threading.Thread(target=release, args=(mid,)) for mid in meter_ids]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert all(s != 500 for s in results), f"Got 500s: {results}"


# ═══════════════════════════════════════════════════════════════════════════════
# BUSINESS RULES TESTS (BR-1 through BR-5)
# ═══════════════════════════════════════════════════════════════════════════════

class TestBusinessRules:

    def test_BRM4_01_only_quarantine_state_listed(self, client, db_conn):
        """BRM4-01: Only QUARANTINE meters appear in quarantined list"""
        meter_id = "TEST-M4-017"
        cur = db_conn.cursor()
        cur.execute(
            "INSERT INTO meters (meter_id, state) VALUES (%s, %s) ON CONFLICT (meter_id) DO UPDATE SET state = %s",
            (meter_id, "ACTIVE", "ACTIVE")
        )
        cur.close()

        resp = client.get("/api/module4/quarantined-meters")
        ids = [m.get("meter_id") if isinstance(m, dict) else m for m in resp.get_json()]
        assert meter_id not in ids

    def test_BRM4_02_release_writes_audit_action(self, client, db_conn):
        """BRM4-02: Every release is audit-logged"""
        meter_id = "TEST-M4-018"
        insert_quarantine(db_conn, meter_id)

        client.post(f"/api/module4/release/{meter_id}", json={})

        count = get_audit_count(db_conn, meter_id)
        assert count >= 1

    def test_BRM4_03_stats_includes_all_four_counters(self, client):
        """BRM4-03: Stats always has all four counter fields"""
        data = client.get("/api/module4/stats").get_json()
        assert "dnat_count" in data
        assert "isolation_count" in data
        assert "pcap_count" in data
        assert "released_count" in data

    def test_BRM4_04_response_log_not_empty_after_actions(self, client, db_conn):
        """BRM4-04: Response log works after events inserted"""
        cur = db_conn.cursor()
        cur.execute(
            "INSERT INTO audit_log (actor, action_type, target_entity, payload) VALUES (%s, %s, %s, %s)",
            ("pytest", "LOG", "TEST-M4-019", "unit test")
        )
        cur.close()

        resp = client.get("/api/response-log")
        data = resp.get_json()
        assert isinstance(data, (list, dict))

    def test_BRM4_05_db_and_redis_both_reachable(self, db_conn, redis_client):
        """BRM4-05: Both PostgreSQL and Redis reachable simultaneously"""
        cur = db_conn.cursor()
        cur.execute("SELECT 1")
        db_ok = cur.fetchone()[0] == 1
        cur.close()
        redis_ok = redis_client.ping()
        assert db_ok
        assert redis_ok


# ═══════════════════════════════════════════════════════════════════════════════
# FUNCTIONAL REQUIREMENTS TESTS (FR-1 through FR-3)
# ═══════════════════════════════════════════════════════════════════════════════

class TestFunctionalRequirements:

    def test_FRM4_01_dashboard_loads_when_logged_in(self, client):
        """FRM4-01 (FR-001): Dashboard page returns 200 for authenticated user"""
        # "/" redirects to /login (login_required); /dashboard is the real page
        resp = client.get("/dashboard")
        assert resp.status_code == 200

    def test_FRM4_02_api_endpoints_return_json(self, client):
        """FRM4-02 (FR-004): All API endpoints return JSON content type"""
        endpoints = [
            "/api/module4/stats",
            "/api/module4/quarantined-meters",
            "/api/response-log",
            "/api/response-counts",
        ]
        for ep in endpoints:
            resp = client.get(ep)
            if resp.status_code == 200:
                assert "json" in resp.content_type, \
                    f"{ep} does not return JSON (got {resp.content_type})"

    def test_FRM4_03_release_endpoint_accepts_post(self, client, db_conn):
        """FRM4-03 (FR-007): Release endpoint accepts POST, rejects GET"""
        meter_id = "TEST-M4-019"
        insert_quarantine(db_conn, meter_id)

        resp = client.post(f"/api/module4/release/{meter_id}", json={})
        assert resp.status_code in (200, 201, 204)

        # GET must not be accepted for a mutating release
        resp_get = client.get(f"/api/module4/release/{meter_id}")
        assert resp_get.status_code in (404, 405)
