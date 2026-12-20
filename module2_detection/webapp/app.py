# webapp/app.py
# ─────────────────────────────────────────────────────────────
# Flask backend — serves HTML pages and REST API endpoints
# that the frontend JavaScript calls to get live model data.
# ─────────────────────────────────────────────────────────────

import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from flask import (
    Flask, render_template, jsonify,
    request, session, redirect, url_for
)
from functools import wraps
from predictor import predictor

# ── Module 3 integration ────────────────────────────────────────
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..', 'module3_response_engine'))
from module3_step4_database_logger import DatabaseLogger

db_logger = DatabaseLogger()
db_logger.connect()   # logs its own success/failure; app still runs if this fails

from redis_state_manager import RedisStateManager
from prometheus_client import Counter, Gauge, generate_latest, REGISTRY

state_manager = RedisStateManager(host=os.environ.get("REDIS_HOST", "localhost"), port=int(os.environ.get("REDIS_PORT", 6379)))

isolated_gauge = Gauge('gridguard_isolated_meters_current', 'Currently isolated meters')
avg_risk_gauge = Gauge('gridguard_average_risk_score', 'Average risk score across meters')
critical_gauge = Gauge('gridguard_critical_meters', 'Meters above critical risk threshold')

import threading
import json as json_module
import redis
from flask_socketio import SocketIO, emit

DASHBOARD_CHANNEL = "channel:alerts"


def background_redis_listener(socketio_instance):
    """Relays Module 3's pipeline notifications to connected browsers."""
    r = redis.Redis(host=os.environ.get("REDIS_HOST", "localhost"), port=int(os.environ.get("REDIS_PORT", 6379)), decode_responses=True)
    pubsub = r.pubsub()
    pubsub.subscribe(DASHBOARD_CHANNEL)
    print(f"[WebSocket] Listening for dashboard notifications on '{DASHBOARD_CHANNEL}'...")
    for message in pubsub.listen():
        if message["type"] != "message":
            continue
        try:
            data = json_module.loads(message["data"])
            socketio_instance.emit("new_response", data)
            print(f"[WebSocket] Pushed to dashboard: {data}")
        except Exception as e:
            print(f"[WebSocket] Error relaying message: {e}")
# ─────────────────────────────────────────────────────────────

# ── App Setup ──────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = 'gridguard-secret-key-2024'

socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ── Hardcoded credentials (no DB needed for FYP demo) ─────────
USERS = {
    "admin@gridguard.com": {
        "password": "gridguard123",
        "name":     "System Administrator",
        "role":     "Administrator"
    },
    "operator@gridguard.com": {
        "password": "operator123",
        "name":     "Security Operator",
        "role":     "Operator"
    },
    "analyst@gridguard.com": {
        "password": "analyst123",
        "name":     "Security Analyst",
        "role":     "Analyst"
    }
}

# ── Auth Decorator ─────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# ══════════════════════════════════════════════════════════════
#  PAGE ROUTES — serve HTML templates
# ══════════════════════════════════════════════════════════════

@app.route('/', methods=['GET'])
def index():
    if 'user' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        email    = request.form.get('email', '').strip()
        password = request.form.get('password', '').strip()

        if email in USERS and USERS[email]['password'] == password:
            session['user'] = {
                'email': email,
                'name':  USERS[email]['name'],
                'role':  USERS[email]['role'],
            }
            return redirect(url_for('dashboard'))
        else:
            error = 'Invalid email or password.'

    return render_template('login.html', error=error)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/dashboard')
@login_required
def dashboard():
    return render_template(
        'dashboard.html',
        user=session['user']
    )


@app.route('/traffic')
@login_required
def traffic():
    return render_template(
        'traffic.html',
        user=session['user']
    )


@app.route('/botnet')
@login_required
def botnet():
    return render_template(
        'botnet.html',
        user=session['user']
    )


# ── Module 3 — IDS/IPS Responses page ──────────────────────
@app.route('/ids-ips')
@login_required
def ids_ips():
    return render_template(
        'ids_ips.html',
        user=session['user']
    )
# ─────────────────────────────────────────────────────────────


# ══════════════════════════════════════════════════════════════
#  API ROUTES — called by JavaScript via fetch()
# ══════════════════════════════════════════════════════════════

@app.route('/api/status')
@login_required
def api_status():
    return jsonify({
        "status":        "online" if predictor.loaded else "offline",
        "models_loaded": predictor.loaded,
        "feature_count": len(predictor.features) if predictor.features else 0,
        "test_rows":     len(predictor.X_test) if predictor.X_test is not None else 0,
    })


@app.route('/api/summary')
@login_required
def api_summary():
    try:
        data = predictor.get_summary()
        return jsonify(data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/traffic')
@login_required
def api_traffic():
    try:
        data = predictor.get_traffic_stats()
        return jsonify(data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/flows')
@login_required
def api_flows():
    try:
        n    = min(int(request.args.get('n', 50)), 200)
        data = predictor.predict_sample(n=n)
        return jsonify({"flows": data, "count": len(data)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/scan', methods=['POST'])
@login_required
def api_scan():
    try:
        body     = request.get_json(silent=True) or {}
        meter_id = body.get('meter_id', None)
        data     = predictor.scan_meter(meter_id=meter_id)
        return jsonify(data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/timeline')
@login_required
def api_timeline():
    try:
        summary  = predictor.get_summary()
        return jsonify({
            "timeline": summary.get("timeline", []),
            "count":    len(summary.get("timeline", []))
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/features')
@login_required
def api_features():
    try:
        summary = predictor.get_summary()
        return jsonify(summary.get("feature_importance", {}))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/histogram')
@login_required
def api_histogram():
    try:
        summary = predictor.get_summary()
        return jsonify(summary.get("histogram", {}))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/user')
@login_required
def api_user():
    return jsonify(session.get('user', {}))


# ══════════════════════════════════════════════════════════════
#  MODULE 3 API ROUTES — IDS/IPS Responses
# ══════════════════════════════════════════════════════════════

@app.route('/api/response-log')
@login_required
def api_response_log():
    if not db_logger.connected:
        return jsonify({"error": "Database not connected", "actions": [], "count": 0}), 503

    limit = min(int(request.args.get('limit', 50)), 500)
    actions = db_logger.get_recent_actions(limit=limit)

    TIER_BY_ACTION = {"LOG": 1, "ALERT": 2, "RATE_LIMIT": 3, "FULL_ISOLATION": 4}
    for a in actions:
        a["tier"] = TIER_BY_ACTION.get(a.get("action_type"), None)
        a["risk_score"] = None
        a["description"] = ""
        try:
            import ast
            payload = ast.literal_eval(a.get("payload", "{}")) if a.get("payload") else {}
            a["risk_score"] = payload.get("risk_score")
            a["description"] = payload.get("description", "")
        except Exception:
            pass

    return jsonify({"actions": actions, "count": len(actions)})


@app.route('/api/response-counts')
@login_required
def api_response_counts():
    """Returns count of actions per tier, for the summary cards."""
    if not db_logger.connected:
        return jsonify({"error": "Database not connected", "counts": {}}), 503

    counts = db_logger.get_action_counts()
    return jsonify({"counts": counts, "total": sum(counts.values())})


# ══════════════════════════════════════════════════════════════
#  MODULE 3 — FE-5: STATE MANAGEMENT ENDPOINTS
# ══════════════════════════════════════════════════════════════

@app.route('/api/module3/meter-state/<meter_id>', methods=['GET'])
@login_required
def get_meter_state(meter_id):
    try:
        state = state_manager.get_meter_state(meter_id)
        if state:
            return jsonify({'status': 'success', 'meter_id': meter_id, 'state': state})
        return jsonify({'status': 'not_found', 'message': f'No state for {meter_id}'}), 404
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


@app.route('/api/module3/all-meter-states', methods=['GET'])
@login_required
def get_all_meter_states():
    try:
        states = state_manager.get_all_meter_states()
        return jsonify({'status': 'success', 'total': len(states), 'states': states})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


@app.route('/api/module3/system-metrics', methods=['GET'])
@login_required
def get_system_metrics():
    try:
        metrics = state_manager.get_system_metrics()
        return jsonify({'status': 'success', 'metrics': metrics})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


@app.route('/api/module3/isolated-meters', methods=['GET'])
@login_required
def get_isolated_meters():
    try:
        isolated = state_manager.get_isolated_meters()
        states = {mid: state_manager.get_meter_state(mid) for mid in isolated}
        return jsonify({'status': 'success', 'count': len(isolated), 'isolated_meters': states})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


@app.route('/metrics', methods=['GET'])
def prometheus_metrics():
    """Prometheus scrapes this. No @login_required -- Prometheus can't log in."""
    metrics = state_manager.get_system_metrics()
    isolated_gauge.set(metrics.get('isolation_count', 0))
    avg_risk_gauge.set(metrics.get('average_risk_score', 0))
    critical_gauge.set(metrics.get('critical_count', 0))
    return generate_latest(REGISTRY), 200, {'Content-Type': 'text/plain'}


# ══════════════════════════════════════════════════════════════
#  RUN
# ══════════════════════════════════════════════════════════════


# ══════════════════════════════════════════════════════════════
# MODULE 4: SANDBOXING & ISOLATION
# ══════════════════════════════════════════════════════════════

@app.route('/sandbox')
@login_required
def sandbox():
    return render_template('module4_sandbox.html', user=session['user'])

@app.route('/api/module4/quarantined-meters', methods=['GET'])
@login_required
def get_quarantined_meters():
    try:
        isolated_set = [k.replace("meter:isolation:", "") for k in (state_manager.redis.keys("meter:isolation:*") or [])] if state_manager.redis else []
        if not isolated_set:
            return jsonify([])
        result = []
        for meter_id in sorted(isolated_set):
            meter_state = json_module.loads(state_manager.redis.get(f"meter:state:{meter_id}") or "{}") if state_manager.redis else {}
            ip = meter_state.get("ip", "—")
            result.append({
                "meter_id": meter_id,
                "ip_address": ip if ip else "—",
                "state": "QUARANTINE",
                "last_updated": meter_state.get("last_seen", "")
            })
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/module4/release/<meter_id>', methods=['POST'])
@login_required
def release_meter_api(meter_id):
    if not db_logger.connected:
        return jsonify({"error": "Database not connected"}), 503
    try:
        from datetime import datetime as _dt
        data = request.get_json()
        analyst_notes = data.get('notes', '') if data else ''
        cursor = db_logger.conn.cursor()
        cursor.execute("UPDATE meters SET state = %s, last_updated = %s WHERE meter_id = %s", ('NORMAL', _dt.now(), meter_id))
        cursor.execute("INSERT INTO audit_log (actor, action_type, target_entity, payload, created_at) VALUES (%s, %s, %s, %s, %s)", (session['user']['email'], 'RELEASE', meter_id, json_module.dumps({'action': 'RELEASE', 'notes': analyst_notes}), _dt.now()))
        db_logger.conn.commit()
        cursor.close()
        state_manager.redis.delete(f"meter:isolation:{meter_id}") if state_manager.redis else None
        if state_manager.redis:
            state = json_module.loads(state_manager.redis.get(f"meter:state:{meter_id}") or "{}")
            state["risk_score"] = 0.30
            state_manager.redis.set(f"meter:state:{meter_id}", json_module.dumps(state))
            state_manager.redis.set(f"meter:released:{meter_id}", "1", ex=3600)
        # state cleared via isolation key deletion
        return jsonify({"status": "released", "meter_id": meter_id, "timestamp": _dt.now().isoformat()})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/module4/stats', methods=['GET'])
@login_required
def get_module4_stats():
    if not db_logger.connected:
        return jsonify({"error": "Database not connected"}), 503
    try:
        isolated_set = [k.replace("meter:isolation:", "") for k in (state_manager.redis.keys("meter:isolation:*") or [])] if state_manager.redis else []
        isolation_count = len(isolated_set)
        import psycopg2.extras
        cursor = db_logger.conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cursor.execute("SELECT COUNT(*) as count FROM audit_log WHERE action_type = 'RELEASE' AND DATE(created_at) = CURRENT_DATE")
        released_count = cursor.fetchone()['count']
        cursor.close()
        return jsonify({"isolation_count": isolation_count, "dnat_count": isolation_count, "pcap_count": isolation_count, "released_count": released_count})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/actions/parsed', methods=['GET'])
def api_actions_parsed():
    try:
        if not db_logger.connected:
            return jsonify({'error': 'Database not connected', 'actions': []})
        import psycopg2.extras
        cursor = db_logger.conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        limit = min(int(request.args.get('limit', 100)), 500)
        cursor.execute("""
            SELECT target_entity, action_type, payload,
                   email_sent, webhook_sent,
                   rate_limit_ip, rate_limit_applied, created_at
            FROM audit_log
            ORDER BY created_at DESC
            LIMIT %s
        """, (limit,))
        rows = cursor.fetchall()
        cursor.close()
        actions = []
        for r in rows:
            risk_score = None
            if r['payload']:
                try:
                    import ast
                    p = ast.literal_eval(r['payload']) if isinstance(r['payload'], str) else r['payload']
                    risk_score = round(float(p.get('risk_score', 0)), 1)
                except Exception:
                    pass
            actions.append({
                'meter_id':           r['target_entity'],
                'action_type':        r['action_type'],
                'risk_score':         risk_score,
                'email_sent':         r['email_sent'],
                'webhook_sent':       r['webhook_sent'],
                'rate_limit_ip':      r['rate_limit_ip'],
                'rate_limit_applied': r['rate_limit_applied'],
                'created_at':         r['created_at'].isoformat() if r['created_at'] else None,
            })
        return jsonify({'actions': actions})
    except Exception as e:
        return jsonify({'error': str(e), 'actions': []})

@app.route('/api/rate-limits', methods=['GET'])
def api_rate_limits():
    try:
        if not db_logger.connected:
            return jsonify({'error': 'Database not connected', 'actions': []})
        import psycopg2.extras
        cursor = db_logger.conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cursor.execute("""
            SELECT target_entity, payload, rate_limit_ip, rate_limit_applied, created_at
            FROM audit_log
            WHERE action_type = 'RATE_LIMIT'
            ORDER BY created_at DESC
            LIMIT 50
        """)
        rows = cursor.fetchall()
        cursor.close()
        actions = []
        for r in rows:
            risk_score = None
            if r['payload']:
                try:
                    import ast
                    p = ast.literal_eval(r['payload']) if isinstance(r['payload'], str) else r['payload']
                    risk_score = round(float(p.get('risk_score', 0)), 1)
                except Exception:
                    pass
            actions.append({
                'meter_id':           r['target_entity'],
                'risk_score':         risk_score,
                'rate_limit_ip':      r['rate_limit_ip'],
                'rate_limit_applied': r['rate_limit_applied'],
                'created_at':         r['created_at'].isoformat() if r['created_at'] else None,
            })
        return jsonify({'actions': actions})
    except Exception as e:
        return jsonify({'error': str(e), 'actions': []})


import sqlite3 as _sqlite3
_M6_DB = "/home/kali/workspace/GRID-GUARD/module6_sandbox/threat_intel.db"

def _m6_query(sql, params=()):
    try:
        conn = _sqlite3.connect(_M6_DB)
        conn.row_factory = _sqlite3.Row
        rows = conn.execute(sql, params).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        return []

@app.route("/api/module6/sessions", methods=["GET"])
def m6_sessions():
    rows = _m6_query("SELECT id, meter_ip, started_at, ended_at, risk_score, tier, status, pcap_path FROM sandbox_sessions ORDER BY id DESC LIMIT 50")
    return jsonify(rows)

@app.route("/api/module6/indicators/<int:session_id>", methods=["GET"])
def m6_indicators(session_id):
    rows = _m6_query("SELECT indicator_type, value, severity, detected_at FROM threat_indicators WHERE session_id=? ORDER BY detected_at", (session_id,))
    return jsonify(rows)

@app.route("/api/module6/interactions/<int:session_id>", methods=["GET"])
def m6_interactions(session_id):
    rows = _m6_query("SELECT timestamp, direction, protocol, raw_command, decoded_obis, response_sent FROM meter_interactions WHERE session_id=? ORDER BY timestamp", (session_id,))
    return jsonify(rows)


# ── Settings page ──
@app.route('/settings')
@login_required
def settings_page():
    return render_template('settings.html')

@app.route('/api/settings/thresholds', methods=['POST'])
@login_required
def save_thresholds():
    data = request.get_json() or {}
    # Store in Redis for pipeline to read
    if state_manager.redis:
        state_manager.redis.hset('gridguard:settings', mapping={
            't1_max': data.get('t1_max', 40),
            't2_max': data.get('t2_max', 70),
            't3_max': data.get('t3_max', 90),
        })
    return jsonify({'status': 'ok'})

@app.route('/api/settings/sandbox', methods=['POST'])
@login_required
def save_sandbox():
    data = request.get_json() or {}
    if state_manager.redis:
        state_manager.redis.hset('gridguard:settings', mapping={
            'auto_release': str(data.get('auto_release', False)),
            'release_threshold': data.get('release_threshold', 30),
            'max_sandbox': data.get('max_sandbox', 10),
        })
    return jsonify({'status': 'ok'})

@app.route('/api/settings/status', methods=['GET'])
@login_required
def settings_status():
    redis_ok = False
    postgres_ok = False
    active_meters = 0
    isolated_meters = 0

    try:
        if state_manager.redis:
            state_manager.redis.ping()
            redis_ok = True
            active_meters = len(state_manager.redis.keys('meter:state:*') or [])
            isolated_meters = len(state_manager.redis.keys('meter:isolation:*') or [])
    except Exception:
        pass

    try:
        conn = db_logger.conn
        if conn and not conn.closed:
            conn.cursor().execute('SELECT 1')
            postgres_ok = True
    except Exception:
        pass

    return jsonify({
        'redis': redis_ok,
        'postgres': postgres_ok,
        'pipeline_active': active_meters > 0,
        'active_meters': active_meters,
        'isolated_meters': isolated_meters,
    })

if __name__ == '__main__':
    print("="*55)
    print("  GRID GUARD — Flask Web Application")
    print("="*55)
    print(f"  Models loaded : {predictor.loaded}")
    print(f"  Test rows     : {len(predictor.X_test) if predictor.X_test is not None else 0:,}")
    print(f"  DB connected  : {db_logger.connected}")
    print()
    print("  Open in browser: http://127.0.0.1:5000")
    print("="*55)
    print()
    print("  Login credentials:")
    print("  admin@gridguard.com    / gridguard123")
    print("  operator@gridguard.com / operator123")
    print("  analyst@gridguard.com  / analyst123")
    print("="*55)
    listener_thread = threading.Thread(target=background_redis_listener, args=(socketio,), daemon=True)
    listener_thread.start()
    socketio.run(app, debug=True, host='0.0.0.0', port=5000, allow_unsafe_werkzeug=True)

