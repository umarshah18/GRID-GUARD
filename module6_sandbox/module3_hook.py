"""
module3_hook.py — Integration bridge between Module 3 and Module 6

Drop this file into Module 3's directory and import it in response_engine.py.
When Module 3 triggers a T4 ISOLATE action, call sandbox_meter() here.

Usage in response_engine.py:
    from module3_hook import trigger_sandbox, release_sandbox
    ...
    if tier == 4:
        trigger_sandbox(meter_ip, risk_score=risk_score, tier=4)
"""

import sys
import os
import logging

log = logging.getLogger(__name__)

# Path to module6_sandbox — adjust if directory structure differs
MODULE6_PATH = os.path.join(os.path.dirname(__file__))
if MODULE6_PATH not in sys.path:
    sys.path.insert(0, MODULE6_PATH)

_initialized = False


def _ensure_initialized():
    global _initialized
    if not _initialized:
        try:
            import sandbox_manager as mgr
            mgr.initialize()
            _initialized = True
        except Exception as e:
            log.error(f"[Module3Hook] Failed to initialize Module 6: {e}")


def trigger_sandbox(meter_ip: str, risk_score: float = 100.0, tier: int = 4) -> dict:
    """
    Called by Module 3 when T4 ISOLATE is triggered for a meter.
    Returns sandbox session context dict.
    """
    _ensure_initialized()
    try:
        import sandbox_manager as mgr
        log.info(f"[Module3Hook] T{tier} ISOLATE → sandboxing {meter_ip} (risk={risk_score:.1f}%)")
        ctx = mgr.sandbox_meter(meter_ip, risk_score=risk_score, tier=tier)
        return ctx
    except Exception as e:
        log.error(f"[Module3Hook] Sandbox failed for {meter_ip}: {e}")
        return {}


def release_sandbox(meter_ip: str) -> dict:
    """
    Called when a meter is cleared and should be released from sandbox.
    Returns final session report.
    """
    _ensure_initialized()
    try:
        import sandbox_manager as mgr
        log.info(f"[Module3Hook] Releasing {meter_ip} from sandbox")
        return mgr.release_meter(meter_ip)
    except Exception as e:
        log.error(f"[Module3Hook] Release failed for {meter_ip}: {e}")
        return {}


def get_active_sandboxes() -> list:
    """Return list of currently sandboxed meters."""
    try:
        import sandbox_manager as mgr
        return mgr.get_active_sandboxes()
    except Exception:
        return []
