# module3_detection_feed.py
import redis
import json
import time
import random
from datetime import datetime

REDIS_HOST = 'localhost'
REDIS_PORT = 6379
CHANNEL = 'channel:risk_updates'

meter_ids = [f"FLOW-{i:04d}" for i in range(1, 21)]
ip_map = {f"FLOW-{i:04d}": f"10.99.{(i*13) % 254 + 1}.{(i*7+3) % 254 + 1}" for i in range(1, 21)}

TIER4_METERS = set(random.sample(meter_ids, 3))
LOCK_AFTER_SECONDS = 300  # 5 minutes

def get_risk_score(meter_id: str, elapsed: float) -> float:
    if elapsed >= LOCK_AFTER_SECONDS and meter_id in TIER4_METERS:
        return random.uniform(91.0, 99.0)
    r = random.random()
    if r < 0.40:
        return random.uniform(5.0, 39.9)
    elif r < 0.70:
        return random.uniform(40.0, 69.9)
    else:
        return random.uniform(70.0, 89.9)  # capped at T3 until lock time

def main():
    r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
    r.ping()
    start_time = time.time()
    print(f"[Feed] Connected. Simulating {len(meter_ids)} meters.")
    print(f"[Feed] Tier 4 locks after 5 min: {sorted(TIER4_METERS)}")
    for key in r.keys("meter:isolation:*") + r.keys("meter:released:*") + r.keys("meter:state:*"):
        r.delete(key)
    print("[Feed] Cleared stale Redis state.")

    cycle = 0
    while True:
        cycle += 1
        elapsed = time.time() - start_time
        print(f"\n[Feed] === Cycle {cycle} | Elapsed {elapsed:.0f}s ===")
        for meter_id in meter_ids:
            risk = get_risk_score(meter_id, elapsed)
            ip = ip_map[meter_id]
            payload = {
                "meter_id": meter_id,
                "risk_score": round(risk, 2),
                "ip_address": ip,
                "timestamp": datetime.utcnow().isoformat(),
                "cycle": cycle
            }
            r.publish(CHANNEL, json.dumps(payload))
            tier = "T4" if risk >= 90 else "T3" if risk >= 70 else "T2" if risk >= 40 else "T1"
            print(f"  [{tier}] {meter_id} ({ip}) risk={risk:.1f}%")
        time.sleep(10)

if __name__ == "__main__":
    main()
