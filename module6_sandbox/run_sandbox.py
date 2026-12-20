"""
run_sandbox.py — CLI entry point for Module 6
Usage:
  sudo python run_sandbox.py sandbox  192.168.1.100 --risk 97.5 --tier 4
  sudo python run_sandbox.py release  192.168.1.100
  sudo python run_sandbox.py list
  sudo python run_sandbox.py report   <session_id>
"""

import argparse
import json
import sys
import time
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")

import sandbox_manager as mgr
from threat_intel_store import get_session_report, list_sessions, init_db


def cmd_sandbox(args):
    mgr.initialize()
    ctx = mgr.sandbox_meter(args.ip, risk_score=args.risk, tier=args.tier)
    print(f"\n✓ Sandbox active — Session ID: {ctx['session_id']}")
    print(f"  Meter:     {ctx['meter_ip']}")
    print(f"  Risk:      {ctx['risk_score']}%  Tier: T{ctx['tier']}")
    print(f"  Container: {ctx['container_name']}")
    print(f"  PCAP:      {ctx['pcap_path']}")
    print("\nPress Ctrl+C to end session and release meter...\n")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nEnding session...")
        report = mgr.release_meter(args.ip)
        _print_report(report)


def cmd_release(args):
    mgr.initialize()
    report = mgr.release_meter(args.ip)
    _print_report(report)


def cmd_list(args):
    init_db()
    sessions = list_sessions()
    if not sessions:
        print("No sandbox sessions found.")
        return
    print(f"\n{'ID':<5} {'Meter IP':<18} {'Risk':>6} {'Tier':>5} {'Status':<10} {'Started'}")
    print("-" * 70)
    for s in sessions:
        print(f"{s['id']:<5} {s['meter_ip']:<18} {s['risk_score']:>5.1f}% "
              f"  T{s['tier']}  {s['status']:<10} {s['started_at'][:19]}")


def cmd_report(args):
    init_db()
    report = get_session_report(args.session_id)
    _print_report(report)


def _print_report(report: dict):
    if not report or not report.get("session"):
        print("No report data.")
        return
    s = report["session"]
    print(f"\n{'━'*60}")
    print(f"  SANDBOX SESSION REPORT — ID {s.get('id')}")
    print(f"{'━'*60}")
    print(f"  Meter IP   : {s.get('meter_ip')}")
    print(f"  Risk Score : {s.get('risk_score')}%   Tier: T{s.get('tier')}")
    print(f"  Started    : {s.get('started_at', '')[:19]}")
    print(f"  Ended      : {(s.get('ended_at') or 'active')[:19]}")
    print(f"  Status     : {s.get('status')}")
    print(f"  PCAP       : {s.get('pcap_path') or 'N/A'}")
    print()

    interactions = report.get("interactions", [])
    print(f"  INTERACTIONS ({len(interactions)})")
    for ix in interactions[-10:]:   # show last 10
        print(f"    [{ix['timestamp'][11:19]}] {ix['direction']:>8} | "
              f"{ix['protocol']:<15} | {ix.get('decoded_obis') or ix.get('raw_command','')[:30]}")

    indicators = report.get("indicators", [])
    print(f"\n  THREAT INDICATORS ({len(indicators)})")
    for ind in indicators:
        sev = ind['severity'].upper()
        print(f"    [{sev:>6}] {ind['indicator_type']:<25} {ind['value'][:40]}")
    print(f"{'━'*60}\n")


def main():
    parser = argparse.ArgumentParser(description="GRID GUARD — Module 6 Sandbox CLI")
    sub = parser.add_subparsers(dest="command")

    p_sb = sub.add_parser("sandbox", help="Sandbox a meter IP")
    p_sb.add_argument("ip")
    p_sb.add_argument("--risk", type=float, default=100.0)
    p_sb.add_argument("--tier", type=int,   default=4)

    p_rel = sub.add_parser("release", help="Release a sandboxed meter")
    p_rel.add_argument("ip")

    sub.add_parser("list", help="List all sessions")

    p_rep = sub.add_parser("report", help="Print session report")
    p_rep.add_argument("session_id", type=int)

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(1)

    {"sandbox": cmd_sandbox, "release": cmd_release,
     "list": cmd_list, "report": cmd_report}[args.command](args)


if __name__ == "__main__":
    main()
