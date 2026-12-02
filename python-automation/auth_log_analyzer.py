#!/usr/bin/env python3
"""
SSH Authentication Telemetry & Brute-Force Detection Engine
Parses Linux auth.log files using a sliding time window to detect brute-force
and password-spraying anomalies. Outputs structured JSON alerts mapped to
MITRE ATT&CK (T1110.001 / T1110.003).
"""

import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Deque, Dict, List, Optional, Set

# Supports both traditional syslog (Dec  2 17:45:01) and ISO-8601 (2026-12-02T17:45:01.123456+00:00)
FAILED_SSH_PATTERN = re.compile(
    r"^(?P<timestamp>(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})))\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+\d+"
)


def parse_timestamp(raw_ts: str, default_year: int) -> Optional[datetime]:
    """Normalizes syslog and ISO-8601 timestamps into timezone-aware UTC datetimes."""
    try:
        if "T" in raw_ts:
            dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            return dt.astimezone(timezone.utc)
        dt = datetime.strptime(f"{default_year} {raw_ts}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def is_valid_ip(ip_str: str) -> bool:
    """Validates IPv4/IPv6 addresses to prevent malformed log injection."""
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def parse_auth_log(
    filepath: Path, threshold: int, window_seconds: int
) -> List[Dict]:
    """Parses auth.log and detects burst authentication anomalies per source IP."""
    if not filepath.is_file():
        print(f"[ERROR] Log file not found: {filepath}", file=sys.stderr)
        sys.exit(1)

    current_year = datetime.now(timezone.utc).year
    window = timedelta(seconds=window_seconds)

    # Track sliding window timestamps and targeted usernames per IP
    ip_timestamps: Dict[str, Deque[datetime]] = defaultdict(deque)
    ip_peak_counts: Dict[str, int] = defaultdict(int)
    ip_first_seen: Dict[str, datetime] = {}
    ip_last_seen: Dict[str, datetime] = {}
    targeted_users: Dict[str, Set[str]] = defaultdict(set)

    with filepath.open("r", encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            match = FAILED_SSH_PATTERN.search(line)
            if not match:
                continue

            ip = match.group("ip")
            if not is_valid_ip(ip):
                continue

            ts = parse_timestamp(match.group("timestamp"), current_year)
            if ts is None:
                continue

            user = match.group("user")
            targeted_users[ip].add(user)

            # Evict events outside the sliding window
            q = ip_timestamps[ip]
            while q and (ts - q[0]) > window:
                q.popleft()
            q.append(ts)

            if len(q) > ip_peak_counts[ip]:
                ip_peak_counts[ip] = len(q)

            if ip not in ip_first_seen or ts < ip_first_seen[ip]:
                ip_first_seen[ip] = ts
            if ip not in ip_last_seen or ts > ip_last_seen[ip]:
                ip_last_seen[ip] = ts

    alerts: List[Dict] = []
    for ip, peak_count in ip_peak_counts.items():
        if peak_count >= threshold:
            users = sorted(targeted_users[ip])
            is_spray = len(users) >= 3
            severity = "CRITICAL" if peak_count >= (threshold * 2) else "HIGH"

            alerts.append(
                {
                    "detected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "first_seen": ip_first_seen[ip].strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "last_seen": ip_last_seen[ip].strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "alert_type": "SSH_PASSWORD_SPRAY" if is_spray else "SSH_BRUTE_FORCE",
                    "severity": severity,
                    "source_ip": ip,
                    "peak_failures_in_window": peak_count,
                    "window_seconds": window_seconds,
                    "targeted_accounts": users,
                    "recommended_action": "DENY_INGRESS_FIREWALL",
                    "mitre_attack_id": "T1110.003" if is_spray else "T1110.001",
                }
            )

    return sorted(alerts, key=lambda a: a["peak_failures_in_window"], reverse=True)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze Linux auth.log for SSH brute-force and password-spraying anomalies."
    )
    parser.add_argument(
        "--logfile",
        type=Path,
        required=True,
        help="Path to the Linux auth.log file to analyze.",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed login threshold within window to trigger an alert (default: 5).",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=60,
        help="Sliding time window in seconds for burst detection (default: 60).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional path to write JSON alerts to disk.",
    )
    args = parser.parse_args()

    alerts = parse_auth_log(args.logfile, args.threshold, args.window)
    result = alerts if alerts else {"status": "CLEAN", "anomalies_detected": 0}
    formatted_json = json.dumps(result, indent=2)

    if args.output:
        args.output.write_text(formatted_json + "\n", encoding="utf-8")
    else:
        print(formatted_json)


if __name__ == "__main__":
    main()
