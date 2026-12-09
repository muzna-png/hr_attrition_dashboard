#!/usr/bin/env python3
"""SSH Brute-Force Detector.

Parses Linux sshd authentication logs (e.g. /var/log/auth.log), flags IP
addresses that make many failed logins in a short time window, and warns when
a flagged IP later logs in successfully (possible compromise).

Defensive / educational use only: run it on logs you own or are authorised to review.
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

FAILED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s[\d:]{8})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.]+) port \d+"
)
ACCEPTED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s[\d:]{8})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Accepted (?:password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>[\d.]+) port \d+"
)


@dataclass
class Event:
    time: datetime
    kind: str  # "failed" or "accepted"
    user: str
    ip: str


def parse_line(line, year):
    """Return an Event for a failed/accepted sshd login line, else None."""
    for kind, regex in (("failed", FAILED_RE), ("accepted", ACCEPTED_RE)):
        m = regex.match(line)
        if m:
            ts = " ".join(m.group("ts").split())
            when = datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S")
            return Event(when, kind, m.group("user"), m.group("ip"))
    return None


def parse_log(lines, year):
    return [e for e in (parse_line(l, year) for l in lines) if e]


def max_in_window(times, window):
    """Largest number of timestamps that fall inside any `window` span."""
    times = sorted(times)
    best, start = 0, 0
    for end, t in enumerate(times):
        while t - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyze(events, threshold=5, window_seconds=300):
    """Group events by IP and return a list of suspicious-IP findings."""
    window = timedelta(seconds=window_seconds)
    failures = defaultdict(list)
    successes = defaultdict(list)
    for e in events:
        (failures if e.kind == "failed" else successes)[e.ip].append(e)

    findings = []
    for ip, fails in failures.items():
        peak = max_in_window([f.time for f in fails], window)
        if peak < threshold:
            continue
        first = min(f.time for f in fails)
        compromised = [s for s in successes.get(ip, []) if s.time >= first]
        findings.append({
            "ip": ip,
            "total_failures": len(fails),
            "peak_failures_in_window": peak,
            "first_seen": first.isoformat(sep=" "),
            "last_seen": max(f.time for f in fails).isoformat(sep=" "),
            "users_targeted": sorted({f.user for f in fails}),
            "successful_login_after_failures": bool(compromised),
            "successful_users": sorted({s.user for s in compromised}),
        })
    findings.sort(key=lambda f: f["total_failures"], reverse=True)
    return findings


def format_report(findings, threshold, window_seconds):
    lines = [
        "=" * 60,
        "SSH BRUTE-FORCE DETECTION REPORT",
        f"Rule: >= {threshold} failed logins within {window_seconds}s",
        "=" * 60,
    ]
    if not findings:
        lines.append("No suspicious IP addresses found.")
        return "\n".join(lines)
    for f in findings:
        lines += [
            f"\nIP: {f['ip']}",
            f"  Failed logins : {f['total_failures']} "
            f"(peak {f['peak_failures_in_window']} in window)",
            f"  Time range    : {f['first_seen']} -> {f['last_seen']}",
            f"  Users tried   : {', '.join(f['users_targeted'])}",
        ]
        if f["successful_login_after_failures"]:
            lines.append(
                "  [!] ALERT: successful login after failures for: "
                + ", ".join(f["successful_users"])
                + " -> possible compromise, investigate immediately"
            )
    lines.append(f"\nTotal suspicious IPs: {len(findings)}")
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description="Detect SSH brute-force attempts in auth logs.")
    p.add_argument("logfile", help="path to an sshd auth log")
    p.add_argument("--threshold", type=int, default=5, help="failed attempts to flag an IP (default 5)")
    p.add_argument("--window", type=int, default=300, help="time window in seconds (default 300)")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="year of the log (syslog lines have no year)")
    p.add_argument("--json", metavar="FILE", help="also write findings to a JSON file")
    args = p.parse_args(argv)

    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as fh:
            events = parse_log(fh, args.year)
    except OSError as exc:
        print(f"Error: cannot read {args.logfile}: {exc}", file=sys.stderr)
        return 2

    findings = analyze(events, args.threshold, args.window)
    print(format_report(findings, args.threshold, args.window))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as out:
            json.dump(findings, out, indent=2)
        print(f"\nJSON report saved to {args.json}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
