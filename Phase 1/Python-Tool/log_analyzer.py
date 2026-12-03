#!/usr/bin/env python3
"""
log_analyzer.py - SSH Authentication Log Analyzer

Reads a Linux auth log (e.g. /var/log/auth.log), counts failed and
successful SSH logins, and flags IPs that look like brute-force attempts.

Usage:
    python3 log_analyzer.py /var/log/auth.log
    python3 log_analyzer.py auth.log -t 3 -o report.txt
    python3 log_analyzer.py -h
"""

import argparse
import re
import sys
from collections import Counter

# Regex patterns for typical sshd log lines
FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
SUCCESS_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_args():
    """Define and parse command-line arguments."""
    parser = argparse.ArgumentParser(description="Analyze SSH logins in an auth log file.")
    parser.add_argument("logfile", help="Path to the log file")
    parser.add_argument("-t", "--threshold", type=int, default=5,
                        help="Failed attempts from one IP before flagging it (default: 5)")
    parser.add_argument("-n", "--top", type=int, default=5,
                        help="How many top IPs/users to show (default: 5)")
    parser.add_argument("-o", "--output", help="Also save the report to this file")
    return parser.parse_args()


def read_log(path):
    """Return the log's lines, or exit with a clear error message."""
    try:
        with open(path, "r", errors="ignore") as f:
            return f.readlines()
    except FileNotFoundError:
        sys.exit(f"Error: file '{path}' not found.")
    except PermissionError:
        sys.exit(f"Error: permission denied for '{path}' (try sudo).")


def analyze(lines):
    """Count failed/successful logins by IP and username."""
    failed_ips, failed_users, success_ips = Counter(), Counter(), Counter()
    for line in lines:
        m = FAILED_RE.search(line)
        if m:
            failed_ips[m.group("ip")] += 1
            failed_users[m.group("user")] += 1
            continue
        m = SUCCESS_RE.search(line)
        if m:
            success_ips[m.group("ip")] += 1
    return failed_ips, failed_users, success_ips


def build_report(failed_ips, failed_users, success_ips, threshold, top):
    """Build the human-readable report as a string."""
    out = ["=" * 50, " SSH LOG ANALYSIS REPORT", "=" * 50]
    out.append(f"Failed logins:     {sum(failed_ips.values())}")
    out.append(f"Successful logins: {sum(success_ips.values())}")

    out.append(f"\nTop {top} IPs by failed attempts:")
    for ip, n in failed_ips.most_common(top):
        out.append(f"  {ip:<18} {n}")

    out.append(f"\nTop {top} targeted usernames:")
    for user, n in failed_users.most_common(top):
        out.append(f"  {user:<18} {n}")

    suspects = [(ip, n) for ip, n in failed_ips.items() if n >= threshold]
    out.append(f"\n[!] Possible brute-force IPs (>= {threshold} failures):")
    if suspects:
        for ip, n in sorted(suspects, key=lambda x: -x[1]):
            note = "  <- also had a SUCCESSFUL login!" if ip in success_ips else ""
            out.append(f"  {ip:<18} {n}{note}")
    else:
        out.append("  None found.")
    return "\n".join(out)


def main():
    args = parse_args()
    lines = read_log(args.logfile)
    if not lines:
        sys.exit("Error: log file is empty.")
    report = build_report(*analyze(lines), args.threshold, args.top)
    print(report)
    if args.output:
        try:
            with open(args.output, "w") as f:
                f.write(report + "\n")
            print(f"\nReport saved to {args.output}")
        except OSError as e:
            sys.exit(f"Error: could not save report: {e}")


if __name__ == "__main__":
    main()
