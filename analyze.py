#!/usr/bin/env python3
"""Auth log analyzer — spot SSH brute-force attempts.

Parses a Linux auth log (e.g. /var/log/auth.log) for failed SSH logins,
aggregates them per source IP and highlights likely brute-force sources.

Usage:
    python analyze.py sample_auth.log
    python analyze.py /var/log/auth.log --threshold 10 --top 5
"""
import argparse
import re
from collections import Counter

# Matches: "Failed password for [invalid user] bob from 1.2.3.4 port 22 ssh2"
FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def analyze(path):
    by_ip, by_user = Counter(), Counter()
    total = 0
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            m = FAILED_RE.search(line)
            if m:
                by_ip[m.group("ip")] += 1
                by_user[m.group("user")] += 1
                total += 1
    return total, by_ip, by_user


def main():
    parser = argparse.ArgumentParser(description="Analyze SSH auth logs for brute-force.")
    parser.add_argument("logfile", help="Path to auth log")
    parser.add_argument("--threshold", type=int, default=5,
                        help="Flag IPs with at least this many failures (default: 5)")
    parser.add_argument("--top", type=int, default=10, help="How many rows to show")
    args = parser.parse_args()

    total, by_ip, by_user = analyze(args.logfile)
    print(f"Total failed logins: {total}\n")

    print(f"Top {args.top} source IPs:")
    for ip, count in by_ip.most_common(args.top):
        flag = "  <-- possible brute-force" if count >= args.threshold else ""
        print(f"  {ip:<16} {count:>5}{flag}")

    print(f"\nTop {args.top} targeted usernames:")
    for user, count in by_user.most_common(args.top):
        print(f"  {user:<16} {count:>5}")


if __name__ == "__main__":
    main()
