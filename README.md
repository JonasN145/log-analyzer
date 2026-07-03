# SSH Log Analyzer

Parses a Linux auth log for **failed SSH logins**, aggregates them by source IP
and username, and flags likely **brute-force** sources. Pure standard library —
ships with a `sample_auth.log` so you can try it immediately.

## Usage
```bash
python analyze.py sample_auth.log
python analyze.py /var/log/auth.log --threshold 10 --top 5
```

## Example
```
Total failed logins: 9

Top 10 source IPs:
  185.23.44.10        7  <-- possible brute-force
  91.108.22.7         2
  45.9.148.99         1

Top 10 targeted usernames:
  root                5
  admin               2
```

A tiny piece of the kind of triage a SOC analyst does every day.
