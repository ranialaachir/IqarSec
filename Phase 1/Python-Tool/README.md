# SSH Log Analyzer

## Objective

A command-line tool that reads a Linux authentication log (for example `/var/log/auth.log`), counts failed and successful SSH logins, and flags IP addresses whose behaviour looks like a brute-force attack. It also highlights the most dangerous case: an IP that failed many times and then logged in successfully.

## Features

- Parses `sshd` log lines with regular expressions (failed passwords, invalid users, accepted password and publickey logins)
- Counts total failed and successful logins
- Ranks the top IP addresses by failed attempts
- Ranks the most targeted usernames
- Flags brute-force suspects above a configurable threshold
- Marks flagged IPs that also had a successful login
- Optional report export to a text file
- Clear error messages for a missing file, permission denied, or an empty log
- Built-in help through `argparse`

## Requirements

- Python 3.6 or later (tested on Ubuntu under WSL)
- No third-party packages: only the standard library (`argparse`, `re`, `sys`, `collections`)
- Read access to the log file (`sudo` may be needed for `/var/log/auth.log`)

## How to Run

```bash
python3 tool.py <logfile> [-t THRESHOLD] [-n TOP] [-o OUTPUT]
```

| Option | Description | Default |
|---|---|---|
| `logfile` | Path to the log file (required) | none |
| `-t`, `--threshold` | Failed attempts from one IP before it is flagged | 5 |
| `-n`, `--top` | How many top IPs and usernames to show | 5 |
| `-o`, `--output` | Also save the report to this file | none |
| `-h`, `--help` | Show the help message | |

## Example Usage

```bash
# Show help
python3 tool.py -h

# Analyze a log with default settings
python3 tool.py auth.log

# Flag IPs with 4 or more failures, show the top 3, and save the report
python3 tool.py auth.log -t 4 -n 3 -o report.txt

# Analyze the real system log
sudo python3 tool.py /var/log/auth.log
```

## Example Output

Command: `python3 tool.py auth2.log -t 4 -n 3`

```
==================================================
 SSH LOG ANALYSIS REPORT
==================================================
Failed logins:     12
Successful logins: 2

Top 3 IPs by failed attempts:
  203.0.113.7        7
  198.51.100.23      4
  10.0.0.5           1

Top 3 targeted usernames:
  root               4
  admin              2
  ubuntu             2

[!] Possible brute-force IPs (>= 4 failures):
  203.0.113.7        7
  198.51.100.23      4  <- also had a SUCCESSFUL login!
```

Screenshots of each feature are in the [`screenshots/`](screenshots/) folder.

## Challenges Faced

- **Matching varied log formats:** `sshd` writes different lines for valid users and invalid users, so the regex uses an optional `invalid user` group to capture both.
- **Separating noise from events:** auth logs contain many unrelated lines (CRON, connection closes, server start), so each line is tested against the patterns and ignored if nothing matches.
- **Testing without a real server:** WSL usually has no running `sshd`, so `/var/log/auth.log` often does not exist. I created sample log files with known counts to verify the results against `grep`.
- **IPv6 gap:** the regex only matches IPv4 addresses, so failed logins from IPv6 sources are skipped. A `grep` cross-check shows one more failed line than the tool reports for the sample file.
- **Graceful failures:** handling missing files, permission errors, and empty logs so the tool exits with a readable message instead of a traceback.

## Future Improvements

- Support IPv6 addresses
- Parse timestamps to detect attack time windows (for example, 5 failures within 1 minute)
- Detect other log events (invalid user probing, `Connection closed [preauth]`, `sudo` failures)
- Export to CSV or JSON for use in other tools
- Optional IP geolocation or whitelist support
- Integration with `fail2ban` or `iptables` to block flagged IPs automatically
- Live monitoring mode that follows the log in real time
- Unit tests with `pytest`