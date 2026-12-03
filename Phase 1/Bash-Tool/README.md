# Linux Security Checker

## Objective

A Bash script that performs a quick security audit of a Linux system. It checks several common hardening points, prints a clear `[OK]`, `[WARN]`, or `[INFO]` result for each, and ends with a summary of how many warnings were found. The report can optionally be saved to a file.

## Features

- **Current user check:** reports whether the script runs as root and warns that some checks need `sudo`
- **SSH configuration:** detects active `PermitRootLogin yes` and `PasswordAuthentication yes` in `/etc/ssh/sshd_config`
- **UID 0 accounts:** finds non-root accounts with administrator privileges in `/etc/passwd`
- **Empty passwords:** finds accounts with no password in `/etc/shadow` (requires root)
- **Firewall status:** detects UFW, firewalld, or iptables, and warns if none is active
- **Listening ports:** lists open TCP/UDP ports using `ss` (or `netstat` as a fallback)
- **World-writable files:** scans a directory (default `/etc`) and shows the first 10 matches
- **SUID binaries:** counts SUID files in `/usr`, `/bin`, and `/sbin`
- **Summary:** total number of warnings
- Options for saving the report (`-o`), choosing the scan directory (`-d`), and help (`-h`), with error handling for invalid options

## Requirements

- Linux with Bash 4 or later (tested on Ubuntu under WSL)
- Standard tools: `awk`, `grep`, `find`, `sed`, `tee`, `hostname`, `date`
- Optional: `ss` or `netstat`, and `ufw`, `firewall-cmd`, or `iptables` for the firewall check
- `sudo` for complete results (reading `/etc/shadow`, reading firewall status)

## How to Run

```bash
chmod +x tool.sh
./tool.sh [-o report.txt] [-d DIR] [-h]
```

| Option | Description | Default |
|---|---|---|
| `-o FILE` | Save the report to FILE as well as printing it | none |
| `-d DIR` | Directory to scan for world-writable files | `/etc` |
| `-h` | Show the help message | |

## Example Usage

```bash
# Show help
./tool.sh -h

# Normal run (some checks are skipped without root)
./tool.sh

# Full run
sudo ./tool.sh

# Full run and save the report
sudo ./tool.sh -o report.txt

# Scan a different directory for world-writable files
./tool.sh -d /tmp
```

## Example Output

The output below is illustrative; results depend on the system. Replace it with the output from your own machine if you prefer.

```
Linux Security Report - DELL - 2026-12-03 14:20:05

=== Current user ===
  [INFO] Running as 'rania' - some checks need sudo

=== SSH configuration ===
  [OK]   Root login over SSH is not enabled
  [WARN] SSH password authentication is enabled (prefer keys)

=== Accounts with UID 0 ===
  [OK]   Only root has UID 0

=== Empty passwords ===
  [INFO] Cannot read /etc/shadow (run with sudo) - skipping

=== Firewall ===
  [WARN] UFW is installed but inactive (or needs sudo to read)

=== Listening ports ===
  udp 127.0.0.53%lo:53
  tcp 0.0.0.0:22

=== World-writable files in /etc ===
  [OK]   No world-writable files found

=== SUID binaries ===
  [INFO] 32 SUID files found in /usr, /bin, /sbin (review unusual ones)

=== Summary ===
  2 warning(s) found - review the [WARN] lines above.
```

Screenshots of each feature are in the [`screenshots/`](screenshots/) folder.

## Challenges Faced

- **Avoiding false positives:** commented lines such as `#PermitRootLogin yes` must not trigger a warning, so the regex only matches active, non-commented settings.
- **Tools that differ between systems:** firewalls (`ufw`, `firewalld`, `iptables`) and port tools (`ss`, `netstat`) are not always installed, so each check uses `command -v` and falls back gracefully.
- **Permissions:** `/etc/shadow` and firewall status need root, so the script skips or notes these checks instead of failing when run as a normal user.
- **Noisy `find` output:** permission errors are sent to `/dev/null`, and results are limited with `head` to keep the report readable.
- **WSL limitations:** WSL often has no `sshd`, no `ufw`, and few listening ports, so I created temporary insecure files and settings to demonstrate the `[WARN]` cases.
- **Argument parsing:** using `getopts` with a leading colon to give clear messages for unknown options and missing arguments.

## Future Improvements

- Check more SSH settings (`Protocol`, `PermitEmptyPasswords`, `MaxAuthTries`)
- Check password policy and account aging (`/etc/login.defs`, `chage`)
- Check file permissions on sensitive files (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`)
- Check for pending security updates
- Flag risky open ports (Telnet, FTP, exposed databases)
- Add colored output and a `--no-color` flag
- Export to JSON or HTML
- Exit codes based on severity, for use in scripts and cron
- Scheduled runs with email alerts