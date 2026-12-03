#!/usr/bin/env bash
# =============================================================
# security_checker.sh - Basic Linux Security Checker
# Checks: root access, SSH config, UID 0 accounts, empty passwords,
#         firewall, open ports, world-writable files, SUID files.
# Usage:  ./security_checker.sh [-o report.txt] [-d DIR] [-h]
# =============================================================

OUTPUT=""            # optional report file
SCAN_DIR="/etc"      # directory scanned for world-writable files
ISSUES=0             # counter of warnings

# ---------- helpers ----------
usage() {
    cat << USAGE
Linux Security Checker

Usage: $0 [options]
  -o FILE   Save the report to FILE as well as printing it
  -d DIR    Directory to scan for world-writable files (default: /etc)
  -h        Show this help message

Example: sudo $0 -o report.txt
Note: run with sudo for full results (e.g. password checks).
USAGE
}

ok()   { echo "  [OK]   $1"; }
warn() { echo "  [WARN] $1"; ISSUES=$((ISSUES + 1)); }
info() { echo "  [INFO] $1"; }
section() { echo; echo "=== $1 ==="; }

# ---------- checks ----------
check_root() {
    section "Current user"
    if [[ $EUID -eq 0 ]]; then
        info "Running as root (full checks enabled)"
    else
        info "Running as '$(whoami)' - some checks need sudo"
    fi
}

check_ssh() {
    section "SSH configuration"
    local cfg="/etc/ssh/sshd_config"
    if [[ ! -r $cfg ]]; then
        info "sshd_config not found or not readable - skipping"
        return
    fi
    # Look for an active (non-commented) setting
    if grep -Eiq '^\s*PermitRootLogin\s+yes' "$cfg"; then
        warn "Root login over SSH is enabled"
    else
        ok "Root login over SSH is not enabled"
    fi
    if grep -Eiq '^\s*PasswordAuthentication\s+yes' "$cfg"; then
        warn "SSH password authentication is enabled (prefer keys)"
    else
        ok "SSH password authentication is not explicitly enabled"
    fi
}

check_uid0() {
    section "Accounts with UID 0"
    local extra
    extra=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd)
    if [[ -n $extra ]]; then
        warn "Non-root accounts with UID 0: $extra"
    else
        ok "Only root has UID 0"
    fi
}

check_empty_passwords() {
    section "Empty passwords"
    if [[ ! -r /etc/shadow ]]; then
        info "Cannot read /etc/shadow (run with sudo) - skipping"
        return
    fi
    local empty
    empty=$(awk -F: '$2 == "" {print $1}' /etc/shadow)
    if [[ -n $empty ]]; then
        warn "Accounts with empty password: $empty"
    else
        ok "No accounts with empty passwords"
    fi
}

check_firewall() {
    section "Firewall"
    if command -v ufw >/dev/null 2>&1; then
        if ufw status 2>/dev/null | grep -qi "active"; then
            ok "UFW is active"
        else
            warn "UFW is installed but inactive (or needs sudo to read)"
        fi
    elif command -v firewall-cmd >/dev/null 2>&1; then
        if firewall-cmd --state 2>/dev/null | grep -q running; then
            ok "firewalld is running"
        else
            warn "firewalld is not running"
        fi
    elif command -v iptables >/dev/null 2>&1; then
        info "iptables found - review rules manually: iptables -L"
    else
        warn "No firewall tool detected"
    fi
}

check_ports() {
    section "Listening ports"
    if command -v ss >/dev/null 2>&1; then
        ss -tuln 2>/dev/null | awk 'NR>1 {print "  " $1, $5}'
    elif command -v netstat >/dev/null 2>&1; then
        netstat -tuln 2>/dev/null | awk 'NR>2 {print "  " $1, $4}'
    else
        info "Neither ss nor netstat available"
    fi
}

check_world_writable() {
    section "World-writable files in $SCAN_DIR"
    if [[ ! -d $SCAN_DIR ]]; then
        warn "Directory '$SCAN_DIR' does not exist"
        return
    fi
    local files
    files=$(find "$SCAN_DIR" -xdev -type f -perm -0002 2>/dev/null | head -n 10)
    if [[ -n $files ]]; then
        warn "World-writable files found (first 10):"
        echo "$files" | sed 's/^/         /'
    else
        ok "No world-writable files found"
    fi
}

check_suid() {
    section "SUID binaries"
    local count
    count=$(find /usr /bin /sbin -xdev -type f -perm -4000 2>/dev/null | wc -l)
    info "$count SUID files found in /usr, /bin, /sbin (review unusual ones)"
}

run_all() {
    echo "Linux Security Report - $(hostname) - $(date '+%Y-%m-%d %H:%M:%S')"
    check_root
    check_ssh
    check_uid0
    check_empty_passwords
    check_firewall
    check_ports
    check_world_writable
    check_suid
    section "Summary"
    if [[ $ISSUES -eq 0 ]]; then
        echo "  No warnings found."
    else
        echo "  $ISSUES warning(s) found - review the [WARN] lines above."
    fi
}

# ---------- argument parsing ----------
while getopts ":o:d:h" opt; do
    case $opt in
        o) OUTPUT="$OPTARG" ;;
        d) SCAN_DIR="$OPTARG" ;;
        h) usage; exit 0 ;;
        :) echo "Error: option -$OPTARG needs an argument" >&2; usage; exit 1 ;;
        \?) echo "Error: unknown option -$OPTARG" >&2; usage; exit 1 ;;
    esac
done

# ---------- main ----------
if [[ -n $OUTPUT ]]; then
    run_all | tee "$OUTPUT" || { echo "Error: cannot write to $OUTPUT" >&2; exit 1; }
    echo; echo "Report saved to $OUTPUT"
else
    run_all
fi
