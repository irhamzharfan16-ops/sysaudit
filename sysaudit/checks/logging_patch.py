"""Logging/auditing checks (can an attacker cover their tracks?) and patch checks."""

import time

from ..models import check, PASS, FAIL, WARN, SKIP

APT_STAMPS = ["/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists",
              "/var/cache/apt/pkgcache.bin"]


@check("LOG-01", "auditd is installed and running", "logging", "MEDIUM", "tracks",
       "CIS 4.1.1", "Install and start it: 'apt install auditd && systemctl enable --now auditd'.")
def log_auditd(col):
    running = "auditd" in col.processes()
    installed = col.has_binary("auditd") or col.has_binary("auditctl")
    if running:
        return PASS, "auditd is running"
    if installed:
        return FAIL, "auditd is installed but not running"
    return FAIL, "auditd is not installed - security events are not recorded"


@check("LOG-02", "A system logging daemon is running", "logging", "HIGH", "tracks",
       "CIS 4.2", "Enable rsyslog or systemd-journald.")
def log_daemon(col):
    procs = col.processes()
    found = [p for p in ("rsyslogd", "syslog-ng", "systemd-journal", "systemd-journald")
             if p in procs]
    if found:
        return PASS, "Logging daemon running: " + ", ".join(found)
    return FAIL, "No syslog/journald process found - attacker activity would leave no trace"


@check("LOG-03", "Log files are not readable or writable by everyone", "logging", "MEDIUM",
       "tracks", "CIS 4.2.3", "chmod o-rwx /var/log/*.log (logs may hold sensitive data).",
       reads=("/var/log",))
def log_permissions(col):
    names = [n for n in col.list_dir("/var/log")
             if n.endswith(".log") or n in ("syslog", "messages", "secure", "auth.log")]
    if not names:
        return SKIP, "No log files found in /var/log"
    bad = []
    for name in names:
        info = col.stat(f"/var/log/{name}")
        if info and info[0] & 0o006:
            bad.append(f"{name} ({oct(info[0])[2:]})")
    if bad:
        return FAIL, "Logs accessible by others: " + ", ".join(bad[:10])
    return PASS, f"{len(names)} log files checked, none are world readable/writable"


@check("LOG-04", "Log directory is not world-writable", "logging", "HIGH", "tracks",
       "CIS 4.2.3", "chmod o-w /var/log", reads=("/var/log",))
def log_dir_perm(col):
    info = col.stat("/var/log")
    if info is None:
        return SKIP, "/var/log not found"
    if info[0] & 0o002:
        return FAIL, f"/var/log mode {oct(info[0])[2:]} - anyone can delete or fake logs"
    return PASS, f"/var/log mode {oct(info[0])[2:]}"


@check("PAT-01", "Package lists were refreshed in the last 7 days", "patching", "MEDIUM",
       "vuln", "CIS 1.9", "Run 'apt update && apt upgrade' (or dnf upgrade) regularly.")
def pat_update_age(col):
    newest = None
    for path in APT_STAMPS:
        code, out = col.run(["stat", "-c", "%Y", path])
        if code == 0 and out.strip().isdigit():
            newest = max(newest or 0, int(out.strip()))
    if newest is None:
        return SKIP, "Not an apt-based system (could not find apt timestamps)"
    days = (time.time() - newest) / 86400
    if days <= 7:
        return PASS, f"Package lists updated {days:.1f} day(s) ago"
    return FAIL, f"Package lists last updated {days:.0f} days ago - security patches may be missing"


@check("PAT-02", "Automatic security updates are enabled", "patching", "LOW", "vuln",
       "CIS 1.9", "Install 'unattended-upgrades' (Debian/Ubuntu) or 'dnf-automatic' (RHEL).")
def pat_auto_updates(col):
    if col.exists("/etc/apt/apt.conf.d/20auto-upgrades"):
        text = col.read_text("/etc/apt/apt.conf.d/20auto-upgrades") or ""
        if 'Unattended-Upgrade "1"' in text:
            return PASS, "unattended-upgrades is enabled"
        return WARN, "20auto-upgrades exists but Unattended-Upgrade is not \"1\""
    if col.exists("/etc/dnf/automatic.conf"):
        return PASS, "dnf-automatic is configured"
    return WARN, "No automatic update mechanism found"


@check("SYS-01", "Host information collected", "system", "INFO", "recon",
       "Reconnaissance", "No action needed - informational only.",
       reads=("/etc/os-release", "/proc/version", "/etc/hostname"))
def sys_info(col):
    os_name = "unknown"
    for line in col.read_lines("/etc/os-release"):
        if line.startswith("PRETTY_NAME="):
            os_name = line.split("=", 1)[1].strip('"')
    kernel = (col.read_text("/proc/sys/kernel/osrelease") or "unknown").strip()
    host = (col.read_text("/proc/sys/kernel/hostname") or "unknown").strip()
    return PASS, f"Host '{host}', OS '{os_name}', kernel {kernel}"
