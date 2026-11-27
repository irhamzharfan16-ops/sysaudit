"""File permission and filesystem checks."""

from ..models import check, PASS, FAIL, WARN, SKIP
from .helpers import check_file_perm

BIN_DIRS = ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin"]

# SUID/SGID programs that are normal on a standard Debian/Ubuntu/RHEL install.
# Anything outside this list is reported so the auditor can review it, because
# an unexpected SUID binary is a common privilege escalation path (GTFOBins).
KNOWN_SUID = {
    "su", "sudo", "passwd", "chsh", "chfn", "gpasswd", "newgrp", "mount", "umount",
    "pkexec", "fusermount", "fusermount3", "ping", "ping6", "crontab", "ssh-agent",
    "expiry", "chage", "unix_chkpwd", "pam_timestamp_check", "wall", "write", "at",
    "dotlockfile", "ssh-keysign", "polkit-agent-helper-1", "dbus-daemon-launch-helper",
    "Xorg.wrap", "mount.nfs", "newuidmap", "newgidmap", "staprun", "sg", "bsd-write",
    "pam_extrausers_chkpwd", "plocate", "mlocate", "locate", "screen", "userhelper", "usernetctl", "snap-confine",
}

# Programs that give an instant root shell if they are SUID (from GTFOBins).
DANGEROUS_SUID = {"bash", "sh", "dash", "zsh", "python", "python3", "perl", "find",
                  "vim", "vi", "nano", "less", "more", "awk", "nmap", "cp", "tar",
                  "env", "php", "ruby", "node", "lua", "socat", "nc", "netcat"}


@check("FS-01", "/etc/passwd permissions are 644 root:root", "filesystem", "HIGH", "persist",
       "CIS 6.1.2", "chown root:root /etc/passwd && chmod 644 /etc/passwd",
       reads=("/etc/passwd",))
def fs_passwd(col):
    return check_file_perm(col, "/etc/passwd", 0o644)


@check("FS-02", "/etc/shadow permissions are 640 or stricter", "filesystem", "CRITICAL",
       "vuln", "CIS 6.1.3", "chown root:shadow /etc/shadow && chmod 640 /etc/shadow",
       reads=("/etc/shadow",))
def fs_shadow(col):
    return check_file_perm(col, "/etc/shadow", 0o640, allowed_groups=("root", "shadow"))


@check("FS-03", "/etc/group permissions are 644 root:root", "filesystem", "MEDIUM", "persist",
       "CIS 6.1.4", "chown root:root /etc/group && chmod 644 /etc/group",
       reads=("/etc/group",))
def fs_group(col):
    return check_file_perm(col, "/etc/group", 0o644)


@check("FS-04", "/etc/gshadow permissions are 640 or stricter", "filesystem", "HIGH", "vuln",
       "CIS 6.1.5", "chown root:shadow /etc/gshadow && chmod 640 /etc/gshadow",
       reads=("/etc/gshadow",))
def fs_gshadow(col):
    return check_file_perm(col, "/etc/gshadow", 0o640, allowed_groups=("root", "shadow"))


@check("FS-05", "No world-writable files in system directories", "filesystem", "HIGH",
       "persist", "CIS 6.1.10", "Remove the 'other' write bit: chmod o-w <file>",
       reads=tuple(BIN_DIRS + ["/etc"]))
def fs_world_writable(col):
    found = col.find_special(BIN_DIRS + ["/etc"], "world_writable")
    if found:
        return FAIL, f"{len(found)} world-writable file(s): {', '.join(found[:8])}"
    return PASS, "No world-writable regular files in /etc or binary directories"


@check("FS-06", "No unexpected SUID/SGID binaries", "filesystem", "HIGH", "vuln",
       "CIS 6.1.13 / GTFOBins",
       "Review each binary; remove the bit with 'chmod u-s <file>' if it is not required.",
       reads=tuple(BIN_DIRS))
def fs_suid(col):
    found = set(col.find_special(BIN_DIRS, "suid")) | set(col.find_special(BIN_DIRS, "sgid"))
    names = {path: path.rsplit("/", 1)[-1] for path in found}
    dangerous = sorted(p for p, n in names.items() if n in DANGEROUS_SUID)
    unknown = sorted(p for p, n in names.items()
                     if n not in KNOWN_SUID and n not in DANGEROUS_SUID)
    if dangerous:
        return FAIL, f"SUID shell-escape binaries (instant root): {', '.join(dangerous)}"
    if unknown:
        return WARN, f"{len(unknown)} unexpected SUID/SGID file(s): {', '.join(unknown[:8])}"
    return PASS, f"{len(found)} SUID/SGID binaries found, all are on the known-good list"


@check("FS-07", "/tmp has the sticky bit set", "filesystem", "MEDIUM", "persist",
       "CIS 1.1.21", "chmod +t /tmp", reads=("/tmp",))
def fs_tmp_sticky(col):
    info = col.stat("/tmp")
    if info is None:
        return SKIP, "/tmp not found"
    if info[0] & 0o1000:
        return PASS, f"/tmp mode {oct(info[0])[2:]} (sticky bit set)"
    return FAIL, f"/tmp mode {oct(info[0])[2:]} - users can delete each other's files"


@check("FS-08", "/tmp is mounted with nosuid and noexec", "filesystem", "LOW", "persist",
       "CIS 1.1.2-1.1.5", "Mount /tmp as a separate tmpfs with 'nodev,nosuid,noexec'.",
       reads=("/proc/mounts",))
def fs_tmp_mount(col):
    for line in col.read_lines("/proc/mounts"):
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "/tmp":
            opts = set(parts[3].split(","))
            missing = [o for o in ("nosuid", "noexec", "nodev") if o not in opts]
            if missing:
                return WARN, f"/tmp is mounted but missing: {', '.join(missing)}"
            return PASS, f"/tmp options: {parts[3]}"
    return WARN, "/tmp is not a separate mount, so malware can run from it"


@check("FS-09", "Cron configuration is restricted to root", "filesystem", "MEDIUM",
       "persist", "CIS 5.1.2-5.1.7",
       "chmod 600 /etc/crontab; chmod 700 /etc/cron.d /etc/cron.daily /etc/cron.hourly",
       reads=("/etc/crontab", "/etc/cron.d"))
def fs_cron(col):
    targets = {"/etc/crontab": 0o600, "/etc/cron.d": 0o700, "/etc/cron.daily": 0o700,
               "/etc/cron.hourly": 0o700, "/etc/cron.weekly": 0o700}
    bad, checked = [], 0
    for path, max_mode in targets.items():
        info = col.stat(path)
        if info is None:
            continue
        checked += 1
        if info[0] & ~max_mode or info[1] != 0:
            bad.append(f"{path} ({oct(info[0])[2:]})")
    if checked == 0:
        return SKIP, "cron is not installed"
    if bad:
        return FAIL, "Too permissive (others can read or plant jobs): " + ", ".join(bad)
    return PASS, f"{checked} cron paths are root-only"
