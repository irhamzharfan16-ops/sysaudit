"""User account and password policy checks.

Privacy note: /etc/shadow is only inspected to see if the password field is
EMPTY. Password hashes are never printed, stored or returned.
"""

from collections import Counter

from ..models import check, PASS, FAIL, WARN, SKIP
from .helpers import parse_key_values, parse_passwd, int_or_none

LOGIN_DEFS = "/etc/login.defs"
NOLOGIN_SHELLS = ("nologin", "false", "sync", "shutdown", "halt")


@check("ACC-01", "Only root has UID 0", "accounts", "CRITICAL", "persist",
       "CIS 6.2.2", "Remove or change the UID of any non-root account with UID 0.",
       reads=("/etc/passwd",))
def acc_uid_zero(col):
    rows = parse_passwd(col)
    if not rows:
        return SKIP, "/etc/passwd could not be read"
    zero = [r[0] for r in rows if r[2] == "0"]
    extra = [u for u in zero if u != "root"]
    if extra:
        return FAIL, f"Extra UID 0 accounts: {', '.join(extra)} (classic backdoor technique)"
    return PASS, "Only 'root' has UID 0"


@check("ACC-02", "No accounts have an empty password", "accounts", "CRITICAL", "vuln",
       "CIS 6.2.1", "Lock the account with 'passwd -l <user>' or set a strong password.",
       needs_root=True, reads=("/etc/shadow",))
def acc_empty_password(col):
    lines = col.read_lines("/etc/shadow")
    if not lines:
        return SKIP, "/etc/shadow could not be read"
    empty = [line.split(":")[0] for line in lines
             if len(line.split(":")) > 1 and line.split(":")[1] == ""]
    if empty:
        return FAIL, f"Accounts with empty password field: {', '.join(empty)}"
    return PASS, f"All {len(lines)} accounts have a password or are locked"


@check("ACC-03", "Duplicate UIDs or usernames do not exist", "accounts", "HIGH", "persist",
       "CIS 6.2.5 / 6.2.7", "Give every account a unique UID and username.",
       reads=("/etc/passwd",))
def acc_duplicates(col):
    rows = parse_passwd(col)
    if not rows:
        return SKIP, "/etc/passwd could not be read"
    dup_uid = [uid for uid, n in Counter(r[2] for r in rows).items() if n > 1]
    dup_name = [name for name, n in Counter(r[0] for r in rows).items() if n > 1]
    if dup_uid or dup_name:
        return FAIL, f"Duplicate UIDs: {dup_uid or 'none'}; duplicate names: {dup_name or 'none'}"
    return PASS, f"{len(rows)} accounts, all UIDs and names are unique"


@check("ACC-04", "System accounts cannot log in interactively", "accounts", "MEDIUM",
       "persist", "CIS 5.4.2",
       "Set the shell of system accounts to /usr/sbin/nologin (usermod -s /usr/sbin/nologin).",
       reads=("/etc/passwd",))
def acc_system_shells(col):
    rows = parse_passwd(col)
    if not rows:
        return SKIP, "/etc/passwd could not be read"
    uid_min = int_or_none(parse_key_values(col, LOGIN_DEFS).get("UID_MIN")) or 1000
    bad = [r[0] for r in rows
           if r[0] != "root" and r[2].isdigit() and int(r[2]) < uid_min
           and not r[6].strip().endswith(NOLOGIN_SHELLS)]
    if bad:
        return FAIL, f"System accounts with a login shell: {', '.join(bad)}"
    return PASS, f"All system accounts (UID < {uid_min}) use a non-login shell"


@check("ACC-05", "Password maximum age is 365 days or less", "accounts", "MEDIUM", "vuln",
       "CIS 5.5.1.1", "Set 'PASS_MAX_DAYS 365' (or lower) in /etc/login.defs.",
       reads=(LOGIN_DEFS,))
def acc_pass_max(col):
    value = int_or_none(parse_key_values(col, LOGIN_DEFS).get("PASS_MAX_DAYS"))
    if value is None:
        return SKIP, "PASS_MAX_DAYS not set or login.defs missing"
    if value <= 365:
        return PASS, f"PASS_MAX_DAYS = {value}"
    return FAIL, f"PASS_MAX_DAYS = {value} - passwords effectively never expire"


@check("ACC-06", "Password minimum age is at least 1 day", "accounts", "LOW", "vuln",
       "CIS 5.5.1.2", "Set 'PASS_MIN_DAYS 1' in /etc/login.defs.", reads=(LOGIN_DEFS,))
def acc_pass_min(col):
    value = int_or_none(parse_key_values(col, LOGIN_DEFS).get("PASS_MIN_DAYS"))
    if value is None:
        return SKIP, "PASS_MIN_DAYS not set or login.defs missing"
    if value >= 1:
        return PASS, f"PASS_MIN_DAYS = {value}"
    return FAIL, f"PASS_MIN_DAYS = {value} - users can cycle back to an old password at once"


@check("ACC-07", "Default UMASK is 027 or stricter", "accounts", "LOW", "vuln",
       "CIS 5.5.4", "Set 'UMASK 027' in /etc/login.defs.", reads=(LOGIN_DEFS,))
def acc_umask(col):
    raw = parse_key_values(col, LOGIN_DEFS).get("UMASK")
    if raw is None:
        return SKIP, "UMASK not set in login.defs"
    try:
        value = int(raw, 8)
    except ValueError:
        return WARN, f"UMASK has an unreadable value '{raw}'"
    if value & 0o027 == 0o027:
        return PASS, f"UMASK = {raw}"
    return FAIL, f"UMASK = {raw} - new files may be readable by other users"


@check("ACC-08", "sudo rules do not use NOPASSWD", "accounts", "HIGH", "vuln",
       "CIS 5.3 / GTFOBins privesc", "Remove NOPASSWD from sudoers unless it is truly needed.",
       needs_root=True, reads=("/etc/sudoers", "/etc/sudoers.d/*"))
def acc_sudo_nopasswd(col):
    files = ["/etc/sudoers"] + [f"/etc/sudoers.d/{n}" for n in col.list_dir("/etc/sudoers.d")]
    found, read_any = [], False
    for path in files:
        lines = col.read_lines(path)
        read_any = read_any or bool(lines)
        for line in lines:
            clean = line.split("#", 1)[0].strip()
            if "NOPASSWD" in clean:
                found.append(f"{path}: {clean}")
    if not read_any:
        return SKIP, "sudoers could not be read"
    if found:
        return WARN, "NOPASSWD rules found -> " + " | ".join(found[:5])
    return PASS, "No NOPASSWD rules found in sudoers"
