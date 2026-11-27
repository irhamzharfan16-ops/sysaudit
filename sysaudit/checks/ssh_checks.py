"""SSH server hardening checks (CIS Benchmark section 5.2 style)."""

from ..models import check, PASS, FAIL, WARN, SKIP
from .helpers import parse_sshd_config, check_file_perm, int_or_none

SSHD = "/etc/ssh/sshd_config"

# OpenSSH defaults, used when a keyword is not set in the config file.
SSH_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "permitemptypasswords": "no",
    "maxauthtries": "6",
    "x11forwarding": "no",
    "loglevel": "INFO",
    "clientaliveinterval": "0",
}


def _ssh_value(col, key):
    """Return (value, source) where source says if it came from file or default."""
    if not col.exists(SSHD):
        return None, None
    cfg = parse_sshd_config(col, SSHD)
    if key in cfg:
        return cfg[key], "configured"
    return SSH_DEFAULTS.get(key), "OpenSSH default"


@check("SSH-01", "SSH root login is disabled", "ssh", "HIGH", "vuln",
       "CIS 5.2.10", "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and restart sshd.",
       reads=(SSHD,))
def ssh_root_login(col):
    value, src = _ssh_value(col, "permitrootlogin")
    if value is None:
        return SKIP, "OpenSSH server is not installed"
    if value.lower() == "no":
        return PASS, f"PermitRootLogin {value} ({src})"
    if value.lower() in ("prohibit-password", "without-password"):
        return WARN, f"PermitRootLogin {value} ({src}) - root can still log in with a key"
    return FAIL, f"PermitRootLogin {value} ({src}) - attackers can brute force root directly"


@check("SSH-02", "SSH password authentication is disabled", "ssh", "MEDIUM", "vuln",
       "CIS 5.2 / NIST 800-53 IA-2",
       "Use key-based login and set 'PasswordAuthentication no'.", reads=(SSHD,))
def ssh_password_auth(col):
    value, src = _ssh_value(col, "passwordauthentication")
    if value is None:
        return SKIP, "OpenSSH server is not installed"
    if value.lower() == "no":
        return PASS, f"PasswordAuthentication {value} ({src})"
    return FAIL, f"PasswordAuthentication {value} ({src}) - password brute force is possible"


@check("SSH-03", "SSH empty passwords are not permitted", "ssh", "CRITICAL", "vuln",
       "CIS 5.2.11", "Set 'PermitEmptyPasswords no'.", reads=(SSHD,))
def ssh_empty_passwords(col):
    value, src = _ssh_value(col, "permitemptypasswords")
    if value is None:
        return SKIP, "OpenSSH server is not installed"
    if value.lower() == "no":
        return PASS, f"PermitEmptyPasswords {value} ({src})"
    return FAIL, f"PermitEmptyPasswords {value} ({src}) - accounts without password can log in"


@check("SSH-04", "SSH MaxAuthTries is 4 or less", "ssh", "MEDIUM", "vuln",
       "CIS 5.2.7", "Set 'MaxAuthTries 4' to slow down brute force attacks.", reads=(SSHD,))
def ssh_max_auth(col):
    value, src = _ssh_value(col, "maxauthtries")
    if value is None:
        return SKIP, "OpenSSH server is not installed"
    number = int_or_none(value)
    if number is not None and number <= 4:
        return PASS, f"MaxAuthTries {value} ({src})"
    return FAIL, f"MaxAuthTries {value} ({src}) - too many guesses allowed per connection"


@check("SSH-05", "SSH X11 forwarding is disabled", "ssh", "LOW", "vuln",
       "CIS 5.2.12", "Set 'X11Forwarding no'.", reads=(SSHD,))
def ssh_x11(col):
    value, src = _ssh_value(col, "x11forwarding")
    if value is None:
        return SKIP, "OpenSSH server is not installed"
    if value.lower() == "no":
        return PASS, f"X11Forwarding {value} ({src})"
    return FAIL, f"X11Forwarding {value} ({src})"


@check("SSH-06", "SSH idle timeout is configured", "ssh", "LOW", "persist",
       "CIS 5.2.16", "Set 'ClientAliveInterval 300' and 'ClientAliveCountMax 3'.",
       reads=(SSHD,))
def ssh_idle_timeout(col):
    value, src = _ssh_value(col, "clientaliveinterval")
    if value is None:
        return SKIP, "OpenSSH server is not installed"
    number = int_or_none(value) or 0
    if 0 < number <= 900:
        return PASS, f"ClientAliveInterval {value} ({src})"
    return WARN, f"ClientAliveInterval {value} ({src}) - idle sessions never time out"


@check("SSH-07", "sshd_config file permissions are 600 root:root", "ssh", "MEDIUM", "vuln",
       "CIS 5.2.1", "Run: chown root:root /etc/ssh/sshd_config && chmod 600 /etc/ssh/sshd_config",
       reads=(SSHD,))
def ssh_config_perm(col):
    return check_file_perm(col, SSHD, 0o600)
