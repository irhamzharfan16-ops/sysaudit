"""Kernel hardening checks using sysctl values read from /proc/sys.

The checks are data driven: each row of SYSCTL_RULES becomes one registered
check, so adding a new rule is a one-line change.
"""

from ..models import check, PASS, FAIL, SKIP

# (id, sysctl key, expected value, severity, title, reference)
SYSCTL_RULES = [
    ("KRN-01", "net.ipv4.ip_forward", "0", "MEDIUM",
     "IP forwarding is disabled", "CIS 3.1.1"),
    ("KRN-02", "net.ipv4.conf.all.send_redirects", "0", "MEDIUM",
     "ICMP redirects are not sent", "CIS 3.1.2"),
    ("KRN-03", "net.ipv4.conf.all.accept_redirects", "0", "MEDIUM",
     "ICMP redirects are not accepted", "CIS 3.2.2"),
    ("KRN-04", "net.ipv4.conf.all.accept_source_route", "0", "MEDIUM",
     "Source routed packets are not accepted", "CIS 3.2.1"),
    ("KRN-05", "net.ipv4.tcp_syncookies", "1", "MEDIUM",
     "TCP SYN cookies are enabled (SYN flood protection)", "CIS 3.2.8"),
    ("KRN-06", "net.ipv4.icmp_echo_ignore_broadcasts", "1", "LOW",
     "Broadcast ICMP requests are ignored (smurf attack)", "CIS 3.2.5"),
    ("KRN-07", "kernel.randomize_va_space", "2", "HIGH",
     "Full ASLR is enabled", "CIS 1.5.2"),
    ("KRN-08", "fs.suid_dumpable", "0", "MEDIUM",
     "Core dumps of SUID programs are disabled", "CIS 1.5.1"),
    ("KRN-09", "kernel.dmesg_restrict", "1", "LOW",
     "Kernel log (dmesg) is restricted to root", "KSPP recommendation"),
    ("KRN-10", "net.ipv4.conf.all.rp_filter", "1", "LOW",
     "Reverse path filtering is enabled (anti-spoofing)", "CIS 3.2.7"),
]


def sysctl_path(key: str) -> str:
    return "/proc/sys/" + key.replace(".", "/")


def _make_sysctl_check(cid, key, expected, severity, title, ref):
    path = sysctl_path(key)

    @check(cid, title, "kernel", severity, "vuln", ref,
           f"Add '{key} = {expected}' to /etc/sysctl.d/99-sysaudit.conf and run 'sysctl --system'.",
           reads=(path,))
    def _sysctl_check(col):
        value = col.read_text(path)
        if value is None:
            return SKIP, f"{key} is not available on this kernel"
        value = value.strip()
        if value == expected:
            return PASS, f"{key} = {value}"
        return FAIL, f"{key} = {value} (expected {expected})"
    return _sysctl_check


for _rule in SYSCTL_RULES:
    _make_sysctl_check(*_rule)
