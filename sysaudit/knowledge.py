"""Knowledge base for every check: impact, exposure, compliance mapping and fix commands.

Kept separate from the check code so the audit logic stays short and the
security knowledge can be reviewed in one place.

* impact    - what an attacker can do if this check fails (shown in reports)
* exposure  - how reachable the weakness is, used for the risk score:
                remote = exploitable over the network        (likelihood 1.0)
                local  = needs a local account first         (likelihood 0.7)
                post   = matters after a compromise (persistence, hiding)  (0.5)
* domain    - CIS Benchmark domain the control belongs to
* nist      - related NIST SP 800-53 Rev. 5 controls
* fix       - shell commands for the remediation script, or None when the fix
              needs a human decision (the guide then shows the manual steps)
"""

from .checks.kernel import SYSCTL_RULES

LIKELIHOOD = {"remote": 1.0, "local": 0.7, "post": 0.5}

# CIS Benchmark domains (names follow the CIS Ubuntu Linux benchmark structure)
D_SETUP = "Initial Setup"
D_SERVICES = "Services"
D_NETWORK = "Network Configuration"
D_FIREWALL = "Host Based Firewall"
D_ACCESS = "Access, Authentication and Authorization"
D_LOGGING = "Logging and Auditing"
D_MAINT = "System Maintenance"

NIST_FAMILIES = {"AC": "Access Control", "AU": "Audit and Accountability",
                 "MP": "Media Protection",
                 "CM": "Configuration Management", "IA": "Identification and Authentication",
                 "SC": "System and Communications Protection",
                 "SI": "System and Information Integrity"}

SSHD_DROPIN = "/etc/ssh/sshd_config.d/00-sysaudit-hardening.conf"


def _ssh_fix(line: str) -> list:
    # Ubuntu reads sshd_config.d/*.conf first and the FIRST value wins,
    # so a 00- drop-in file overrides later settings.
    return ["# If sshd_config sets this keyword ABOVE its Include line, edit it there instead",
            f"echo '{line}' >> {SSHD_DROPIN}", "sshd -t && systemctl reload ssh"]


KNOWLEDGE = {
    # ---------------- SSH ----------------
    "SSH-01": dict(impact="Attackers can brute force the root password over the network. One correct guess gives full control of the server.",
                   exposure="remote", domain=D_ACCESS, nist=["AC-6", "AC-17"], fix=_ssh_fix("PermitRootLogin no")),
    "SSH-02": dict(impact="Any account with a weak or reused password can be guessed or sprayed over SSH. Keys cannot be guessed.",
                   exposure="remote", domain=D_ACCESS, nist=["IA-2", "IA-5"],
                   fix=["# Make sure your SSH key works BEFORE running this, or you will be locked out"] + _ssh_fix("PasswordAuthentication no")),
    "SSH-03": dict(impact="Accounts without a password could log in remotely with no secret at all.",
                   exposure="remote", domain=D_ACCESS, nist=["IA-5"], fix=_ssh_fix("PermitEmptyPasswords no")),
    "SSH-04": dict(impact="Each connection allows many password guesses, which makes brute force attacks faster.",
                   exposure="remote", domain=D_ACCESS, nist=["AC-7"], fix=_ssh_fix("MaxAuthTries 4")),
    "SSH-05": dict(impact="X11 forwarding lets a compromised server reach the user's desktop session (keystroke capture, screenshots).",
                   exposure="remote", domain=D_ACCESS, nist=["CM-7"], fix=_ssh_fix("X11Forwarding no")),
    "SSH-06": dict(impact="Idle sessions stay open forever, so an unlocked terminal can be hijacked later.",
                   exposure="post", domain=D_ACCESS, nist=["AC-12"],
                   fix=[f"echo 'ClientAliveInterval 300' >> {SSHD_DROPIN}",
                        f"echo 'ClientAliveCountMax 3' >> {SSHD_DROPIN}", "sshd -t && systemctl reload ssh"]),
    "SSH-07": dict(impact="Users who can read or edit sshd_config can learn or weaken the SSH security settings.",
                   exposure="local", domain=D_ACCESS, nist=["CM-6", "AC-6"],
                   fix=["chown root:root /etc/ssh/sshd_config", "chmod 600 /etc/ssh/sshd_config"]),
    # ---------------- Accounts ----------------
    "ACC-01": dict(impact="A second UID 0 account is a hidden root backdoor that survives a root password change.",
                   exposure="post", domain=D_ACCESS, nist=["AC-2", "AC-6"], fix=None),
    "ACC-02": dict(impact="Accounts with an empty password can be used by anyone, locally or remotely.",
                   exposure="remote", domain=D_ACCESS, nist=["IA-5"], fix=None),
    "ACC-03": dict(impact="Shared UIDs make actions impossible to trace to one person and can hide a cloned account.",
                   exposure="post", domain=D_ACCESS, nist=["IA-2", "AU-3"], fix=None),
    "ACC-04": dict(impact="Service accounts with a login shell can be used as a foothold or persistence account.",
                   exposure="post", domain=D_ACCESS, nist=["AC-2", "CM-7"], fix=None),
    "ACC-05": dict(impact="Passwords that never expire stay valid for years after they leak.",
                   exposure="local", domain=D_ACCESS, nist=["IA-5"],
                   fix=["sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\\t365/' /etc/login.defs",
                        "# Existing users also need: chage --maxdays 365 <user>"]),
    "ACC-06": dict(impact="Users can change a password and instantly change it back, defeating password history.",
                   exposure="local", domain=D_ACCESS, nist=["IA-5"],
                   fix=["sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS\\t1/' /etc/login.defs"]),
    "ACC-07": dict(impact="New files are readable by other users by default, which leaks data between accounts.",
                   exposure="local", domain=D_ACCESS, nist=["AC-6"],
                   fix=["sed -i 's/^UMASK.*/UMASK\\t\\t027/' /etc/login.defs"]),
    "ACC-08": dict(impact="NOPASSWD lets anyone who takes over that account become root without knowing any password.",
                   exposure="local", domain=D_ACCESS, nist=["AC-6"], fix=None),
    # ---------------- Filesystem ----------------
    "FS-01": dict(impact="If /etc/passwd is writable, an attacker can add a root account or change a user's shell.",
                  exposure="post", domain=D_MAINT, nist=["AC-6", "CM-6"],
                  fix=["chown root:root /etc/passwd", "chmod 644 /etc/passwd"]),
    "FS-02": dict(impact="Readable password hashes can be copied and cracked offline.",
                  exposure="local", domain=D_MAINT, nist=["IA-5", "AC-6"],
                  fix=["chown root:shadow /etc/shadow", "chmod 640 /etc/shadow"]),
    "FS-03": dict(impact="A writable /etc/group lets an attacker add themselves to the sudo group.",
                  exposure="post", domain=D_MAINT, nist=["AC-6", "CM-6"],
                  fix=["chown root:root /etc/group", "chmod 644 /etc/group"]),
    "FS-04": dict(impact="Readable group password hashes can be cracked to join privileged groups.",
                  exposure="local", domain=D_MAINT, nist=["IA-5", "AC-6"],
                  fix=["chown root:shadow /etc/gshadow", "chmod 640 /etc/gshadow"]),
    "FS-05": dict(impact="Anyone can change a world-writable system file, for example to plant code that root will run.",
                  exposure="local", domain=D_MAINT, nist=["AC-6", "CM-6"], fix=None),
    "FS-06": dict(impact="An unexpected SUID binary can give a normal user a root shell (privilege escalation).",
                  exposure="local", domain=D_MAINT, nist=["AC-6", "CM-7"], fix=None),
    "FS-07": dict(impact="Without the sticky bit, users can delete or replace each other's files in /tmp.",
                  exposure="post", domain=D_SETUP, nist=["AC-6"], fix=["chmod +t /tmp"]),
    "FS-08": dict(impact="Attackers often download and run tools from /tmp. noexec and nosuid block that.",
                  exposure="post", domain=D_SETUP, nist=["CM-7"], fix=None),
    "FS-09": dict(impact="Writable cron folders let an attacker schedule commands that run as root (persistence).",
                  exposure="post", domain=D_SERVICES, nist=["AC-6", "CM-6"],
                  fix=["chown root:root /etc/crontab && chmod 600 /etc/crontab",
                       "chmod 700 /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly 2>/dev/null"]),
    # ---------------- Network ----------------
    "NET-01": dict(impact="Every listening service is a possible way in. This inventory shows the attack surface.",
                   exposure="remote", domain=D_SERVICES, nist=["CM-7"], fix=None),
    "NET-02": dict(impact="Clear-text services (Telnet, FTP, rsh) send passwords unencrypted, so they can be sniffed on the network.",
                   exposure="remote", domain=D_SERVICES, nist=["SC-8", "CM-7"], fix=None),
    "NET-03": dict(impact="Legacy remote-access servers have weak or no encryption and are easy to abuse if started.",
                   exposure="remote", domain=D_SERVICES, nist=["CM-7"],
                   fix=["apt purge -y telnetd inetutils-telnetd rsh-server tftpd-hpa nis xinetd vsftpd 2>/dev/null"]),
    "NET-04": dict(impact="Without a firewall, every service on the machine is reachable from the network.",
                   exposure="remote", domain=D_FIREWALL, nist=["SC-7"],
                   fix=["# Allow SSH first so you do not lock yourself out",
                        "ufw allow OpenSSH", "ufw default deny incoming", "ufw --force enable"]),
    # ---------------- Logging ----------------
    "LOG-01": dict(impact="Without auditd, security events (logins, privilege use, file changes) are not recorded for investigation.",
                   exposure="post", domain=D_LOGGING, nist=["AU-2", "AU-12"],
                   fix=["apt install -y auditd", "systemctl enable --now auditd"]),
    "LOG-02": dict(impact="With no logging daemon, an attack leaves no trace and cannot be investigated.",
                   exposure="post", domain=D_LOGGING, nist=["AU-2", "AU-9"],
                   fix=["apt install -y rsyslog", "systemctl enable --now rsyslog"]),
    "LOG-03": dict(impact="Users can read logs that may hold sensitive data, or edit them to hide activity.",
                   exposure="post", domain=D_LOGGING, nist=["AU-9"],
                   fix=["find /var/log -maxdepth 1 -type f -perm /o+rw -exec chmod o-rw {} +"]),
    "LOG-04": dict(impact="A world-writable log folder lets anyone delete or fake log files.",
                   exposure="post", domain=D_LOGGING, nist=["AU-9"], fix=["chmod o-w /var/log"]),
    # ---------------- Patching ----------------
    "PAT-01": dict(impact="Old package lists mean known, public vulnerabilities may still be unpatched.",
                   exposure="remote", domain=D_SETUP, nist=["SI-2"], fix=["apt update", "apt upgrade -y"]),
    "PAT-02": dict(impact="Without automatic updates, security patches depend on someone remembering to install them.",
                   exposure="remote", domain=D_SETUP, nist=["SI-2"],
                   fix=["apt install -y unattended-upgrades",
                        "dpkg-reconfigure -f noninteractive -plow unattended-upgrades"]),
    # ---------------- System ----------------
    "SYS-01": dict(impact="Attackers use the OS and kernel version to choose a working exploit.",
                   exposure="remote", domain=D_SETUP, nist=["CM-8"], fix=None),
}

# Kernel (sysctl) checks share one pattern, so they are generated from the rule table.
_KERNEL_IMPACT = {
    "KRN-01": ("The machine can route traffic between networks, which helps man-in-the-middle attacks.", "remote", ["SC-7"]),
    "KRN-02": ("The host can send ICMP redirects that change other machines' routes.", "remote", ["SC-7"]),
    "KRN-03": ("Forged ICMP redirects can reroute this machine's traffic through an attacker.", "remote", ["SC-7"]),
    "KRN-04": ("Source-routed packets let attackers choose the path of packets and bypass filters.", "remote", ["SC-7"]),
    "KRN-05": ("Without SYN cookies, a SYN flood can make the server stop accepting connections (denial of service).", "remote", ["SC-5"]),
    "KRN-06": ("The host can be used to amplify a smurf (broadcast ping) attack.", "remote", ["SC-5"]),
    "KRN-07": ("Without full ASLR, memory addresses are predictable and memory exploits become much easier.", "local", ["SI-16"]),
    "KRN-08": ("Crash dumps of SUID programs can leak secrets such as password hashes.", "local", ["SI-11"]),
    "KRN-09": ("Normal users can read kernel logs that leak memory addresses useful for exploits.", "local", ["SI-11"]),
    "KRN-10": ("Spoofed packets with fake source addresses are accepted.", "remote", ["SC-7"]),
}
for _cid, _key, _value, _sev, _title, _ref in SYSCTL_RULES:
    _impact, _exp, _nist = _KERNEL_IMPACT[_cid]
    KNOWLEDGE[_cid] = dict(impact=_impact, exposure=_exp, domain=D_NETWORK if _key.startswith("net.") else D_SETUP,
                           nist=_nist, fix=[f"echo '{_key} = {_value}' >> /etc/sysctl.d/99-sysaudit.conf",
                                            "sysctl --system"])

# ---------------------------------------------------------------- Windows 10/11
WD_ACCOUNT = "Account Policies"
WD_LOCAL = "Local Policies"
WD_FIREWALL = "Windows Defender Firewall"
WD_AUDIT = "Advanced Audit Policy"
WD_TEMPLATES = "Administrative Templates"
WD_SERVICES = "Services"
WD_SETUP = "Initial Setup"


def _reg(path: str, name: str, value, kind: str = "DWord") -> list:
    """PowerShell lines that create a registry value (without touching other values)."""
    ps = path.replace("HKLM\\", "HKLM:\\")
    val = f"'{value}'" if kind == "String" else value
    return [f"if (-not (Test-Path '{ps}')) {{ New-Item -Path '{ps}' -Force | Out-Null }}",
            f"New-ItemProperty -Path '{ps}' -Name '{name}' -Value {val} -PropertyType {kind} -Force | Out-Null"]


_WIN = {
    "WIN-ACC-01": ("Short passwords can be guessed or cracked quickly, especially over RDP or SMB.", "remote", WD_ACCOUNT, ["IA-5"], ["net accounts /minpwlen:14"]),
    "WIN-ACC-02": ("Passwords that never expire stay valid for years after they leak.", "local", WD_ACCOUNT, ["IA-5"], ["net accounts /maxpwage:365"]),
    "WIN-ACC-03": ("Without a lockout, attackers can try unlimited passwords against local accounts.", "remote", WD_ACCOUNT, ["AC-7"], ["net accounts /lockoutthreshold:5", "net accounts /lockoutduration:15 /lockoutwindow:15"]),
    "WIN-ACC-04": ("Users can switch back to an old, possibly leaked password immediately.", "local", WD_ACCOUNT, ["IA-5"], ["net accounts /uniquepw:24"]),
    "WIN-ACC-05": ("An enabled Guest account lets anyone use the PC or its shares without a password.", "remote", WD_LOCAL, ["AC-2", "IA-2"], ["Get-LocalUser | Where-Object { $_.SID -like '*-501' } | Disable-LocalUser"]),
    "WIN-ACC-06": ("The built-in Administrator has a well-known name and is the first target of password attacks.", "remote", WD_LOCAL, ["AC-2", "AC-6"], ["# Make sure you have another admin account first", "Get-LocalUser | Where-Object { $_.SID -like '*-500' } | Disable-LocalUser"]),
    "WIN-ACC-07": ("Every extra administrator is another account that can take full control if it is compromised.", "post", WD_LOCAL, ["AC-6"], None),
    "WIN-ACC-08": ("Anyone who switches the PC on is logged in, and a stored plain-text password can be read by malware.", "local", WD_LOCAL, ["IA-2", "IA-5"], _reg(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoAdminLogon", "0", "String") + ["Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name DefaultPassword -ErrorAction SilentlyContinue"]),
    "WIN-SEC-01": ("With UAC off, any malware runs with full administrator rights.", "local", WD_LOCAL, ["AC-6"], ["# Requires a restart", *_reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1)]),
    "WIN-SEC-02": ("Without the secure desktop, other programs can fake or click the elevation prompt.", "local", WD_LOCAL, ["AC-6"], _reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin", 2)),
    "WIN-SEC-03": ("Tools like Mimikatz can read users' passwords in plain text from memory.", "post", WD_TEMPLATES, ["IA-5", "SC-28"], _reg(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential", 0)),
    "WIN-SEC-04": ("Credential dumping tools can read password hashes and tickets from LSASS memory.", "post", WD_TEMPLATES, ["SC-39", "IA-5"], ["# Requires a restart; test that your drivers and security software still work", *_reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL", 1)]),
    "WIN-SEC-05": ("If the laptop is lost or stolen, all files can be read by removing the disk.", "local", WD_TEMPLATES, ["SC-28"], None),
    "WIN-SEC-06": ("Without Secure Boot, bootkits can load before Windows and hide from antivirus.", "local", WD_SETUP, ["SI-7"], None),
    "WIN-SEC-07": ("A malicious USB drive or disc can start a program automatically when plugged in.", "local", WD_TEMPLATES, ["CM-7", "MP-7"], _reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 255)),
    "WIN-SEC-08": ("An unattended, unlocked PC can be used by anyone nearby.", "local", WD_LOCAL, ["AC-11"], _reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "InactivityTimeoutSecs", 900)),
    "WIN-NET-01": ("Every listening service is a possible way in. This inventory shows the attack surface.", "remote", WD_SERVICES, ["CM-7"], None),
    "WIN-NET-02": ("Clear-text services send passwords unencrypted, so they can be sniffed on the network.", "remote", WD_SERVICES, ["SC-8", "CM-7"], None),
    "WIN-NET-03": ("SMBv1 is the protocol abused by WannaCry and NotPetya (EternalBlue) to spread between PCs.", "remote", WD_TEMPLATES, ["CM-7", "SI-2"], ["Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart"]),
    "WIN-NET-04": ("An exposed Remote Desktop login is a top target for password spraying and ransomware gangs.", "remote", WD_TEMPLATES, ["AC-17"], ["# Turn RDP off if you do not use it:", *_reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", 1), "# Or keep it on but require Network Level Authentication:", *_reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication", 1)]),
    "WIN-NET-05": ("Attackers on the same network can answer LLMNR requests and capture password hashes (Responder).", "remote", WD_TEMPLATES, ["SC-20", "CM-7"], _reg(r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", 0)),
    "WIN-NET-06": ("LM and NTLMv1 responses can be cracked or relayed easily.", "remote", WD_LOCAL, ["IA-2", "SC-8"], ["# Test old network devices/NAS first", *_reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel", 5)]),
    "WIN-FW-01": ("With the firewall off, every service on the PC is reachable from the network.", "remote", WD_FIREWALL, ["SC-7"], ["Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"]),
    "WIN-FW-02": ("Allowing inbound connections by default exposes any new service immediately.", "remote", WD_FIREWALL, ["SC-7"], ["Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block"]),
    "WIN-DEF-01": ("Without real-time protection, malware runs without being blocked.", "remote", WD_TEMPLATES, ["SI-3"], ["Set-MpPreference -DisableRealtimeMonitoring $false"]),
    "WIN-DEF-02": ("Old signatures cannot recognise recent malware.", "remote", WD_TEMPLATES, ["SI-3"], ["Update-MpSignature"]),
    "WIN-DEF-03": ("Malware with admin rights can switch Defender off to hide itself.", "post", WD_TEMPLATES, ["SI-3"], None),
    "WIN-UPD-01": ("Missing monthly patches leave publicly known vulnerabilities open.", "remote", WD_TEMPLATES, ["SI-2"], ["Start-Process 'ms-settings:windowsupdate'   # then press 'Check for updates'"]),
    "WIN-UPD-02": ("With automatic updates blocked, patches depend on someone remembering to install them.", "remote", WD_TEMPLATES, ["SI-2"], ["Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -Name NoAutoUpdate -ErrorAction SilentlyContinue"]),
    "WIN-LOG-01": ("Without auditing, failed logins, new admins and suspicious programs are not recorded.", "post", WD_AUDIT, ["AU-2", "AU-12"], [
        'auditpol /set /subcategory:"{0CCE923F-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable',
        'auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable',
        'auditpol /set /subcategory:"{0CCE9237-69AE-11D9-BED3-505054503030}" /success:enable',
        'auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable']),
    "WIN-LOG-02": ("A small Security log overwrites old events quickly, so evidence of an attack is lost.", "post", WD_TEMPLATES, ["AU-4", "AU-9"], ["wevtutil sl Security /ms:201326592"]),
    "WIN-LOG-03": ("Attackers often use PowerShell; without logging their commands leave no record.", "post", WD_TEMPLATES, ["AU-2", "AU-12"], _reg(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 1)),
    "WIN-SYS-01": ("Attackers use the Windows version and build to choose a working exploit.", "remote", WD_SETUP, ["CM-8"], None),
}
for _cid, (_impact, _exp, _dom, _nist, _fix) in _WIN.items():
    KNOWLEDGE[_cid] = dict(impact=_impact, exposure=_exp, domain=_dom, nist=_nist, fix=_fix)

_DEFAULT = dict(impact="Weakens the security configuration of the system.", exposure="local",
                domain=D_SETUP, nist=["CM-6"], fix=None)


def info(check_id: str) -> dict:
    """Return the knowledge entry for a check (with safe defaults)."""
    return {**_DEFAULT, **KNOWLEDGE.get(check_id, {})}
