"""Windows 10/11 security configuration checks (CIS Microsoft Windows 11 benchmark style).

Every check is read-only. Data comes from the registry (winreg, KEY_READ),
'net accounts', PowerShell Get-* cmdlets and 'auditpol /get'. Values that
could be secret (for example a stored auto-logon password) are never read
or shown - only their presence is reported.
"""

import csv
import io
import ipaddress
import re
import time

from ..models import check, PASS, FAIL, WARN, SKIP

W = "windows"
POL_SYSTEM = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
LSA = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
TS = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server"
WINLOGON = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"


# ------------------------------------------------------------------ helpers
_NET_LABELS = {"minimum password age": "min_age", "maximum password age": "max_age",
               "minimum password length": "min_len", "length of password history": "history",
               "lockout threshold": "lockout"}
_NET_ORDER = ["force_logoff", "min_age", "max_age", "min_len", "history", "lockout",
              "lockout_duration", "lockout_window"]


def parse_net_accounts(text: str) -> dict:
    """Parse 'net accounts'. Numbers become int; Never/Unlimited/None become None.

    English labels are matched first. On a non-English Windows the values are
    read by position, because 'net accounts' always prints them in the same order.
    """
    rows = []
    for line in text.splitlines():
        match = re.match(r"^(.*?):\s+(\S.*)$", line.strip())
        if match:
            rows.append((match.group(1).strip().lower(), match.group(2).strip()))
    values = {}
    for label, raw in rows:
        for prefix, key in _NET_LABELS.items():
            if label.startswith(prefix):
                values[key] = raw
    if not values:  # localised Windows: fall back to the fixed order
        values = {key: raw for key, (_label, raw) in zip(_NET_ORDER, rows)}
    out = {}
    for key, raw in values.items():
        number = re.match(r"^\d+", raw)
        out[key] = int(number.group(0)) if number else None
    return out


def _net(col):
    def load():
        code, out = col.run(["net", "accounts"])
        return parse_net_accounts(out) if code == 0 and out else None
    return col.cached("net_accounts", load)


def _as_list(data):
    if data is None:
        return []
    return data if isinstance(data, list) else [data]


def _users(col):
    return _as_list(col.ps_json(
        "Get-LocalUser | Select-Object Name,Enabled,@{n='SID';e={$_.SID.Value}}", "users"))


def _defender(col):
    return col.ps_json(
        "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,"
        "RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureAge,AMRunningMode", "defender")


def _firewall(col):
    return _as_list(col.ps_json(
        "Get-NetFirewallProfile | Select-Object Name,@{n='Enabled';e={[string]$_.Enabled}},"
        "@{n='Inbound';e={[string]$_.DefaultInboundAction}}", "firewall"))


def _sockets(col):
    data = col.ps_json(
        "@{tcp=@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
        "Select-Object LocalAddress,LocalPort); udp=@(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | "
        "Select-Object LocalAddress,LocalPort)}", "sockets") or {}
    return _as_list(data.get("tcp")), _as_list(data.get("udp"))


def _exposed(address: str) -> bool:
    try:
        return not ipaddress.ip_address(str(address).split("%")[0]).is_loopback
    except ValueError:
        return True


# ------------------------------------------------------------------ accounts
@check("WIN-ACC-01", "Minimum password length is 14 or more", "win-accounts", "MEDIUM", "vuln",
       "CIS Win11 1.1.4", "Run as Administrator: net accounts /minpwlen:14",
       reads=("net accounts",), platform=W)
def win_min_length(col):
    net = _net(col)
    if net is None or "min_len" not in net:
        return SKIP, "Could not read the local password policy (net accounts)"
    value = net["min_len"] or 0
    if value >= 14:
        return PASS, f"Minimum password length = {value}"
    return FAIL, f"Minimum password length = {value} - short local passwords are allowed"


@check("WIN-ACC-02", "Maximum password age is 365 days or less", "win-accounts", "LOW", "vuln",
       "CIS Win11 1.1.2", "Run as Administrator: net accounts /maxpwage:365",
       reads=("net accounts",), platform=W)
def win_max_age(col):
    net = _net(col)
    if net is None or "max_age" not in net:
        return SKIP, "Could not read the local password policy (net accounts)"
    value = net["max_age"]
    if value is not None and 0 < value <= 365:
        return PASS, f"Maximum password age = {value} days"
    return FAIL, f"Maximum password age = {'unlimited' if value is None else value} - passwords never have to change"


@check("WIN-ACC-03", "Account lockout threshold is 5 or fewer attempts", "win-accounts", "MEDIUM",
       "vuln", "CIS Win11 1.2.2", "Run as Administrator: net accounts /lockoutthreshold:5",
       reads=("net accounts",), platform=W)
def win_lockout(col):
    net = _net(col)
    if net is None or "lockout" not in net:
        return SKIP, "Could not read the lockout policy (net accounts)"
    value = net["lockout"]
    if value is not None and 0 < value <= 5:
        return PASS, f"Lockout threshold = {value} invalid attempts"
    shown = "never (no lockout)" if not value else f"{value} attempts"
    return FAIL, f"Lockout threshold = {shown} - passwords can be guessed many times"


@check("WIN-ACC-04", "Password history remembers 24 passwords", "win-accounts", "LOW", "vuln",
       "CIS Win11 1.1.1", "Run as Administrator: net accounts /uniquepw:24",
       reads=("net accounts",), platform=W)
def win_history(col):
    net = _net(col)
    if net is None or "history" not in net:
        return SKIP, "Could not read the local password policy (net accounts)"
    value = net["history"] or 0
    if value >= 24:
        return PASS, f"Password history = {value}"
    return FAIL, f"Password history = {value} - old passwords can be reused straight away"


@check("WIN-ACC-05", "Guest account is disabled", "win-accounts", "HIGH", "persist",
       "CIS Win11 2.3.1 (Accounts: Guest account status)",
       "Run as Administrator: Get-LocalUser | Where-Object { $_.SID -like '*-501' } | Disable-LocalUser",
       reads=("Get-LocalUser",), platform=W)
def win_guest(col):
    users = _users(col)
    guest = [u for u in users if str(u.get("SID", "")).endswith("-501")]
    if not guest:
        return SKIP, "Could not list local accounts (Get-LocalUser)"
    if guest[0].get("Enabled"):
        return FAIL, f"Guest account '{guest[0].get('Name')}' is ENABLED - anyone can log in without a password"
    return PASS, f"Guest account '{guest[0].get('Name')}' is disabled"


@check("WIN-ACC-06", "Built-in Administrator account is disabled", "win-accounts", "MEDIUM",
       "persist", "CIS Win11 2.3.1 (Accounts: Administrator account status)",
       "Run as Administrator: Get-LocalUser | Where-Object { $_.SID -like '*-500' } | Disable-LocalUser",
       reads=("Get-LocalUser",), platform=W)
def win_builtin_admin(col):
    users = _users(col)
    admin = [u for u in users if str(u.get("SID", "")).endswith("-500")]
    if not admin:
        return SKIP, "Could not list local accounts (Get-LocalUser)"
    if admin[0].get("Enabled"):
        return FAIL, f"Built-in Administrator '{admin[0].get('Name')}' is enabled - a well-known target for password guessing"
    return PASS, f"Built-in Administrator '{admin[0].get('Name')}' is disabled"


@check("WIN-ACC-07", "Only a few accounts are Administrators", "win-accounts", "LOW", "persist",
       "CIS Controls 5.4 (restrict admin privileges)",
       "Remove admin rights from accounts that do not need them (Settings > Accounts > Other users).",
       reads=("Get-LocalGroupMember S-1-5-32-544",), platform=W)
def win_admin_members(col):
    members = _as_list(col.ps_json(
        "Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object Name", "admins"))
    if not members:
        return SKIP, "Could not list the Administrators group"
    disabled = {str(u.get("Name", "")).lower() for u in _users(col) if not u.get("Enabled")}
    active = [m.get("Name", "?") for m in members
              if str(m.get("Name", "")).split("\\")[-1].lower() not in disabled]
    if len(active) > 2:
        return WARN, f"{len(active)} active administrator accounts: {', '.join(active)}"
    return PASS, f"{len(active)} active administrator account(s): {', '.join(active)}"


@check("WIN-ACC-08", "Automatic logon is turned off", "win-accounts", "HIGH", "persist",
       "Microsoft security baseline (AutoAdminLogon)",
       "Turn off auto-logon: set AutoAdminLogon to 0 and delete DefaultPassword under Winlogon.",
       reads=(WINLOGON + r"\AutoAdminLogon",), platform=W)
def win_autologon(col):
    value = str(col.reg(WINLOGON, "AutoAdminLogon") or "0").strip()
    stored = col.reg(WINLOGON, "DefaultPassword") is not None
    if value == "1":
        extra = " and a password is stored in the registry in plain text (value not shown)" if stored else ""
        return FAIL, f"AutoAdminLogon = 1 - the PC logs in by itself{extra}"
    if stored:
        return WARN, "Auto-logon is off, but a DefaultPassword value is still stored in the registry (value not shown)"
    return PASS, "Automatic logon is disabled"


# ------------------------------------------------------------------ system protection
@check("WIN-SEC-01", "User Account Control (UAC) is enabled", "win-security", "HIGH", "vuln",
       "CIS Win11 2.3.17 (UAC: Run all administrators in Admin Approval Mode)",
       "Set EnableLUA = 1 under Policies\\System and restart.",
       reads=(POL_SYSTEM + r"\EnableLUA",), platform=W)
def win_uac(col):
    value = col.reg(POL_SYSTEM, "EnableLUA")
    if value == 0:
        return FAIL, "EnableLUA = 0 - every program runs with full administrator rights"
    return PASS, f"EnableLUA = {1 if value is None else value} (UAC on)"


@check("WIN-SEC-02", "UAC asks administrators on the secure desktop", "win-security", "MEDIUM",
       "vuln", "CIS Win11 2.3.17 (UAC: elevation prompt for administrators)",
       "Set ConsentPromptBehaviorAdmin = 2 (prompt for consent on the secure desktop).",
       reads=(POL_SYSTEM + r"\ConsentPromptBehaviorAdmin",), platform=W)
def win_uac_prompt(col):
    value = col.reg(POL_SYSTEM, "ConsentPromptBehaviorAdmin")
    value = 5 if value is None else value
    if value in (1, 2):
        return PASS, f"ConsentPromptBehaviorAdmin = {value} (prompt on the secure desktop)"
    if value == 0:
        return FAIL, "ConsentPromptBehaviorAdmin = 0 - programs are elevated silently without asking"
    return WARN, f"ConsentPromptBehaviorAdmin = {value} (Windows default) - the prompt is not on the secure desktop"


@check("WIN-SEC-03", "WDigest does not keep plain-text passwords in memory", "win-security", "HIGH",
       "persist", "Microsoft KB2871997 / credential theft (Mimikatz)",
       "Set UseLogonCredential = 0 under SecurityProviders\\WDigest.",
       reads=(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential",), platform=W)
def win_wdigest(col):
    value = col.reg(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential")
    if value == 1:
        return FAIL, "UseLogonCredential = 1 - passwords are kept in memory in plain text"
    return PASS, f"UseLogonCredential = {0 if value is None else value} (not stored in plain text)"


@check("WIN-SEC-04", "LSA protection (RunAsPPL) is on", "win-security", "MEDIUM", "persist",
       "Microsoft: Configure added LSA protection",
       "Set RunAsPPL = 1 under Control\\Lsa and restart (test drivers first).",
       reads=(LSA + r"\RunAsPPL",), platform=W)
def win_lsa_ppl(col):
    value = col.reg(LSA, "RunAsPPL")
    if value in (1, 2):
        return PASS, f"RunAsPPL = {value} (LSASS runs as a protected process)"
    return WARN, f"RunAsPPL = {value if value is not None else 'not set'} - credential dumping tools can read LSASS memory"


@check("WIN-SEC-05", "BitLocker protects the system drive", "win-security", "HIGH", "vuln",
       "CIS Win11 18.10.9 (BitLocker Drive Encryption)",
       "Turn on BitLocker (Settings > Privacy & security > Device encryption / BitLocker) and back up the recovery key.",
       needs_root=True, reads=("Get-BitLockerVolume $env:SystemDrive",), platform=W)
def win_bitlocker(col):
    data = col.ps_json("Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop | "
                       "Select-Object @{n='Status';e={[string]$_.ProtectionStatus}},"
                       "@{n='Volume';e={[string]$_.VolumeStatus}}", "bitlocker")
    if not data:
        return SKIP, "BitLocker status not available (Windows Home uses 'Device encryption' in Settings)"
    if data.get("Status") == "On":
        return PASS, f"BitLocker is on ({data.get('Volume')})"
    return FAIL, f"BitLocker protection is {data.get('Status')} ({data.get('Volume')}) - a stolen laptop's data can be read"


@check("WIN-SEC-06", "Secure Boot is enabled", "win-security", "MEDIUM", "vuln",
       "Microsoft Windows 11 requirements / CIS Controls 4.1",
       "Enable Secure Boot in the UEFI firmware settings.",
       needs_root=True, reads=("Confirm-SecureBootUEFI",), platform=W)
def win_secureboot(col):
    code, out = col.powershell("try { [string](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { 'unsupported' }")
    out = out.strip()
    if out == "True":
        return PASS, "Secure Boot is on"
    if out == "False":
        return FAIL, "Secure Boot is off - boot-level malware (bootkits) can load before Windows"
    return WARN, "Secure Boot state could not be confirmed (legacy BIOS mode or not supported)"


@check("WIN-SEC-07", "AutoPlay is turned off for all drives", "win-security", "LOW", "vuln",
       "CIS Win11 18.10.8 (AutoPlay Policies: Turn off AutoPlay)",
       "Set NoDriveTypeAutoRun = 255 under Policies\\Explorer.",
       reads=(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoDriveTypeAutoRun",), platform=W)
def win_autoplay(col):
    value = col.reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun")
    if value == 255:
        return PASS, "NoDriveTypeAutoRun = 255 (AutoPlay off for all drives)"
    return FAIL, f"NoDriveTypeAutoRun = {value if value is not None else 'not set'} - USB drives can start programs automatically"


@check("WIN-SEC-08", "The PC locks after 15 minutes of inactivity", "win-security", "LOW", "persist",
       "CIS Win11 2.3.7 (Interactive logon: Machine inactivity limit)",
       "Set InactivityTimeoutSecs = 900 under Policies\\System.",
       reads=(POL_SYSTEM + r"\InactivityTimeoutSecs",), platform=W)
def win_inactivity(col):
    value = col.reg(POL_SYSTEM, "InactivityTimeoutSecs")
    if value and 0 < value <= 900:
        return PASS, f"InactivityTimeoutSecs = {value}"
    return WARN, f"InactivityTimeoutSecs = {value if value is not None else 'not set'} - an unattended PC may stay unlocked"


# ------------------------------------------------------------------ network
@check("WIN-NET-01", "Listening services inventory", "win-network", "INFO", "scan",
       "CIS Controls 4.8", "Close or uninstall services that do not need to listen on the network.",
       reads=("Get-NetTCPConnection -State Listen", "Get-NetUDPEndpoint"), platform=W)
def win_ports(col):
    tcp, udp = _sockets(col)
    if not tcp and not udp:
        return SKIP, "Could not list listening ports"
    exposed = sorted({int(s.get("LocalPort", 0)) for s in tcp if _exposed(s.get("LocalAddress"))})
    local = sorted({int(s.get("LocalPort", 0)) for s in tcp if not _exposed(s.get("LocalAddress"))})
    return PASS, (f"{len(exposed)} TCP port(s) open to the network: {', '.join(map(str, exposed[:20])) or 'none'}; "
                  f"{len(local)} localhost-only; {len(udp)} UDP endpoint(s)")


@check("WIN-NET-02", "No insecure clear-text services exposed", "win-network", "HIGH", "scan",
       "CIS Controls 4.8 / OWASP", "Stop and uninstall Telnet, FTP, TFTP, SNMP or VNC servers, or block them in the firewall.",
       reads=("Get-NetTCPConnection -State Listen", "Get-NetUDPEndpoint"), platform=W)
def win_insecure_ports(col):
    tcp, udp = _sockets(col)
    if not tcp and not udp:
        return SKIP, "Could not list listening ports"
    bad_tcp = {21: "FTP", 23: "Telnet", 512: "rexec", 513: "rlogin", 514: "rsh", 5900: "VNC"}
    bad_udp = {69: "TFTP", 161: "SNMP"}
    found = sorted({f"TCP {s.get('LocalPort')} {bad_tcp[int(s.get('LocalPort', 0))]}" for s in tcp
                    if int(s.get("LocalPort", 0)) in bad_tcp and _exposed(s.get("LocalAddress"))} |
                   {f"UDP {s.get('LocalPort')} {bad_udp[int(s.get('LocalPort', 0))]}" for s in udp
                    if int(s.get("LocalPort", 0)) in bad_udp and _exposed(s.get("LocalAddress"))})
    if found:
        return FAIL, "Insecure services reachable from the network: " + ", ".join(found)
    return PASS, "No Telnet/FTP/TFTP/SNMP/VNC/r-services listening on the network"


@check("WIN-NET-03", "SMBv1 is disabled", "win-network", "HIGH", "vuln",
       "CIS Win11 18.4 (MS Security Guide: SMBv1)",
       "Run as Administrator: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
       reads=(r"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10",
              r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1"), platform=W)
def win_smb1(col):
    server = col.reg(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")
    client_key = r"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10"
    client_installed = col.reg_key_exists(client_key)
    client_start = col.reg(client_key, "Start") if client_installed else None
    if server == 1 or (client_installed and client_start != 4):
        return FAIL, ("SMBv1 is active (the protocol abused by WannaCry/EternalBlue): "
                      f"server SMB1={server if server is not None else 'default'}, "
                      f"client driver {'start=' + str(client_start) if client_installed else 'not installed'}")
    return PASS, "SMBv1 is not installed or is disabled"


@check("WIN-NET-04", "Remote Desktop is off or requires NLA", "win-network", "HIGH", "vuln",
       "CIS Win11 18.10.57 (Remote Desktop Services)",
       "Turn off Remote Desktop if unused (Settings > System > Remote Desktop), or require Network Level Authentication.",
       reads=(TS + r"\fDenyTSConnections", TS + r"\WinStations\RDP-Tcp\UserAuthentication"), platform=W)
def win_rdp(col):
    deny = col.reg(TS, "fDenyTSConnections")
    if deny is None or deny == 1:
        return PASS, "Remote Desktop is turned off"
    nla = col.reg(TS + r"\WinStations\RDP-Tcp", "UserAuthentication")
    if nla == 1:
        return WARN, "Remote Desktop is ON (Network Level Authentication required) - make sure it is needed and firewalled"
    return FAIL, "Remote Desktop is ON without Network Level Authentication - the login screen is exposed to attackers"


@check("WIN-NET-05", "LLMNR is turned off", "win-network", "MEDIUM", "vuln",
       "CIS Win11 18.6.4 (DNS Client: Turn off multicast name resolution)",
       "Set EnableMulticast = 0 under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient.",
       reads=(r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast",), platform=W)
def win_llmnr(col):
    value = col.reg(r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast")
    if value == 0:
        return PASS, "EnableMulticast = 0 (LLMNR off)"
    return FAIL, f"EnableMulticast = {value if value is not None else 'not set'} - attackers on the same Wi-Fi can capture password hashes (Responder)"


@check("WIN-NET-06", "Only NTLMv2 authentication is allowed", "win-network", "MEDIUM", "vuln",
       "CIS Win11 2.3.11 (Network security: LAN Manager authentication level)",
       "Set LmCompatibilityLevel = 5 under Control\\Lsa (test old devices first).",
       reads=(LSA + r"\LmCompatibilityLevel",), platform=W)
def win_ntlm(col):
    value = col.reg(LSA, "LmCompatibilityLevel")
    if value == 5:
        return PASS, "LmCompatibilityLevel = 5 (NTLMv2 only, LM and NTLMv1 refused)"
    shown = "not set (Windows default 3)" if value is None else value
    return FAIL, f"LmCompatibilityLevel = {shown} - weaker LM/NTLMv1 responses are still accepted"


# ------------------------------------------------------------------ firewall + defender
@check("WIN-FW-01", "Windows Firewall is on for every profile", "win-firewall", "HIGH", "vuln",
       "CIS Win11 9.1-9.3 (Firewall state: On)",
       "Run as Administrator: Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True",
       reads=("Get-NetFirewallProfile",), platform=W)
def win_firewall_on(col):
    profiles = _firewall(col)
    if not profiles:
        return SKIP, "Could not read firewall profiles"
    off = [p.get("Name") for p in profiles if str(p.get("Enabled")) != "True"]
    if off:
        return FAIL, f"Firewall is OFF for: {', '.join(map(str, off))}"
    return PASS, "Firewall is on for: " + ", ".join(str(p.get("Name")) for p in profiles)


@check("WIN-FW-02", "Firewall blocks incoming connections by default", "win-firewall", "MEDIUM",
       "vuln", "CIS Win11 9.1-9.3 (Inbound connections: Block)",
       "Run as Administrator: Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block",
       reads=("Get-NetFirewallProfile",), platform=W)
def win_firewall_inbound(col):
    profiles = _firewall(col)
    if not profiles:
        return SKIP, "Could not read firewall profiles"
    allow = [p.get("Name") for p in profiles if str(p.get("Inbound")) == "Allow"]
    if allow:
        return FAIL, f"Default inbound action is ALLOW for: {', '.join(map(str, allow))}"
    return PASS, "Default inbound action is Block (or Windows default) for all profiles"


@check("WIN-DEF-01", "Microsoft Defender real-time protection is on", "win-defender", "HIGH", "vuln",
       "CIS Win11 18.10.42 (Microsoft Defender Antivirus)",
       "Turn on real-time protection in Windows Security > Virus & threat protection.",
       reads=("Get-MpComputerStatus",), platform=W)
def win_defender_rtp(col):
    data = _defender(col)
    if not data:
        return WARN, "Defender status unavailable - another antivirus may be installed; check it is active"
    if str(data.get("AMRunningMode", "")).lower().startswith("passive"):
        return WARN, "Defender is in passive mode - another antivirus is the main protection; check it is active"
    if data.get("RealTimeProtectionEnabled") and data.get("AntivirusEnabled"):
        return PASS, "Defender antivirus and real-time protection are on"
    return FAIL, "Defender real-time protection is OFF - malware is not blocked when it runs"


@check("WIN-DEF-02", "Antivirus signatures are less than 7 days old", "win-defender", "MEDIUM",
       "vuln", "CIS Controls 10.2", "Run: Update-MpSignature (or check for updates in Windows Security).",
       reads=("Get-MpComputerStatus",), platform=W)
def win_defender_sigs(col):
    data = _defender(col)
    if not data or data.get("AntivirusSignatureAge") is None:
        return SKIP, "Defender signature age unavailable"
    age = int(data["AntivirusSignatureAge"])
    if age <= 7:
        return PASS, f"Signatures are {age} day(s) old"
    return FAIL, f"Signatures are {age} days old - new malware is not recognised"


@check("WIN-DEF-03", "Defender tamper protection is on", "win-defender", "MEDIUM", "tracks",
       "Microsoft Defender baseline (Tamper Protection)",
       "Turn on Tamper Protection in Windows Security > Virus & threat protection settings.",
       reads=("Get-MpComputerStatus",), platform=W)
def win_tamper(col):
    data = _defender(col)
    if not data or data.get("IsTamperProtected") is None:
        return SKIP, "Tamper protection state unavailable"
    if data.get("IsTamperProtected"):
        return PASS, "Tamper protection is on"
    return WARN, "Tamper protection is off - malware can switch Defender off to hide"


# ------------------------------------------------------------------ updates
@check("WIN-UPD-01", "A Windows update was installed in the last 35 days", "win-updates", "HIGH",
       "vuln", "CIS Controls 7.3", "Open Settings > Windows Update and install all updates.",
       reads=("Get-HotFix",), platform=W)
def win_hotfix(col):
    data = col.ps_json("Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | "
                       "Select-Object -First 1 HotFixID,@{n='Date';e={$_.InstalledOn.ToString('yyyy-MM-dd')}}",
                       "hotfix")
    if not data or not data.get("Date"):
        return SKIP, "Could not read installed updates (Get-HotFix)"
    days = int((time.time() - time.mktime(time.strptime(data["Date"], "%Y-%m-%d"))) // 86400)
    if days <= 35:
        return PASS, f"Latest update {data.get('HotFixID')} installed {days} day(s) ago ({data['Date']})"
    if days <= 60:
        return WARN, f"Latest update {data.get('HotFixID')} is {days} days old - a monthly update may be missing"
    return FAIL, f"Latest update {data.get('HotFixID')} is {days} days old - security patches are missing"


@check("WIN-UPD-02", "Automatic updates are not disabled", "win-updates", "MEDIUM", "vuln",
       "CIS Win11 18.10.93 (Windows Update: Configure Automatic Updates)",
       "Remove the NoAutoUpdate policy (or set it to 0) under Policies\\Microsoft\\Windows\\WindowsUpdate\\AU.",
       reads=(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\NoAutoUpdate",), platform=W)
def win_autoupdate(col):
    value = col.reg(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate")
    if value == 1:
        return FAIL, "NoAutoUpdate = 1 - automatic updates are switched off by policy"
    return PASS, "Automatic updates are not blocked by policy"


# ------------------------------------------------------------------ logging
AUDIT_REQUIRED = {  # subcategory GUID: (name, needs success, needs failure)
    "{0CCE923F-69AE-11D9-BED3-505054503030}": ("Credential Validation", True, True),
    "{0CCE9215-69AE-11D9-BED3-505054503030}": ("Logon", True, True),
    "{0CCE9237-69AE-11D9-BED3-505054503030}": ("Security Group Management", True, False),
    "{0CCE922B-69AE-11D9-BED3-505054503030}": ("Process Creation", True, False),
}


def parse_auditpol(text: str) -> dict:
    """Parse 'auditpol /get /r' CSV output into {GUID: inclusion setting text}."""
    out = {}
    rows = list(csv.reader(io.StringIO(text.strip())))
    for row in rows[1:]:
        if len(row) >= 5:
            out[row[3].strip().upper()] = row[4].strip()
    return out


@check("WIN-LOG-01", "Important security events are audited", "win-logging", "MEDIUM", "tracks",
       "CIS Win11 17 (Advanced Audit Policy Configuration)",
       "Run as Administrator: auditpol /set /subcategory:\"Logon\" /success:enable /failure:enable (repeat for each missing subcategory).",
       needs_root=True, reads=("auditpol /get /r",), platform=W)
def win_auditpol(col):
    code, out = col.run(["auditpol", "/get", "/subcategory:" + ",".join(AUDIT_REQUIRED), "/r"])
    settings = parse_auditpol(out) if code == 0 else {}
    if not settings:
        return SKIP, "Could not read the audit policy (auditpol)"
    missing = []
    for guid, (name, need_s, need_f) in AUDIT_REQUIRED.items():
        text = settings.get(guid.upper(), "").lower()
        has_s, has_f = "success" in text, "failure" in text
        if (need_s and not has_s) or (need_f and not has_f):
            want = "Success and Failure" if need_f else "Success"
            missing.append(f"{name} (now '{settings.get(guid.upper(), '?')}', need {want})")
    if missing:
        return FAIL, "Not audited enough: " + "; ".join(missing)
    return PASS, "Logon, credential, group and process events are audited"


@check("WIN-LOG-02", "Security event log is at least 192 MB", "win-logging", "LOW", "tracks",
       "CIS Win11 18.10.26 (Event Log Service: Security log size)",
       "Run as Administrator: wevtutil sl Security /ms:201326592",
       reads=(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security\MaxSize",
              r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Security\MaxSize"), platform=W)
def win_seclog_size(col):
    policy_kb = col.reg(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security", "MaxSize")
    size_kb = policy_kb if policy_kb is not None else None
    if size_kb is None:
        size_bytes = col.reg(r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Security", "MaxSize")
        size_kb = size_bytes // 1024 if size_bytes is not None else None
    if size_kb is None:
        return SKIP, "Security log size could not be read"
    if size_kb >= 196608:
        return PASS, f"Security log maximum size = {size_kb // 1024} MB"
    return FAIL, f"Security log maximum size = {size_kb // 1024} MB - old events are overwritten quickly, hiding attacks"


@check("WIN-LOG-03", "PowerShell script block logging is on", "win-logging", "MEDIUM", "tracks",
       "CIS Win11 18.10.88 (Windows PowerShell: script block logging)",
       "Set EnableScriptBlockLogging = 1 under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging.",
       reads=(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging",),
       platform=W)
def win_ps_logging(col):
    value = col.reg(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                    "EnableScriptBlockLogging")
    if value == 1:
        return PASS, "Script block logging is on"
    return FAIL, "Script block logging is off - malicious PowerShell commands leave no record"


# ------------------------------------------------------------------ recon
@check("WIN-SYS-01", "Host information collected", "win-system", "INFO", "recon",
       "Reconnaissance", "No action needed - informational only.",
       reads=("Get-CimInstance Win32_OperatingSystem",), platform=W)
def win_info(col):
    data = col.ps_json("Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,"
                       "OSArchitecture,CSName", "osinfo")
    if not data:
        return SKIP, "Could not read OS information"
    return PASS, (f"Host '{data.get('CSName')}', {data.get('Caption')} {data.get('OSArchitecture')}, "
                  f"version {data.get('Version')} (build {data.get('BuildNumber')})")
