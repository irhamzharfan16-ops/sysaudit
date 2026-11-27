"""Network exposure checks: listening ports, insecure services and firewall."""

import ipaddress
import struct
from typing import List, Tuple

from ..models import check, PASS, FAIL, WARN, SKIP

# Ports for clear-text or legacy services that should not be exposed.
INSECURE_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP", 110: "POP3", 143: "IMAP",
                  111: "RPCbind", 512: "rexec", 513: "rlogin", 514: "rsh",
                  161: "SNMP", 2049: "NFS", 5900: "VNC", 6000: "X11"}
LEGACY_BINARIES = {"in.telnetd": "telnet server", "telnetd": "telnet server",
                   "in.rshd": "rsh server", "in.rlogind": "rlogin server",
                   "vsftpd": "FTP server", "in.tftpd": "TFTP server",
                   "ypserv": "NIS server", "xinetd": "xinetd super-server"}
TCP_LISTEN = "0A"


def decode_address(hex_addr: str) -> Tuple[str, int]:
    """Decode an address from /proc/net/tcp{,6} such as '0100007F:0016'.

    The kernel prints the IP as raw hex in host byte order (little endian on
    x86/ARM), so each 32-bit word must be byte-swapped before converting.
    """
    ip_hex, port_hex = hex_addr.split(":")
    port = int(port_hex, 16)
    raw = bytes.fromhex(ip_hex)
    words = [raw[i:i + 4] for i in range(0, len(raw), 4)]
    swapped = b"".join(struct.pack(">I", struct.unpack("<I", w)[0]) for w in words)
    return str(ipaddress.ip_address(swapped)), port


def listening_sockets(col) -> List[Tuple[str, str, int]]:
    """Return a list of (protocol, ip, port) that are listening for connections."""
    sockets = []
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        for line in col.read_lines(f"/proc/net/{proto}")[1:]:
            fields = line.split()
            if len(fields) < 4:
                continue
            ip, port = decode_address(fields[1])
            # TCP must be in LISTEN state; UDP sockets bound to a port are "listening"
            if proto.startswith("tcp") and fields[3] != TCP_LISTEN:
                continue
            if proto.startswith("udp") and not fields[2].endswith(":0000"):
                continue  # connected UDP socket, not a server
            sockets.append((proto, ip, port))
    return sorted(set(sockets), key=lambda s: (s[2], s[0]))


def is_exposed(ip: str) -> bool:
    """True if the socket accepts connections from other machines."""
    return not ipaddress.ip_address(ip).is_loopback


@check("NET-01", "Listening services inventory", "network", "INFO", "scan",
       "CIS 2.2", "Disable services that are not needed with 'systemctl disable --now <svc>'.",
       reads=("/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp"))
def net_inventory(col):
    socks = listening_sockets(col)
    if not socks:
        return PASS, "No listening sockets found"
    exposed = sorted({f"{p}/{port}" for p, ip, port in socks if is_exposed(ip)})
    local = sorted({f"{p}/{port}" for p, ip, port in socks if not is_exposed(ip)})
    return PASS, (f"{len(exposed)} exposed: {', '.join(exposed) or 'none'}; "
                  f"{len(local)} localhost-only: {', '.join(local) or 'none'}")


@check("NET-02", "No insecure clear-text services exposed", "network", "HIGH", "scan",
       "CIS 2.2 / OWASP", "Replace FTP/Telnet/rsh with SSH/SFTP and close the port.",
       reads=("/proc/net/tcp", "/proc/net/tcp6"))
def net_insecure_ports(col):
    socks = listening_sockets(col)
    bad = sorted({f"{port}/{INSECURE_PORTS[port]} on {ip}" for _, ip, port in socks
                  if port in INSECURE_PORTS and is_exposed(ip)})
    if bad:
        return FAIL, "Insecure services reachable from the network: " + ", ".join(bad)
    return PASS, "No legacy clear-text service ports are exposed"


@check("NET-03", "Legacy remote-access servers are not installed", "network", "MEDIUM",
       "scan", "CIS 2.1", "Uninstall them, e.g. 'apt purge telnetd rsh-server vsftpd'.")
def net_legacy_binaries(col):
    found = [f"{b} ({desc})" for b, desc in LEGACY_BINARIES.items() if col.has_binary(b)]
    if found:
        return WARN, "Installed legacy servers: " + ", ".join(found)
    return PASS, "No telnet/rsh/rlogin/tftp/NIS servers installed"


@check("NET-04", "A host firewall is active", "network", "HIGH", "vuln",
       "CIS 3.5", "Enable a firewall, e.g. 'ufw default deny incoming && ufw enable'.",
       needs_root=True)
def net_firewall(col):
    if col.has_binary("ufw"):
        code, out = col.run(["ufw", "status"])
        if code == 0 and "Status: active" in out:
            return PASS, "ufw is active"
    if col.has_binary("nft"):
        code, out = col.run(["nft", "list", "ruleset"])
        if code == 0 and ("hook input" in out and ("drop" in out or "reject" in out)):
            return PASS, "nftables has an input chain with drop/reject rules"
    if col.has_binary("iptables"):
        code, out = col.run(["iptables", "-S", "INPUT"])
        rules = [ln for ln in out.splitlines() if ln.startswith("-A INPUT")]
        if code == 0 and ("-P INPUT DROP" in out or any("DROP" in r or "REJECT" in r for r in rules)):
            return PASS, f"iptables INPUT chain filters traffic ({len(rules)} rules)"
    if not any(col.has_binary(b) for b in ("ufw", "nft", "iptables")):
        return FAIL, "No firewall tool (ufw / nftables / iptables) is installed"
    return FAIL, "Firewall tools exist but no rule blocks incoming traffic (default ACCEPT)"
