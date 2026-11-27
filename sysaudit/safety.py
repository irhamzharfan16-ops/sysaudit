"""Ethical guardrails: legal disclaimer, authorisation scope and kill switch."""

import ipaddress
import os
import signal
import socket
import sys
from typing import List, Optional

LOCAL_NAMES = {"localhost", "127.0.0.1", "::1", "localhost.localdomain"}
CONFIRM_PHRASE = "I AM AUTHORIZED"

DISCLAIMER = r"""
==============================================================================
                     SysAudit - LEGAL DISCLAIMER / WARNING
==============================================================================
 This tool is for AUTHORISED security auditing and education ONLY.

 In Malaysia, the Computer Crimes Act 1997 (Act 563) makes it an offence to:
   * Section 3 - access any computer or data without authorisation
                 (fine up to RM50,000 and/or jail up to 5 years)
   * Section 4 - gain unauthorised access with intent to commit a further
                 offence (fine up to RM150,000 and/or jail up to 10 years)
   * Section 5 - make unauthorised modification of computer contents
                 (fine up to RM100,000 and/or jail up to 7 years)
 The Cybercrimes Bill 2026 (passed by Parliament, expected in force 2027)
 will replace Act 563 with similar or heavier offences.
 Data you see may also be protected by the Personal Data Protection Act 2010.

 SysAudit is READ-ONLY. It does not exploit, change or delete anything,
 but reading the configuration of a system you do not own is still
 unauthorised access. You must have WRITTEN permission from the system owner.

 Press Ctrl+C at any time to abort safely (kill switch).
==============================================================================
"""


class ScopeError(Exception):
    """Raised when the target is outside the authorised scope."""


class KillSwitch:
    """Clean abort mechanism.

    Triggered by Ctrl+C (SIGINT), SIGTERM, or by creating a STOP file. The
    runner checks `triggered` between every check, so the tool stops at a
    safe point and still writes a partial report labelled ABORTED.
    """

    def __init__(self, stop_file: Optional[str] = None):
        self.stop_file = stop_file
        self.reason = None
        self._presses = 0

    def install(self):
        signal.signal(signal.SIGINT, self._handler)
        signal.signal(signal.SIGTERM, self._handler)

    def _handler(self, signum, _frame):
        self._presses += 1
        self.reason = f"signal {signal.Signals(signum).name}"
        if self._presses >= 2:  # second Ctrl+C = hard stop immediately
            print("\n[!] Forced exit.", file=sys.stderr)
            os._exit(130)
        print("\n[!] Kill switch triggered - finishing current check and stopping "
              "(press Ctrl+C again to force quit)", file=sys.stderr)

    def trigger(self, reason: str):
        self.reason = reason

    @property
    def triggered(self) -> bool:
        if self.reason is None and self.stop_file and os.path.exists(self.stop_file):
            self.reason = f"stop file {self.stop_file} found"
        return self.reason is not None


def show_disclaimer(target: str, assume_yes: bool, is_local: bool,
                    input_func=input) -> bool:
    """Print the disclaimer and require explicit confirmation.

    --yes is only accepted for the local machine. Remote targets always need
    the typed confirmation phrase so nobody can script a mass audit by mistake.
    """
    print(DISCLAIMER)
    print(f" Target: {target}")
    if assume_yes and is_local:
        print(" [--yes] Authorisation confirmed by command-line flag for localhost.\n")
        return True
    if assume_yes and not is_local:
        print(" [!] --yes is ignored for remote targets. Interactive confirmation required.")
    if not sys.stdin.isatty() and input_func is input:
        print(" [!] No interactive terminal - cannot confirm authorisation. Exiting.")
        return False
    try:
        answer = input_func(f' Type "{CONFIRM_PHRASE}" to confirm you have written permission: ')
    except EOFError:
        return False
    return answer.strip().upper() == CONFIRM_PHRASE


def is_local_target(target: str) -> bool:
    if target.lower() in LOCAL_NAMES:
        return True
    names = {socket.gethostname().lower(), socket.getfqdn().lower()}
    return target.lower() in names


def parse_scope_text(text: str) -> List[str]:
    """Parse scope entries: one host / IP / CIDR per line, '!' prefix = excluded."""
    entries = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            entries.append(line)
    return entries


def load_scope(path: str) -> List[str]:
    """Read a scope file from disk."""
    with open(path, encoding="utf-8") as handle:
        return parse_scope_text(handle.read())


def _matches(entry: str, target: str, target_ip: Optional[str]) -> bool:
    if entry.lower() == target.lower():
        return True
    if target_ip:
        try:
            return ipaddress.ip_address(target_ip) in ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False
    return False


def enforce_scope(target: str, scope_entries: Optional[List[str]]) -> str:
    """Return 'local' or 'remote' if the target is allowed, else raise ScopeError.

    Rules:
      1. localhost / this machine is always allowed (safe default).
      2. A remote target is only allowed if it is listed in the scope file
         (hostname, single IP or CIDR) and is NOT in an exclusion ('!') line.
      3. Public IP addresses produce an extra warning in the CLI.
    """
    if is_local_target(target):
        return "local"
    if not scope_entries:
        raise ScopeError(f"'{target}' is not localhost and no --scope file was given. "
                         "Remote audits need an authorised scope file.")
    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        target_ip = None
    excluded = [e[1:].strip() for e in scope_entries if e.startswith("!")]
    allowed = [e for e in scope_entries if not e.startswith("!")]
    if any(_matches(e, target, target_ip) for e in excluded):
        raise ScopeError(f"'{target}' is explicitly EXCLUDED in the scope file.")
    if not any(_matches(e, target, target_ip) for e in allowed):
        raise ScopeError(f"'{target}' ({target_ip or 'unresolved'}) is not inside the "
                         "authorised scope.")
    return "remote"


def is_public_ip(target: str) -> bool:
    try:
        return ipaddress.ip_address(socket.gethostbyname(target)).is_global
    except (socket.gaierror, ValueError):
        return False
