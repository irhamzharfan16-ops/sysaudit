"""Parsing helpers shared by the check modules."""

import fnmatch
import os
from typing import Dict, List, Optional, Tuple

from ..models import PASS, FAIL, SKIP


def parse_sshd_config(col, path: str = "/etc/ssh/sshd_config",
                      _depth: int = 0) -> Dict[str, str]:
    """Parse sshd_config the same way OpenSSH does.

    Important details:
      * keywords are case-insensitive
      * the FIRST value found wins (later duplicates are ignored)
      * 'Include' files are read in place, in sorted order
      * everything after a 'Match' block applies only conditionally, so the
        global settings stop there
    """
    settings: Dict[str, str] = {}
    if _depth > 4:  # protect against include loops
        return settings
    for raw in col.read_lines(path):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.replace("=", " ", 1).split(None, 1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        if key == "match":
            break
        if key == "include":
            for inc in _expand_include(col, value):
                for k, v in parse_sshd_config(col, inc, _depth + 1).items():
                    settings.setdefault(k, v)
            continue
        settings.setdefault(key, value)
    return settings


def _expand_include(col, pattern: str) -> List[str]:
    """Expand an sshd Include pattern such as sshd_config.d/*.conf."""
    files = []
    for item in pattern.split():
        if not item.startswith("/"):
            item = os.path.join("/etc/ssh", item)
        folder, mask = os.path.split(item)
        if any(ch in mask for ch in "*?["):
            files.extend(os.path.join(folder, n) for n in col.list_dir(folder)
                         if fnmatch.fnmatch(n, mask))
        else:
            files.append(item)
    return files


def parse_key_values(col, path: str) -> Dict[str, str]:
    """Parse simple 'KEY VALUE' files such as /etc/login.defs."""
    values = {}
    for raw in col.read_lines(path):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            values[parts[0].upper()] = parts[1].strip()
    return values


def parse_passwd(col) -> List[List[str]]:
    rows = []
    for line in col.read_lines("/etc/passwd"):
        parts = line.split(":")
        if len(parts) >= 7 and not line.startswith("#"):
            rows.append(parts)
    return rows


def check_file_perm(col, path: str, max_mode: int,
                    allowed_owners: Tuple[str, ...] = ("root",),
                    allowed_groups: Tuple[str, ...] = ("root",)) -> Tuple[str, str]:
    """Check that a file is not more permissive than max_mode and is owned correctly."""
    info = col.stat(path)
    if info is None:
        return SKIP, f"{path} does not exist on this system"
    mode, uid, gid = info
    users, groups = col.id_maps()
    owner, group = users.get(uid, str(uid)), groups.get(gid, str(gid))
    problems = []
    if mode & ~max_mode:
        problems.append(f"mode {oct(mode)[2:]} is more permissive than {oct(max_mode)[2:]}")
    if owner not in allowed_owners:
        problems.append(f"owner is {owner} (expected {'/'.join(allowed_owners)})")
    if group not in allowed_groups:
        problems.append(f"group is {group} (expected {'/'.join(allowed_groups)})")
    summary = f"{path} is {oct(mode)[2:]} {owner}:{group}"
    if problems:
        return FAIL, summary + " -> " + "; ".join(problems)
    return PASS, summary


def int_or_none(value: Optional[str]) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None
