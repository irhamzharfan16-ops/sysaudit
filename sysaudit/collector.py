"""Collectors: a read-only layer that gets data from the target.

All checks talk to a Collector instead of the OS directly. This means the
same checks work on the local machine (LocalCollector) and on an authorised
remote host over SSH (SSHCollector). Collectors NEVER write to the target.
"""

import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
from typing import List, Optional, Set, Tuple

# Directories that are always scanned with a depth/count limit, so the tool
# stays fast and does not walk huge trees like /home or /proc.
MAX_WALK_FILES = 20000


class CollectorError(Exception):
    """Raised when the target cannot be read."""


class Collector:
    """Interface that every collector must implement."""

    name = "base"
    platform = "linux"
    timeout = 10

    def read_text(self, path: str) -> Optional[str]:
        raise NotImplementedError

    def stat(self, path: str) -> Optional[Tuple[int, int, int]]:
        """Return (permission_bits, uid, gid) or None if missing."""
        raise NotImplementedError

    def list_dir(self, path: str) -> List[str]:
        raise NotImplementedError

    def run(self, argv: List[str]) -> Tuple[int, str]:
        """Run a read-only command. Returns (exit_code, stdout)."""
        raise NotImplementedError

    def is_root(self) -> bool:
        raise NotImplementedError

    def processes(self) -> Set[str]:
        raise NotImplementedError

    def has_binary(self, name: str) -> bool:
        raise NotImplementedError

    def find_special(self, dirs: List[str], kind: str) -> List[str]:
        """Find files with kind = 'suid', 'sgid' or 'world_writable'."""
        raise NotImplementedError

    # ---- shared helpers built on top of the primitives above ----
    def exists(self, path: str) -> bool:
        return self.stat(path) is not None

    def read_lines(self, path: str) -> List[str]:
        text = self.read_text(path)
        return text.splitlines() if text else []

    def id_maps(self) -> Tuple[dict, dict]:
        """Map uid -> username and gid -> group name from passwd/group."""
        users, groups = {}, {}
        for line in self.read_lines("/etc/passwd"):
            parts = line.split(":")
            if len(parts) >= 3 and parts[2].isdigit():
                users[int(parts[2])] = parts[0]
        for line in self.read_lines("/etc/group"):
            parts = line.split(":")
            if len(parts) >= 3 and parts[2].isdigit():
                groups[int(parts[2])] = parts[0]
        return users, groups


class LocalCollector(Collector):
    """Reads data from the machine the tool is running on."""

    name = "local"

    def read_text(self, path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except (FileNotFoundError, NotADirectoryError):
            return None
        except PermissionError:
            raise CollectorError(f"permission denied reading {path}")

    def stat(self, path):
        try:
            st = os.stat(path)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except PermissionError:
            raise CollectorError(f"permission denied on {path}")
        return stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid

    def list_dir(self, path):
        try:
            return sorted(os.listdir(path))
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            return []

    def run(self, argv):
        if not shutil.which(argv[0]) and not os.path.exists(argv[0]):
            return 127, ""
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=self.timeout, check=False)
            return proc.returncode, proc.stdout
        except subprocess.TimeoutExpired:
            return 124, ""

    def is_root(self):
        geteuid = getattr(os, "geteuid", None)  # does not exist on Windows
        return geteuid is not None and geteuid() == 0

    def processes(self):
        names = set()
        if not os.path.isdir("/proc"):
            return names
        for pid in os.listdir("/proc"):
            if pid.isdigit():
                try:
                    with open(f"/proc/{pid}/comm", encoding="utf-8") as handle:
                        names.add(handle.read().strip())
                except OSError:
                    continue  # process ended while we were reading
        return names

    def has_binary(self, name):
        if shutil.which(name):
            return True
        return any(os.path.exists(os.path.join(d, name))
                   for d in ("/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/local/sbin"))

    def find_special(self, dirs, kind):
        results, seen = [], 0
        for top in dirs:
            if not os.path.isdir(top) or os.path.islink(top):
                continue
            for root, subdirs, files in os.walk(top):
                # do not cross into other filesystems such as /proc
                subdirs[:] = [d for d in subdirs
                              if not os.path.ismount(os.path.join(root, d))]
                for fname in files:
                    seen += 1
                    if seen > MAX_WALK_FILES:
                        return results
                    path = os.path.join(root, fname)
                    try:
                        st = os.lstat(path)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    if _matches_kind(st.st_mode, kind):
                        results.append(path)
        return sorted(results)


class SSHCollector(Collector):
    """Reads data from an authorised remote host using the system ssh client.

    Uses BatchMode so it never prompts for passwords (key-based auth only) and
    every remote command is a fixed read-only command (cat, stat, find, ps).
    """

    name = "ssh"

    def __init__(self, host: str, user: Optional[str] = None, port: int = 22):
        if not shutil.which("ssh"):
            raise CollectorError("ssh client not installed")
        self.host, self.user, self.port = host, user, port
        self._root = None

    def _ssh(self, remote_cmd: str) -> Tuple[int, str]:
        target = f"{self.user}@{self.host}" if self.user else self.host
        argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                "-p", str(self.port), target, remote_cmd]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=self.timeout + 10, check=False)
        except subprocess.TimeoutExpired:
            return 124, ""
        if proc.returncode == 255:
            raise CollectorError(f"ssh connection to {self.host} failed: {proc.stderr.strip()}")
        return proc.returncode, proc.stdout

    def read_text(self, path):
        code, out = self._ssh(f"cat -- {shlex.quote(path)} 2>/dev/null || echo __SA_MISSING__")
        if out.strip() == "__SA_MISSING__":
            return None
        return out

    def stat(self, path):
        code, out = self._ssh(f"stat -c '%a %u %g' -- {shlex.quote(path)} 2>/dev/null")
        parts = out.split()
        if code != 0 or len(parts) != 3:
            return None
        return int(parts[0], 8), int(parts[1]), int(parts[2])

    def list_dir(self, path):
        code, out = self._ssh(f"ls -1A -- {shlex.quote(path)} 2>/dev/null")
        return sorted(out.split()) if code == 0 else []

    def run(self, argv):
        return self._ssh(shlex.join(argv))

    def is_root(self):
        if self._root is None:
            _, out = self._ssh("id -u")
            self._root = out.strip() == "0"
        return self._root

    def processes(self):
        _, out = self._ssh("ps -eo comm=")
        return {line.strip() for line in out.splitlines() if line.strip()}

    def has_binary(self, name):
        code, _ = self._ssh(f"command -v {shlex.quote(name)} >/dev/null 2>&1 || "
                            f"test -x /usr/sbin/{shlex.quote(name)} || test -x /sbin/{shlex.quote(name)}")
        return code == 0

    def find_special(self, dirs, kind):
        perm = {"suid": "-4000", "sgid": "-2000", "world_writable": "-0002"}[kind]
        quoted = " ".join(shlex.quote(d) for d in dirs)
        _, out = self._ssh(f"find {quoted} -xdev -type f -perm {perm} 2>/dev/null | head -n 2000")
        return sorted(line for line in out.splitlines() if line)


def _matches_kind(mode: int, kind: str) -> bool:
    if kind == "suid":
        return bool(mode & stat.S_ISUID)
    if kind == "sgid":
        return bool(mode & stat.S_ISGID)
    if kind == "world_writable":
        return bool(mode & stat.S_IWOTH)
    raise ValueError(kind)


class WindowsCollector(Collector):
    """Reads the security configuration of the local Windows 10/11 computer.

    Read-only sources only:
      * the registry, opened with KEY_READ through Python's winreg module
      * 'net accounts' for the local password and lockout policy
      * PowerShell Get-* cmdlets whose output is converted to JSON
      * 'auditpol /get' for the audit policy (needs Administrator)
    Results of slow commands are cached, so each one runs only once per audit.
    """

    name = "windows"
    platform = "windows"
    timeout = 30

    def __init__(self):
        self._cache = {}

    # ---------- generic helpers ----------
    def cached(self, key, loader):
        if key not in self._cache:
            self._cache[key] = loader()
        return self._cache[key]

    def run(self, argv):
        if not shutil.which(argv[0]):
            return 127, ""
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            return 124, ""
        return proc.returncode, _decode(proc.stdout)

    def powershell(self, script: str) -> Tuple[int, str]:
        """Run a read-only PowerShell script and return (exit code, output)."""
        exe = shutil.which("powershell.exe") or shutil.which("powershell") or shutil.which("pwsh")
        if not exe:
            return 127, ""
        prefix = "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; "
        return self.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                         "-Command", prefix + script])

    def ps_json(self, script: str, key: Optional[str] = None):
        """Run PowerShell, convert the result to JSON and parse it (None if no data)."""
        def load():
            code, out = self.powershell(f"{script} | ConvertTo-Json -Depth 4 -Compress")
            out = out.strip()
            if code != 0 or not out:
                return None
            try:
                return json.loads(out)
            except ValueError:
                return None
        return self.cached(key or script, load)

    def reg(self, path: str, name: str):
        """Read one registry value, e.g. reg(r'HKLM\\SOFTWARE\\...', 'EnableLUA'). None if missing."""
        import winreg  # only exists on Windows
        hive_name, _, sub = path.partition("\\")
        hive = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[hive_name]
        try:
            with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                value, _type = winreg.QueryValueEx(key, name)
                return value
        except FileNotFoundError:
            return None
        except PermissionError:
            raise CollectorError(f"permission denied reading {path}\\{name}")

    def reg_key_exists(self, path: str) -> bool:
        import winreg
        hive_name, _, sub = path.partition("\\")
        hive = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[hive_name]
        try:
            with winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
                return True
        except FileNotFoundError:
            return False
        except PermissionError:
            return True

    # ---------- Collector interface ----------
    def read_text(self, path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except (FileNotFoundError, NotADirectoryError):
            return None
        except PermissionError:
            raise CollectorError(f"permission denied reading {path}")

    def stat(self, path):
        try:
            st = os.stat(path)
        except (FileNotFoundError, NotADirectoryError):
            return None
        return stat.S_IMODE(st.st_mode), 0, 0

    def list_dir(self, path):
        try:
            return sorted(os.listdir(path))
        except OSError:
            return []

    def is_root(self):
        """True when running as Administrator (elevated)."""
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False

    def processes(self):
        code, out = self.run(["tasklist", "/fo", "csv", "/nh"])
        names = set()
        for line in out.splitlines():
            if line.startswith('"'):
                names.add(line.split('","')[0].strip('"').lower())
        return names

    def has_binary(self, name):
        return shutil.which(name) is not None

    def find_special(self, dirs, kind):
        return []  # SUID / world-writable concepts do not exist on Windows


def _decode(data: bytes) -> str:
    """Decode command output from Windows (UTF-8 first, then the console code page)."""
    for enc in ("utf-8", "mbcs", "cp437"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("latin-1", errors="replace")


def local_collector():
    """The right collector for the computer SysAudit is running on."""
    if sys.platform.startswith("win"):
        return WindowsCollector()
    return LocalCollector()


def local_platform() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform.startswith("linux"):
        return "linux"
    return "unsupported"
