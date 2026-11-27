"""SysAudit GUI - a local, browser-based dashboard for the same audit engine.

Start it with:  sudo python3 -m sysaudit --gui

Security design of the GUI itself:
  * The web server binds to 127.0.0.1 only, so it is never reachable from the network.
  * A random secret token (printed in the terminal link) is required on every
    request, so other local users or malicious web pages cannot drive it.
  * The Host header must be 127.0.0.1/localhost (blocks DNS-rebinding attacks).
  * Every guardrail of the CLI (scope, typed authorisation phrase, Linux check,
    kill switch, private output) is enforced HERE on the server, not only in the
    browser, so it cannot be bypassed by editing the page.
"""

import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__
from . import checks  # noqa: F401  (registers all checks)
from .collector import CollectorError, SSHCollector, local_collector, local_platform
from .history import latest_report, load_history
from .knowledge import info as check_info
from .models import PHASES, REGISTRY, SEVERITY_ORDER, select_checks
from .report import output_folder_help, save_reports
from .runner import compare_baseline, run_checks
from .safety import (CONFIRM_PHRASE, DISCLAIMER, KillSwitch, ScopeError, enforce_scope,
                     is_public_ip, parse_scope_text)

WEB_DIR = Path(__file__).parent / "web"
MAX_BODY = 64 * 1024
TARGET_RE = re.compile(r"[A-Za-z0-9.:_-]{1,253}")
REPORT_FILES = {"report.html": "text/html; charset=utf-8",
                "report.json": "application/json; charset=utf-8",
                "report.txt": "text/plain; charset=utf-8",
                "remediation.md": "text/plain; charset=utf-8",
                "remediation.sh": "text/plain; charset=utf-8",
                "remediation.ps1": "text/plain; charset=utf-8"}
DEMO_PACE = 0.25  # seconds between checks in "slow" mode, so demos and the STOP button are visible


class RequestError(Exception):
    """A user error that is shown in the GUI (status code + message)."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


class AuditSession:
    """State of the single audit that may run at a time (shared between threads)."""

    def __init__(self, output_dir: str):
        self.output_dir = os.path.abspath(output_dir)
        self.lock = threading.Lock()
        self.thread = None
        self._reset()

    def _reset(self):
        self.state, self.target, self.mode = "idle", None, None
        self.total, self.findings, self.result = 0, [], None
        self.saved, self.error, self.kill, self.started = [], None, None, None

    @property
    def running(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    # ---------- validation shared by dry run and real audit ----------
    def _validate(self, params: dict):
        target = str(params.get("target") or "localhost").strip()
        if not TARGET_RE.fullmatch(target):
            raise RequestError(400, "Target may only contain letters, digits and . : _ -")
        scope = parse_scope_text(str(params.get("scope") or "")) or None
        try:
            mode = enforce_scope(target, scope)
        except ScopeError as exc:
            raise RequestError(403, f"Scope refused: {exc}")
        # This computer's own check set for a local audit; Linux checks over SSH.
        platform = local_platform() if mode == "local" else "linux"
        if platform == "unsupported":
            raise RequestError(400, f"SysAudit audits Linux and Windows, but this computer is "
                                    f"'{sys.platform}'. Audit an in-scope Linux host over SSH instead.")
        known = {m.category for m in REGISTRY.values() if m.platform == platform}
        cats = [c for c in params.get("categories") or [] if c in known] or None
        min_sev = params.get("min_severity") if params.get("min_severity") in SEVERITY_ORDER else "INFO"
        rank = SEVERITY_ORDER.index(min_sev)
        selected = [m for m in select_checks(cats, platform=platform)
                    if SEVERITY_ORDER.index(m.severity) <= rank]
        if not selected:
            raise RequestError(400, "No checks match your selection.")
        return target, mode, selected

    def dry_run(self, params: dict) -> dict:
        target, mode, selected = self._validate(params)
        return {"target": target, "mode": mode, "platform": selected[0].platform,
                "checks": [{"id": m.check_id, "title": m.title, "category": m.category,
                            "reads": list(m.reads) or ["process list / helper commands"]}
                           for m in selected]}

    def start(self, params: dict) -> dict:
        if self.running:
            raise RequestError(409, "An audit is already running. Stop it first.")
        target, mode, selected = self._validate(params)
        # Server-side authorisation check: the typed phrase must match exactly.
        if str(params.get("confirm") or "").strip().upper() != CONFIRM_PHRASE:
            raise RequestError(403, f'Authorisation not confirmed. Type "{CONFIRM_PHRASE}".')
        stop_file = os.path.join(self.output_dir, "STOP")
        if params.get("save", True) and os.path.isdir(self.output_dir) and \
                not os.access(self.output_dir, os.W_OK | os.X_OK):
            raise RequestError(403, output_folder_help(self.output_dir))
        if os.path.exists(stop_file):
            raise RequestError(409, f"Kill switch file {stop_file} exists. Delete it first.")
        max_runtime = _float_or_none(params.get("max_runtime"))
        if max_runtime is not None and not 1 <= max_runtime <= 3600:
            raise RequestError(400, "Max runtime must be between 1 and 3600 seconds.")
        compare = params.get("compare") or ""
        if compare == "__last__":
            baseline = latest_report(self.output_dir, target)  # None = first audit of this target
        else:
            baseline = self._baseline_path(compare) if compare else None
        formats = [f for f in params.get("formats") or ["txt", "json", "html", "fix"]
                   if f in ("txt", "json", "html", "fix")]
        try:
            collector = (local_collector() if mode == "local" else
                         SSHCollector(target, params.get("ssh_user") or None,
                                      int(params.get("ssh_port") or 22)))
        except (CollectorError, ValueError) as exc:
            raise RequestError(400, str(exc))

        with self.lock:
            self._reset()
            self.state, self.target, self.mode = "running", target, mode
            self.total, self.started = len(selected), time.time()
            self.kill = KillSwitch(stop_file)
        pace = DEMO_PACE if params.get("slow") else 0
        self.thread = threading.Thread(
            target=self._worker, daemon=True,
            args=(collector, selected, max_runtime, baseline,
                  bool(params.get("save", True)), formats, pace))
        self.thread.start()
        warning = ("Target is a PUBLIC IP - make sure your written authorisation covers it."
                   if mode == "remote" and is_public_ip(target) else None)
        return {"started": True, "total": len(selected), "warning": warning}

    def _worker(self, collector, selected, max_runtime, baseline, save, formats, pace):
        def progress(_index, _total, finding):
            with self.lock:
                self.findings.append(finding)
            if pace:
                time.sleep(pace)
        try:
            result = run_checks(collector, selected, self.kill, self.target, self.mode,
                                progress, max_runtime)
            if baseline:
                compare_baseline(result, baseline)
            saved = []
            if save:
                saved = [os.path.relpath(p, self.output_dir)
                         for p in save_reports(result, self.output_dir, formats)]
            data = result.to_dict()
            data["is_root"] = collector.is_root()
            with self.lock:
                self.result, self.saved = data, saved
                self.state = "aborted" if result.aborted else "done"
        except (CollectorError, OSError, ValueError) as exc:
            with self.lock:
                self.state, self.error = "error", str(exc)
        except Exception as exc:  # never let the worker die silently
            with self.lock:
                self.state, self.error = "error", f"{type(exc).__name__}: {exc}"

    def stop(self, reason: str = "STOP button in GUI") -> dict:
        with self.lock:
            if self.kill and self.state == "running":
                self.kill.trigger(reason)
                return {"stopping": True}
        return {"stopping": False}

    def status(self, since: int) -> dict:
        with self.lock:
            return {"state": self.state, "target": self.target, "mode": self.mode,
                    "total": self.total, "done": len(self.findings),
                    "elapsed": round(time.time() - self.started, 1) if self.started else 0,
                    "findings": [f.to_dict() for f in self.findings[max(since, 0):]],
                    "result": self.result if self.state in ("done", "aborted") else None,
                    "saved": self.saved, "error": self.error,
                    "abort_reason": self.kill.reason if self.kill else None}

    # ---------- saved reports ----------
    def previous_reports(self) -> list:
        """Saved audits, newest first (without server file paths)."""
        items = load_history(self.output_dir)
        files = set(REPORT_FILES)
        out = []
        for item in reversed(items[-200:]):
            folder = os.path.join(self.output_dir, item["name"])
            entry = {k: v for k, v in item.items() if k != "path"}
            try:
                entry["files"] = sorted(f for f in os.listdir(folder) if f in files)
            except OSError:  # folder not readable (e.g. created by an Administrator shell)
                entry["files"] = []
            out.append(entry)
        return out

    def _baseline_path(self, name: str) -> str:
        path = self.resolve_report(f"{name}/report.json")
        if path is None:
            raise RequestError(400, "Baseline report not found.")
        return path

    def resolve_report(self, rel: str):
        """Return the absolute path of a saved report, or None if the path is not allowed.

        Only report.html/json/txt one folder below the output directory can be
        served - this blocks path traversal such as ../../etc/shadow.
        """
        base = Path(self.output_dir).resolve()
        try:
            path = (base / rel).resolve()
        except (OSError, ValueError):
            return None
        if path.name not in REPORT_FILES or path.parent.parent != base or not path.is_file():
            return None
        return str(path)


def _float_or_none(value):
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        raise RequestError(400, "Max runtime must be a number.")


def info_payload(session: AuditSession) -> dict:
    plat = local_platform()
    is_admin = local_collector().is_root() if plat != "unsupported" else False
    cats = {"linux": {}, "windows": {}}
    for meta in REGISTRY.values():
        group = cats[meta.platform]
        group[meta.category] = group.get(meta.category, 0) + 1
    return {
        "version": __version__, "hostname": socket.gethostname(), "platform": sys.platform,
        "local_platform": plat, "is_linux": plat == "linux", "is_root": is_admin,
        "disclaimer": DISCLAIMER.strip("\n"), "phrase": CONFIRM_PHRASE,
        "output_dir": session.output_dir, "phases": PHASES, "severities": SEVERITY_ORDER,
        "categories": {k: dict(sorted(v.items())) for k, v in cats.items()},
        "checks": [{"id": m.check_id, "title": m.title, "category": m.category,
                    "severity": m.severity, "phase": m.phase, "reference": m.reference,
                    "remediation": m.remediation, "needs_root": m.needs_root,
                    "platform": m.platform,
                    "domain": check_info(m.check_id)["domain"],
                    "nist": check_info(m.check_id)["nist"],
                    "impact": check_info(m.check_id)["impact"]}
                   for m in sorted(REGISTRY.values(), key=lambda m: m.check_id)],
        "reports": session.previous_reports(),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "SysAudit-GUI"

    def log_message(self, fmt, *args):  # keep the terminal clean
        return

    # ---------- helpers ----------
    def _headers(self, status, ctype, length, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()

    def _json(self, status, data):
        body = json.dumps(data).encode("utf-8")
        self._headers(status, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "") in self.server.allowed_hosts

    def _token_ok(self, query) -> bool:
        token = self.headers.get("X-SysAudit-Token") or (query.get("t") or [""])[0]
        return secrets.compare_digest(token.encode(), self.server.token.encode())

    def _guard(self, query) -> bool:
        if not self._host_ok():
            self._json(421, {"error": "Bad Host header"})
            return False
        if not self._token_ok(query):
            self._json(403, {"error": "Missing or wrong token. Use the link printed in the terminal."})
            return False
        return True

    # ---------- routes ----------
    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if not self._guard(query):
            return
        session = self.server.session
        if url.path == "/":
            body = (WEB_DIR / "index.html").read_bytes()
            csp = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                   "img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                   "form-action 'none'")
            self._headers(200, "text/html; charset=utf-8", len(body), {"Content-Security-Policy": csp})
            self.wfile.write(body)
        elif url.path == "/api/info":
            self._json(200, info_payload(session))
        elif url.path == "/api/history":
            self._json(200, {"reports": session.previous_reports()})
        elif url.path == "/api/status":
            since = int((query.get("since") or ["0"])[0] or 0)
            self._json(200, session.status(since))
        elif url.path == "/api/report":
            path = session.resolve_report((query.get("path") or [""])[0])
            if path is None:
                self._json(404, {"error": "Report not found"})
                return
            body = Path(path).read_bytes()
            extra = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"}
            if (query.get("download") or ["0"])[0] == "1":
                extra["Content-Disposition"] = f'attachment; filename="{Path(path).parent.name}_{Path(path).name}"'
            self._headers(200, REPORT_FILES[Path(path).name], len(body), extra)
            self.wfile.write(body)
        else:
            self._json(404, {"error": "Not found"})

    def do_POST(self):
        url = urlparse(self.path)
        if not self._guard(parse_qs(url.query)):
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            self._json(413, {"error": "Request too large"})
            return
        try:
            params = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(params, dict):
                raise ValueError
        except ValueError:
            self._json(400, {"error": "Invalid JSON"})
            return
        session = self.server.session
        try:
            if url.path == "/api/dryrun":
                self._json(200, session.dry_run(params))
            elif url.path == "/api/start":
                self._json(200, session.start(params))
            elif url.path == "/api/stop":
                self._json(200, session.stop())
            elif url.path == "/api/quit":
                session.stop("GUI closed")
                self._json(200, {"bye": True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
            else:
                self._json(404, {"error": "Not found"})
        except RequestError as exc:
            self._json(exc.status, {"error": exc.message})


class GUIServer(ThreadingHTTPServer):
    daemon_threads = True


def create_server(port: int = 0, output_dir: str = "output") -> GUIServer:
    server = GUIServer(("127.0.0.1", port), Handler)
    real_port = server.server_address[1]
    server.token = secrets.token_urlsafe(24)
    server.session = AuditSession(output_dir)
    server.allowed_hosts = {f"127.0.0.1:{real_port}", f"localhost:{real_port}"}
    server.url = f"http://127.0.0.1:{real_port}/?t={server.token}"
    return server


def serve(port: int = 0, output_dir: str = "output", open_browser: bool = True) -> int:
    print(DISCLAIMER)
    try:
        server = create_server(port, output_dir)
    except OSError as exc:
        print(f"[ERROR] Could not start the GUI on port {port}: {exc}")
        return 2
    print(" SysAudit GUI is running (local only, 127.0.0.1).")
    print(f" Open this link in your browser:\n\n   {server.url}\n")
    print(" The link contains a secret token - do not share it.")
    print(" Press Ctrl+C here to stop the GUI (a running audit is stopped safely).\n")
    if open_browser:
        threading.Thread(target=_open_browser, args=(server.url,), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Kill switch: Ctrl+C received, stopping...")
        server.session.stop("Ctrl+C in terminal")
    finally:
        thread = server.session.thread
        if thread is not None:
            thread.join(timeout=10)  # let the partial report be saved
        server.server_close()
    print("[+] SysAudit GUI stopped.")
    return 0


def _open_browser(url: str):
    try:
        webbrowser.open(url)
    except Exception:  # no browser available (e.g. running as root over SSH)
        pass
