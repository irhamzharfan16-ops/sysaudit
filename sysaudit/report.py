"""Console output and saved report files.

Each audit is saved in its own folder under output/:
    report.html      professional audit report (open in a browser, print to PDF)
    report.json      machine-readable results (used for comparison and history)
    report.txt       plain-text report
    remediation.md   step-by-step remediation guide, highest risk first
    remediation.sh   review-first fix script for Linux  (every command is commented out)
    remediation.ps1  review-first fix script for Windows (every command is commented out)

Reports are written ONLY to the local output directory with owner-only
permissions (0700 folder, 0600 files) and are clearly labelled CONFIDENTIAL.
Nothing is ever sent over the network.
"""

import json
import os
import re
import sys
import time
from typing import List, Optional

from . import __version__
from .history import load_history
from .html_report import to_html
from .models import PHASES, PASS, FAIL, WARN, SKIP, ERROR
from .remediation import to_markdown, to_powershell, to_script

COLORS = {PASS: "\033[32m", FAIL: "\033[31m", WARN: "\033[33m", SKIP: "\033[90m",
          ERROR: "\033[35m", "CRITICAL": "\033[41;97m", "HIGH": "\033[91m",
          "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[37m", "BOLD": "\033[1m",
          "Critical": "\033[41;97m", "High": "\033[91m", "Medium": "\033[33m",
          "Low": "\033[36m", "None": "\033[32m"}
RESET = "\033[0m"
LABEL = "CONFIDENTIAL - SysAudit security audit output - handle per Rules of Engagement"
ALL_FORMATS = ("txt", "json", "html", "fix")


class Painter:
    def __init__(self, enabled: bool):
        self.enabled = enabled and sys.stdout.isatty() and "NO_COLOR" not in os.environ

    def __call__(self, text: str, key: str) -> str:
        return f"{COLORS[key]}{text}{RESET}" if self.enabled else text


def progress_printer(paint: Painter, verbose: bool):
    def _print(index, total, f):
        if f.status == SKIP and not verbose:
            return
        status = paint(f"[{f.status:^5}]", f.status)
        sev = paint(f"{f.severity:<8}", f.severity)
        print(f" {status} {sev} {f.check_id:<10} {f.title}")
        if verbose or f.status in (FAIL, WARN, ERROR):
            print(f"{'':28}Evidence: {f.detail}")
        if verbose and f.status in (FAIL, WARN):
            print(f"{'':28}Impact  : {f.impact}")
    return _print


def _bar(value: Optional[float], width: int = 20) -> str:
    if value is None:
        return " " * width
    filled = int(round(width * value / 100))
    return "#" * filled + "." * (width - filled)


def print_summary(result, paint: Painter):
    c, s = result.counts(), result.summary()
    print("\n" + "=" * 78)
    print(paint(" AUDIT SUMMARY", "BOLD"))
    print("=" * 78)
    print(f" Target      : {result.target} ({result.mode})")
    print(f" Duration    : {result.duration:.2f}s")
    grade = result.grade()
    grade_key = PASS if grade in ("A", "B") else WARN if grade == "C" else FAIL
    print(f" Compliance  : {paint(result.score_text(), grade_key)}")
    print(f" Risk        : {paint(f'{result.risk_score()}/100 ({result.risk_level()})', result.risk_level())}")
    rate = "N/A" if s["pass_rate"] is None else f"{s['pass_rate']}%"
    print(f" Checks      : {s['total']} run, {s['assessed']} assessed, pass rate {rate}")
    print(f" Results     : {c[PASS]} pass, {c[FAIL]} fail, {c[WARN]} warn, "
          f"{c[SKIP]} skipped, {c[ERROR]} error")
    if result.aborted:
        print(paint(f" ABORTED     : {result.aborted} (partial results)", FAIL))

    print("\n Compliance by category:")
    for name, g in result.category_summary().items():
        comp = "  n/a" if g["compliance"] is None else f"{g['compliance']:5.1f}%"
        print(f"   {name:<11} [{_bar(g['compliance'])}] {comp}   "
              f"{g[PASS]} pass, {g[FAIL]} fail, {g[WARN]} warn, {g[SKIP]} skip")

    fixes = result.priority_fixes()
    if fixes:
        print("\n Top priority fixes (highest risk first):")
        for i, f in enumerate(fixes, 1):
            print(f"  {i}. [{paint(f.severity, f.severity)}] {f.check_id} {f.title}"
                  f"  (risk {f.risk_points:g}, {f.risk_level})")
            print(f"     Fix: {f.remediation}")
    if result.drift:
        d = result.drift
        change = "" if d["score_change"] is None else f", score change {d['score_change']:+g}"
        print(f"\n Changes since {d['baseline_date']} (score {d['baseline_score']}{change}):")
        for item in d["new_issues"]:
            print("   " + paint("+ NEW   ", FAIL) + item)
        for item in d["fixed"]:
            print("   " + paint("- FIXED ", PASS) + item)
        print(f"   {d['unchanged_issues']} issue(s) unchanged")
    print("=" * 78)


def _safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", text)


# On Windows, recent Python versions turn mode 0o700 into a special access list
# (owner + Administrators only). A folder created from an Administrator
# PowerShell is then owned by "Administrators" and a normal PowerShell gets
# "Access is denied". So owner-only modes are used on Linux only; on Windows the
# folder keeps the normal permissions of the user's own profile.
PRIVATE_DIR_MODE = 0o777 if os.name == "nt" else 0o700


class OutputFolderError(OSError):
    """The output folder cannot be created or written."""


def output_folder_help(base: str) -> str:
    folder = os.path.abspath(base)
    if os.name == "nt":
        return (f"Cannot write to the output folder {folder}. It was probably created from an "
                "Administrator PowerShell. Fix: run PowerShell as Administrator again, or delete "
                "that folder (as Administrator) so SysAudit can create a new one. You can also "
                "choose another folder with --output-dir.")
    return (f"Cannot write to the output folder {folder}. Check its permissions, run with sudo, "
            "or choose another folder with --output-dir.")


def make_output_dir(base: str, target: str) -> str:
    stamp = time.strftime("%Y%m%d_%H%M%S")
    try:
        os.makedirs(base, mode=PRIVATE_DIR_MODE, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(base, 0o700)
            except OSError:  # e.g. a Windows drive mounted in WSL without permission support
                pass
        path = os.path.join(base, f"sysaudit_{_safe_name(target)}_{stamp}")
        suffix = 1
        while os.path.exists(path):  # two audits in the same second
            suffix += 1
            path = os.path.join(base, f"sysaudit_{_safe_name(target)}_{stamp}_{suffix}")
        os.makedirs(path, mode=PRIVATE_DIR_MODE)
    except PermissionError as exc:
        raise OutputFolderError(output_folder_help(base)) from exc
    return path
    path = os.path.join(base, f"sysaudit_{_safe_name(target)}_{stamp}")
    suffix = 1
    while os.path.exists(path):  # two audits in the same second
        suffix += 1
        path = os.path.join(base, f"sysaudit_{_safe_name(target)}_{stamp}_{suffix}")
    os.makedirs(path, mode=0o700)
    return path


def _write(path: str, content: str):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


def to_text(result) -> str:
    s, c = result.summary(), result.counts()
    lines = [LABEL, "=" * 78, f"SysAudit {__version__} security audit report for {result.target}",
             f"Started: {result.started}   Mode: {result.mode}   Duration: {result.duration:.2f}s", "",
             "EXECUTIVE SUMMARY", "-" * 17,
             f"Compliance score : {result.score_text()}",
             f"Risk score       : {result.risk_score()}/100 ({result.risk_level()})",
             f"Checks           : {s['total']} run, {s['assessed']} assessed, "
             f"pass rate {s['pass_rate'] if s['pass_rate'] is not None else 'N/A'}%",
             f"Results          : {c[PASS]} pass, {c[FAIL]} fail, {c[WARN]} warn, "
             f"{c[SKIP]} skipped, {c[ERROR]} error"]
    if result.aborted:
        lines.append(f"*** ABORTED: {result.aborted} - partial results ***")
    lines += ["", "COMPLIANCE BY CIS DOMAIN", "-" * 24]
    for name, g in result.compliance_summary()["cis"].items():
        comp = "n/a" if g["compliance"] is None else f"{g['compliance']}%"
        lines.append(f"  {name:<42} {comp:>7}  ({g[PASS]} pass, {g[FAIL]} fail, {g[WARN]} warn)")
    if result.drift:
        d = result.drift
        lines += ["", f"CHANGES SINCE {d['baseline_date']}", "-" * 30]
        lines += [f"  NEW   {i}" for i in d["new_issues"]] + [f"  FIXED {i}" for i in d["fixed"]]
        lines.append(f"  {d['unchanged_issues']} issue(s) unchanged")
    lines += ["", "DETAILED FINDINGS (grouped by attack lifecycle phase)", "-" * 53]
    for phase_key, phase_name in PHASES.items():
        group = [f for f in result.findings if f.phase == phase_key]
        if not group:
            continue
        lines += ["", phase_name, "~" * len(phase_name)]
        for f in group:
            lines.append(f"[{f.status}] [{f.severity}] {f.check_id} {f.title}")
            lines.append(f"    Evidence      : {f.detail}")
            if f.status in (FAIL, WARN):
                lines.append(f"    Risk          : {f.risk_points:g} points ({f.risk_level})")
                lines.append(f"    Impact        : {f.impact}")
                lines.append(f"    Recommendation: {f.remediation}")
            lines.append(f"    Compliance    : {f.reference} | CIS: {f.domain} | NIST: {', '.join(f.nist)}")
    return "\n".join(lines) + "\n"


def save_reports(result, base_dir: str, formats: List[str]) -> List[str]:
    """Write the report files. Raises OutputFolderError with a clear message on permission problems."""
    out_dir = make_output_dir(base_dir, result.target)
    written = []

    def emit(name, content):
        path = os.path.join(out_dir, name)
        try:
            _write(path, content)
        except PermissionError as exc:
            raise OutputFolderError(output_folder_help(base_dir)) from exc
        written.append(path)

    if "json" in formats:
        emit("report.json", json.dumps(dict(result.to_dict(), label=LABEL, version=__version__), indent=2))
    if "txt" in formats:
        emit("report.txt", to_text(result))
    if "html" in formats:
        history = load_history(base_dir, result.target, include_aborted=False)
        emit("report.html", to_html(result, history, LABEL))
    if "fix" in formats:
        emit("remediation.md", to_markdown(result, LABEL))
        if getattr(result, "platform", "linux") == "windows":
            emit("remediation.ps1", to_powershell(result))
        else:
            emit("remediation.sh", to_script(result))
    return written
