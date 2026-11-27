"""Command-line interface for SysAudit."""

import argparse
import os
import sys

from . import __version__
from . import checks  # noqa: F401  (registers all checks)
from .collector import SSHCollector, CollectorError, local_collector, local_platform
from .models import REGISTRY, PHASES, PLATFORMS, SEVERITY_ORDER, select_checks
from .report import Painter, progress_printer, print_summary, save_reports
from .history import latest_report, print_history
from .runner import run_checks, compare_baseline
from .safety import (KillSwitch, ScopeError, enforce_scope, load_scope,
                     show_disclaimer, is_public_ip)

BANNER = r"""
   ____            _             _ _ _
  / ___| _   _ ___/ \  _   _  __| (_) |_
  \___ \| | | / __/ _ \| | | |/ _` | | __|   Linux & Windows Security
   ___) | |_| \__ \/ ___ \ |_| | (_| | | |_    Configuration Auditor
  |____/ \__, |___/_/  \_\__,_|\__,_|_|\__|   v{ver}  by GB Squad
         |___/                                read-only | safe by default
"""

EXAMPLES = """examples:
  sudo python3 -m sysaudit --gui                 open the interactive dashboard
  sudo python3 -m sysaudit                       audit this machine (full coverage)
  python3 -m sysaudit --list-checks              show every check and its phase
  python3 -m sysaudit --dry-run                  show what would be read, run nothing
  sudo python3 -m sysaudit -c ssh,accounts       only SSH and account checks
  sudo python3 -m sysaudit --compare last        compare with the previous audit (drift)
  python3 -m sysaudit --history                  list saved audits with score/risk trend
  python3 -m sysaudit -t 10.0.0.5 --scope scope.txt --ssh-user auditor
                                                 audit an authorised lab host over SSH
  touch output/STOP                              kill switch from another terminal

exit codes: 0 no failures, 1 failures found, 2 error, 3 scope/authorisation refused,
            130 aborted by kill switch"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sysaudit",
        description="SysAudit - read-only Linux and Windows security configuration auditor "
                    "based on CIS Benchmark controls (Category 5: Auditing).",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    tgt = p.add_argument_group("target & scope")
    tgt.add_argument("-t", "--target", default="localhost",
                     help="host to audit (default: localhost - safe default)")
    tgt.add_argument("--scope", metavar="FILE",
                     help="authorised scope file (hosts / IPs / CIDRs, '!' to exclude). "
                          "Required for any non-local target")
    tgt.add_argument("--ssh-user", help="SSH user for remote audits (key-based auth only)")
    tgt.add_argument("--ssh-port", type=int, default=22, help="SSH port (default 22)")

    sel = p.add_argument_group("check selection")
    sel.add_argument("-c", "--categories", help="comma list, e.g. ssh,accounts,kernel")
    sel.add_argument("--skip", help="comma list of categories or check IDs to skip")
    sel.add_argument("--only", help="comma list of check IDs, e.g. SSH-01,FS-02")
    sel.add_argument("--min-severity", choices=SEVERITY_ORDER, default="INFO",
                     help="hide checks below this severity")
    sel.add_argument("--list-checks", action="store_true", help="list all checks and exit")
    sel.add_argument("--dry-run", action="store_true",
                     help="show the checks and files that would be read, then exit")

    out = p.add_argument_group("output")
    out.add_argument("-o", "--output-dir", default="output",
                     help="local folder for reports (default: ./output)")
    out.add_argument("-f", "--format", default="txt,json,html,fix",
                     help="report formats: txt,json,html,fix (fix = remediation guide + "
                          "review-first script). Default: all")
    out.add_argument("--no-save", action="store_true", help="print only, write no files")
    out.add_argument("--compare", metavar="JSON|last",
                     help="compare with an earlier report.json, or 'last' for the latest "
                          "earlier audit of the same target (drift detection)")
    out.add_argument("--history", action="store_true",
                     help="show saved audits (score, risk, trend) and exit; filter with -t")
    out.add_argument("-v", "--verbose", action="store_true", help="show details for every check")
    out.add_argument("--no-color", action="store_true", help="disable coloured output")

    saf = p.add_argument_group("safety")
    saf.add_argument("-y", "--yes", action="store_true",
                     help="confirm authorisation non-interactively (localhost only)")
    saf.add_argument("--max-runtime", type=float, metavar="SEC",
                     help="abort automatically after this many seconds")
    saf.add_argument("--timeout", type=int, default=10,
                     help="timeout in seconds for each helper command (default 10)")
    saf.add_argument("--stop-file", default=None,
                     help="kill switch file; if it appears the audit stops "
                          "(default: <output-dir>/STOP)")
    gui = p.add_argument_group("graphical interface")
    gui.add_argument("--gui", action="store_true",
                     help="open the interactive dashboard in your browser (local only)")
    gui.add_argument("--gui-port", type=int, default=0,
                     help="port for the dashboard (default: random free port)")
    gui.add_argument("--no-browser", action="store_true",
                     help="do not open the browser automatically, just print the link")
    p.add_argument("--version", action="version", version=f"SysAudit {__version__}")
    return p


def _explicit_target(argv) -> bool:
    argv = sys.argv[1:] if argv is None else argv
    return any(a in ("-t", "--target") or a.startswith("--target=") for a in argv)


def _split(value):
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def list_checks():
    for plat, label in PLATFORMS.items():
        metas = select_checks(platform=plat)
        print(f"\n{label} checks ({len(metas)})")
        print(f"{'ID':<11}{'SEVERITY':<10}{'CATEGORY':<14}{'PHASE':<44}TITLE")
        for meta in metas:
            admin = (" (admin)" if plat == "windows" else " (root)") if meta.needs_root else ""
            print(f"{meta.check_id:<11}{meta.severity:<10}{meta.category:<14}"
                  f"{PHASES[meta.phase]:<44}{meta.title}{admin}")
    print(f"\n{len(REGISTRY)} checks available. SysAudit picks the Linux or Windows set "
          "automatically from the target.")


def dry_run(selected, target, mode):
    print(f"[DRY RUN] Target: {target} ({mode}). Nothing will be read or executed.\n")
    for meta in selected:
        reads = ", ".join(meta.reads) if meta.reads else "process list / helper commands"
        print(f"  {meta.check_id:<7} {meta.title}\n          reads: {reads}")
    print(f"\n[DRY RUN] {len(selected)} checks would run. All are read-only.")


def _windows_console():
    """Make colours and non-English names print safely in the Windows console."""
    if os.name == "nt":
        os.system("")  # turns on ANSI colour support in the Windows console
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.reconfigure(errors="replace")
            except (AttributeError, ValueError):
                pass


def main(argv=None) -> int:
    _windows_console()
    args = build_parser().parse_args(argv)
    paint = Painter(not args.no_color)
    print(BANNER.format(ver=__version__))

    if args.list_checks:
        list_checks()
        return 0
    if args.history:
        return print_history(args.output_dir, None if args.target == "localhost" and
                             not _explicit_target(argv) else args.target)
    if args.gui:
        from .gui import serve
        return serve(args.gui_port, args.output_dir, not args.no_browser)

    # 1. Authorisation scope (before anything touches the target)
    try:
        scope = load_scope(args.scope) if args.scope else None
        mode = enforce_scope(args.target, scope)
    except (ScopeError, OSError) as exc:
        print(paint(f"[SCOPE] Refused: {exc}", "FAIL"))
        return 3
    if mode == "remote" and is_public_ip(args.target):
        print(paint("[!] Target is a PUBLIC IP address. Make sure your written "
                    "authorisation covers it.", "WARN"))

    # Which check set? This computer's own OS for a local audit, Linux over SSH.
    platform = local_platform() if mode == "local" else "linux"
    if platform == "unsupported":
        print(paint(f"[!] SysAudit audits Linux and Windows. This computer is '{sys.platform}'.\n"
                    "    Audit an authorised Linux host instead with:\n"
                    "    --target <ip> --scope scope.txt --ssh-user <user>", "WARN"))
        return 2
    min_rank = SEVERITY_ORDER.index(args.min_severity)
    selected = [m for m in select_checks(_split(args.categories), _split(args.skip),
                                         _split(args.only), platform=platform)
                if SEVERITY_ORDER.index(m.severity) <= min_rank]
    if not selected:
        print("No checks match your selection. Use --list-checks.")
        return 2
    if args.dry_run:
        print(f"[*] {PLATFORMS[platform]} check set selected.")
        dry_run(selected, args.target, mode)
        return 0

    # 2. Legal disclaimer + explicit confirmation
    if not show_disclaimer(args.target, args.yes, mode == "local"):
        print(paint("[!] Authorisation not confirmed. Nothing was audited.", "FAIL"))
        return 3

    # 3. Kill switch
    stop_file = args.stop_file or f"{args.output_dir}/STOP"
    if os.path.exists(stop_file):
        print(paint(f"[!] Kill switch file '{stop_file}' already exists. "
                    "Delete it to start a new audit.", "FAIL"))
        return 130
    kill = KillSwitch(stop_file)
    kill.install()

    try:
        collector = (local_collector() if mode == "local"
                     else SSHCollector(args.target, args.ssh_user, args.ssh_port))
        collector.timeout = max(args.timeout, collector.timeout)
        if not collector.is_root():
            who = ("Not running as Administrator (right-click PowerShell > Run as administrator)"
                   if collector.platform == "windows" else "Not running as root")
            print(paint(f"[i] {who}: checks that need it will be SKIPPED.", "WARN"))
        print(f"[*] Auditing a {PLATFORMS[collector.platform]} system.")
        print(f"[*] Running {len(selected)} checks against {args.target} "
              f"(Ctrl+C or create '{stop_file}' to abort)\n")
        result = run_checks(collector, selected, kill, args.target, mode,
                            progress_printer(paint, args.verbose), args.max_runtime)
    except CollectorError as exc:
        print(paint(f"[ERROR] {exc}", "FAIL"))
        return 2

    if args.compare:
        baseline = (latest_report(args.output_dir, args.target)
                    if args.compare.lower() == "last" else args.compare)
        if baseline is None:
            print(paint(f"[i] No earlier complete audit of {args.target} found - nothing to compare.", "WARN"))
        else:
            try:
                compare_baseline(result, baseline)
            except (OSError, ValueError) as exc:
                print(paint(f"[!] Could not load baseline: {exc}", "WARN"))
    print_summary(result, paint)

    if not args.no_save:
        formats = [f.lower() for f in _split(args.format) or []]
        try:
            for path in save_reports(result, args.output_dir, formats):
                print(f"[+] Saved {path}")
        except OSError as exc:
            print(paint(f"[ERROR] Reports were not saved. {exc}", "FAIL"))
            return 2
    if result.aborted:
        return 130
    return 1 if result.counts()["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
