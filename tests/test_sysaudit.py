"""Unit tests for SysAudit. Run with: python3 -m unittest discover -s tests -v"""

import json
import os
import tempfile
import time
import unittest

from sysaudit import checks  # noqa: F401
from sysaudit.checks.helpers import parse_sshd_config, check_file_perm
from sysaudit.checks.network import decode_address
from sysaudit.collector import Collector
from sysaudit.models import REGISTRY, Finding, PASS, FAIL, WARN, SKIP, select_checks
from sysaudit.runner import AuditResult, run_checks, compare_baseline
from sysaudit.safety import KillSwitch, ScopeError, enforce_scope, show_disclaimer


class FakeCollector(Collector):
    """In-memory target so tests never touch the real system."""

    def __init__(self, files=None, stats=None, root=True):
        self.files, self.stats, self.root = files or {}, stats or {}, root

    def read_text(self, path):
        return self.files.get(path)

    def stat(self, path):
        return self.stats.get(path)

    def list_dir(self, path):
        prefix = path.rstrip("/") + "/"
        return sorted({p[len(prefix):].split("/")[0] for p in self.files if p.startswith(prefix)})

    def run(self, argv):
        return 127, ""

    def is_root(self):
        return self.root

    def processes(self):
        return set()

    def has_binary(self, name):
        return False

    def find_special(self, dirs, kind):
        return []


PASSWD = "root:x:0:0:root:/root:/bin/bash\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
GROUP = "root:x:0:\nshadow:x:42:\n"


class SshParserTests(unittest.TestCase):
    def test_first_value_wins_and_case_insensitive(self):
        col = FakeCollector({"/etc/ssh/sshd_config":
                             "permitrootlogin no\nPermitRootLogin yes\n"})
        self.assertEqual(parse_sshd_config(col)["permitrootlogin"], "no")

    def test_include_is_read_in_place(self):
        col = FakeCollector({
            "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nX11Forwarding yes\n",
            "/etc/ssh/sshd_config.d/50-hard.conf": "X11Forwarding no\n"})
        self.assertEqual(parse_sshd_config(col)["x11forwarding"], "no")

    def test_match_block_is_not_global(self):
        col = FakeCollector({"/etc/ssh/sshd_config":
                             "Match User bob\n  PasswordAuthentication yes\n"})
        self.assertNotIn("passwordauthentication", parse_sshd_config(col))

    def test_root_login_check_uses_default(self):
        col = FakeCollector({"/etc/ssh/sshd_config": "# empty\n"},
                            {"/etc/ssh/sshd_config": (0o600, 0, 0)})
        status, detail = REGISTRY["SSH-01"].func(col)
        self.assertEqual(status, WARN)
        self.assertIn("default", detail)


class CheckTests(unittest.TestCase):
    def test_uid_zero_backdoor_detected(self):
        col = FakeCollector({"/etc/passwd": PASSWD + "toor:x:0:0::/root:/bin/bash\n"})
        status, detail = REGISTRY["ACC-01"].func(col)
        self.assertEqual(status, FAIL)
        self.assertIn("toor", detail)

    def test_empty_password_never_leaks_hash(self):
        col = FakeCollector({"/etc/shadow": "root:$6$secrethash:1::::::\nguest::1::::::\n"})
        status, detail = REGISTRY["ACC-02"].func(col)
        self.assertEqual(status, FAIL)
        self.assertNotIn("secrethash", detail)

    def test_file_permission_too_open(self):
        col = FakeCollector({"/etc/passwd": PASSWD, "/etc/group": GROUP},
                            {"/etc/shadow": (0o644, 0, 42)})
        status, _ = check_file_perm(col, "/etc/shadow", 0o640, allowed_groups=("root", "shadow"))
        self.assertEqual(status, FAIL)

    def test_file_permission_ok(self):
        col = FakeCollector({"/etc/passwd": PASSWD, "/etc/group": GROUP},
                            {"/etc/shadow": (0o640, 0, 42)})
        status, _ = check_file_perm(col, "/etc/shadow", 0o640, allowed_groups=("root", "shadow"))
        self.assertEqual(status, PASS)

    def test_sysctl_check(self):
        col = FakeCollector({"/proc/sys/kernel/randomize_va_space": "0\n"})
        self.assertEqual(REGISTRY["KRN-07"].func(col)[0], FAIL)


class NetworkTests(unittest.TestCase):
    def test_decode_ipv4(self):
        self.assertEqual(decode_address("0100007F:0016"), ("127.0.0.1", 22))

    def test_decode_ipv6_any(self):
        self.assertEqual(decode_address("00000000000000000000000000000000:0050"), ("::", 80))

    def test_telnet_exposed_fails(self):
        header = "  sl  local_address rem_address   st\n"
        line = "   0: 00000000:0017 00000000:0000 0A 0 0 0\n"
        col = FakeCollector({"/proc/net/tcp": header + line})
        self.assertEqual(REGISTRY["NET-02"].func(col)[0], FAIL)


class SafetyTests(unittest.TestCase):
    def test_localhost_always_allowed(self):
        self.assertEqual(enforce_scope("localhost", None), "local")

    def test_remote_without_scope_refused(self):
        with self.assertRaises(ScopeError):
            enforce_scope("10.0.0.5", None)

    def test_cidr_and_exclusion(self):
        scope = ["10.0.0.0/24", "!10.0.0.13"]
        self.assertEqual(enforce_scope("10.0.0.5", scope), "remote")
        with self.assertRaises(ScopeError):
            enforce_scope("10.0.0.13", scope)
        with self.assertRaises(ScopeError):
            enforce_scope("192.168.1.1", scope)

    def test_disclaimer_requires_exact_phrase(self):
        self.assertTrue(show_disclaimer("x", False, True, input_func=lambda _: "i am authorized"))
        self.assertFalse(show_disclaimer("x", False, True, input_func=lambda _: "yes"))

    def test_yes_flag_ignored_for_remote(self):
        self.assertFalse(show_disclaimer("10.0.0.5", True, False, input_func=lambda _: "y"))

    def test_kill_switch_stops_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            stop = os.path.join(tmp, "STOP")
            kill = KillSwitch(stop)
            calls = []

            def progress(i, total, finding):
                calls.append(i)
                if i == 3:
                    open(stop, "w").close()   # simulate the user pressing the kill switch
            result = run_checks(FakeCollector(), select_checks(), kill, "t", "local", progress)
            self.assertEqual(len(result.findings), 3)
            self.assertIn("stop file", result.aborted)


class RunnerTests(unittest.TestCase):
    def _finding(self, cid, sev, status):
        return Finding(cid, "t", "c", sev, "vuln", status, "", "", "")

    def test_score_weights(self):
        r = AuditResult("t", "local")
        r.findings = [self._finding("A", "HIGH", PASS), self._finding("B", "HIGH", FAIL),
                      self._finding("C", "LOW", SKIP)]
        self.assertEqual(r.score(), 50.0)

    def test_broken_check_does_not_crash(self):
        class Broken(FakeCollector):
            def read_lines(self, path):
                raise RuntimeError("boom")
        result = run_checks(Broken(), select_checks(only_ids=["ACC-01"]), KillSwitch(), "t", "local")
        self.assertEqual(result.findings[0].status, "ERROR")

    def test_drift_detection(self):
        r = AuditResult("t", "local")
        r.findings = [self._finding("A", "HIGH", FAIL), self._finding("B", "HIGH", PASS)]
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({"findings": [{"check_id": "A", "status": "PASS"},
                                    {"check_id": "B", "status": "FAIL"}]}, handle)
        drift = compare_baseline(r, handle.name)
        os.unlink(handle.name)
        self.assertEqual(len(drift["new_issues"]), 1)
        self.assertEqual(len(drift["fixed"]), 1)


class AdvancedFeatureTests(unittest.TestCase):
    """Risk scoring, detailed findings, compliance mapping, reports, history."""

    def _finding(self, cid, sev, status, exposure="remote", detail="evidence"):
        from sysaudit.runner import finding_risk
        pts, lvl = finding_risk(sev, status, exposure)
        return Finding(cid, "title", "ssh", sev, "vuln", status, detail, "fix it", "CIS x",
                       impact="impact", exposure=exposure, risk_points=pts, risk_level=lvl,
                       domain="Services", nist=["CM-7"])

    def test_every_check_has_knowledge(self):
        from sysaudit.knowledge import KNOWLEDGE
        self.assertEqual(set(REGISTRY), set(KNOWLEDGE))
        for cid, k in KNOWLEDGE.items():
            self.assertTrue(k["impact"] and k["nist"] and k["domain"], cid)

    def test_finding_risk_formula(self):
        from sysaudit.runner import finding_risk
        self.assertEqual(finding_risk("HIGH", FAIL, "remote"), (7.0, "High"))
        self.assertEqual(finding_risk("HIGH", WARN, "local"), (2.45, "Low"))
        self.assertEqual(finding_risk("CRITICAL", PASS, "remote"), (0.0, "None"))

    def test_critical_fail_forces_high_risk(self):
        r = AuditResult("t", "local")
        r.findings = [self._finding("A", "CRITICAL", FAIL, "post")]   # only 5 points
        self.assertEqual(r.risk_level(), "High")

    def test_summaries(self):
        r = AuditResult("t", "local")
        r.findings = [self._finding("A", "HIGH", FAIL), self._finding("B", "LOW", PASS),
                      self._finding("C", "LOW", SKIP)]
        self.assertEqual(r.summary()["pass_rate"], 50.0)
        self.assertEqual(r.severity_breakdown()["HIGH"]["FAIL"], 1)
        self.assertEqual(r.compliance_summary()["cis"]["Services"]["compliance"], 50.0)
        self.assertIn("CM", r.compliance_summary()["nist"])

    def test_reports_escape_html_and_script_is_safe(self):
        import subprocess
        from sysaudit.report import save_reports
        r = AuditResult("t", "local")
        r.findings = [self._finding("NET-04", "HIGH", FAIL, detail="<script>alert(1)</script>"),
                      self._finding("SSH-01", "HIGH", FAIL)]
        with tempfile.TemporaryDirectory() as tmp:
            paths = save_reports(r, tmp, ["json", "txt", "html", "fix"])
            names = sorted(os.path.basename(p) for p in paths)
            self.assertEqual(names, ["remediation.md", "remediation.sh", "report.html",
                                     "report.json", "report.txt"])
            folder = os.path.dirname(paths[0])
            page = open(os.path.join(folder, "report.html"), encoding="utf-8").read()
            self.assertNotIn("<script>alert", page)
            script = open(os.path.join(folder, "remediation.sh"), encoding="utf-8").read()
            active = [l for l in script.splitlines() if l.strip() and not l.startswith("#")]
            self.assertFalse(any("ufw" in l or "sshd_config" in l for l in active))  # fixes stay commented
            self.assertEqual(subprocess.run(["bash", "-n", os.path.join(folder, "remediation.sh")]).returncode, 0)
            self.assertEqual(os.stat(os.path.join(folder, "remediation.sh")).st_mode & 0o777, 0o600)

    def test_history_and_compare_last(self):
        from sysaudit.history import latest_report, load_history
        from sysaudit.report import save_reports
        with tempfile.TemporaryDirectory() as tmp:
            first = AuditResult("host1", "local"); first.findings = [self._finding("A", "HIGH", FAIL)]
            save_reports(first, tmp, ["json"])
            second = AuditResult("host1", "local"); second.findings = [self._finding("A", "HIGH", PASS)]
            second.started = "2099-01-01 00:00:00"
            drift = compare_baseline(second, latest_report(tmp, "host1"))
            self.assertEqual(len(drift["fixed"]), 1)
            self.assertGreater(drift["score_change"], 0)
            save_reports(second, tmp, ["json"])
            self.assertEqual(len(load_history(tmp, "host1")), 2)
            self.assertIsNone(latest_report(tmp, "other-host"))


NET_ACCOUNTS_WIN11 = """Force user logoff how long after time expires?:       Never
Minimum password age (days):                          0
Maximum password age (days):                          42
Minimum password length:                              0
Length of password history maintained:                None
Lockout threshold:                                    10
Lockout duration (minutes):                           10
Lockout observation window (minutes):                 10
Computer role:                                        WORKSTATION
The command completed successfully.
"""

AUDITPOL_CSV = """
Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting
PC,System,Credential Validation,{0CCE923F-69AE-11D9-BED3-505054503030},No Auditing,
PC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,
PC,System,Security Group Management,{0CCE9237-69AE-11D9-BED3-505054503030},Success,
PC,System,Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},No Auditing,
"""


class FakeWindows(Collector):
    """Simulated Windows 11 PC (default settings) for testing the Windows checks."""
    platform = "windows"

    def __init__(self, reg=None, ps=None, admin=True):
        self.regs = reg or {}
        self.ps = ps or {}
        self.admin = admin
        self._cache = {}

    def cached(self, key, loader):
        if key not in self._cache:
            self._cache[key] = loader()
        return self._cache[key]

    def run(self, argv):
        if argv[:2] == ["net", "accounts"]:
            return 0, NET_ACCOUNTS_WIN11
        if argv[0] == "auditpol":
            return 0, AUDITPOL_CSV
        return 127, ""

    def powershell(self, script):
        return 0, "True" if "SecureBoot" in script else ""

    def ps_json(self, script, key=None):
        return self.ps.get(key)

    def reg(self, path, name):
        return self.regs.get(path + "\\" + name)

    def reg_key_exists(self, path):
        return any(k.startswith(path + "\\") for k in self.regs)

    def is_root(self):
        return self.admin

    def read_text(self, path):
        return None

    def stat(self, path):
        return None

    def list_dir(self, path):
        return []

    def processes(self):
        return set()

    def has_binary(self, name):
        return False

    def find_special(self, dirs, kind):
        return []


class WindowsTests(unittest.TestCase):
    PS = {
        "users": [{"Name": "Administrator", "Enabled": False, "SID": "S-1-5-21-1-500"},
                  {"Name": "Guest", "Enabled": True, "SID": "S-1-5-21-1-501"},
                  {"Name": "adam", "Enabled": True, "SID": "S-1-5-21-1-1001"}],
        "admins": [{"Name": "PC\\Administrator"}, {"Name": "PC\\adam"}],
        "defender": {"AMServiceEnabled": True, "AntivirusEnabled": True, "RealTimeProtectionEnabled": True,
                     "IsTamperProtected": True, "AntivirusSignatureAge": 1, "AMRunningMode": "Normal"},
        "firewall": [{"Name": "Domain", "Enabled": "True", "Inbound": "NotConfigured"},
                     {"Name": "Private", "Enabled": "True", "Inbound": "NotConfigured"},
                     {"Name": "Public", "Enabled": "False", "Inbound": "NotConfigured"}],
        "sockets": {"tcp": [{"LocalAddress": "0.0.0.0", "LocalPort": 135},
                            {"LocalAddress": "0.0.0.0", "LocalPort": 23},
                            {"LocalAddress": "127.0.0.1", "LocalPort": 5939}],
                    "udp": {"LocalAddress": "0.0.0.0", "LocalPort": 5353}},
        "hotfix": {"HotFixID": "KB5046617", "Date": time.strftime("%Y-%m-%d")},
        "osinfo": {"Caption": "Microsoft Windows 11 Home", "Version": "10.0.26100", "BuildNumber": "26100",
                   "OSArchitecture": "64-bit", "CSName": "PC"},
    }

    def _run(self, reg=None):
        col = FakeWindows(reg=reg, ps=self.PS)
        result = run_checks(col, select_checks(platform="windows"), KillSwitch(), "localhost", "local")
        return result, {f.check_id: f for f in result.findings}

    def test_net_accounts_parser(self):
        from sysaudit.checks.windows_checks import parse_net_accounts
        data = parse_net_accounts(NET_ACCOUNTS_WIN11)
        self.assertEqual(data, {"min_age": 0, "max_age": 42, "min_len": 0, "history": None, "lockout": 10})

    def test_net_accounts_parser_non_english(self):
        from sysaudit.checks.windows_checks import parse_net_accounts
        text = "\n".join(f"Etiqueta {i}:   {v}" for i, v in enumerate(["Nunca", "0", "42", "8", "24", "5", "30", "30"]))
        self.assertEqual(parse_net_accounts(text)["min_len"], 8)

    def test_auditpol_parser(self):
        from sysaudit.checks.windows_checks import parse_auditpol
        data = parse_auditpol(AUDITPOL_CSV)
        self.assertEqual(data["{0CCE9215-69AE-11D9-BED3-505054503030}"], "Success and Failure")

    def test_default_windows_11_results(self):
        result, f = self._run()
        self.assertEqual(result.platform, "windows")
        self.assertEqual(len(result.findings), 33)
        self.assertEqual(f["WIN-ACC-01"].status, FAIL)      # min length 0
        self.assertEqual(f["WIN-ACC-02"].status, PASS)      # 42 days
        self.assertEqual(f["WIN-ACC-03"].status, FAIL)      # threshold 10
        self.assertEqual(f["WIN-ACC-05"].status, FAIL)      # guest enabled in this fake
        self.assertEqual(f["WIN-ACC-06"].status, PASS)
        self.assertEqual(f["WIN-SEC-01"].status, PASS)      # UAC default on
        self.assertEqual(f["WIN-SEC-02"].status, WARN)      # default prompt 5
        self.assertEqual(f["WIN-NET-03"].status, PASS)      # SMBv1 not installed
        self.assertEqual(f["WIN-NET-02"].status, FAIL)      # telnet port 23 exposed
        self.assertEqual(f["WIN-FW-01"].status, FAIL)       # public profile off
        self.assertEqual(f["WIN-DEF-01"].status, PASS)
        self.assertEqual(f["WIN-UPD-01"].status, PASS)
        self.assertEqual(f["WIN-LOG-01"].status, FAIL)      # credential validation not audited
        self.assertEqual(f["WIN-SEC-06"].status, PASS)      # secure boot True
        self.assertTrue(all(x.impact and x.domain for x in result.findings))

    def test_registry_problems_detected(self):
        reg = {r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA": 0,
               r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections": 0,
               r"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10\Start": 2,
               r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\AutoAdminLogon": "1",
               r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\DefaultPassword": "secret123"}
        _, f = self._run(reg)
        self.assertEqual(f["WIN-SEC-01"].status, FAIL)
        self.assertEqual(f["WIN-NET-04"].status, FAIL)
        self.assertEqual(f["WIN-NET-03"].status, FAIL)
        self.assertEqual(f["WIN-ACC-08"].status, FAIL)
        self.assertNotIn("secret123", f["WIN-ACC-08"].detail)   # stored password never shown

    def test_windows_fix_script(self):
        from sysaudit.remediation import to_powershell
        result, _ = self._run()
        script = to_powershell(result)
        active = [l for l in script.splitlines() if l.strip() and not l.startswith("#")]
        self.assertFalse(any("net accounts" in l or "Set-NetFirewallProfile" in l for l in active))
        self.assertIn("IsInRole", script)

    def test_non_admin_skips_admin_checks(self):
        col = FakeWindows(ps=self.PS, admin=False)
        result = run_checks(col, select_checks(platform="windows"), KillSwitch(), "localhost", "local")
        f = {x.check_id: x for x in result.findings}
        self.assertEqual(f["WIN-LOG-01"].status, SKIP)
        self.assertEqual(f["WIN-SEC-05"].status, SKIP)


class OutputFolderTests(unittest.TestCase):
    """A locked output folder (e.g. created by an Administrator shell) must not crash anything."""

    def test_locked_folder_gives_clear_error_and_history_survives(self):
        from unittest import mock
        from sysaudit.history import load_history
        from sysaudit.report import OutputFolderError, save_reports
        r = AuditResult("t", "local")
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch("os.listdir", side_effect=PermissionError(5, "Access is denied")):
                self.assertEqual(load_history(tmp), [])
            with mock.patch("os.makedirs", side_effect=PermissionError(5, "Access is denied")):
                with self.assertRaises(OutputFolderError) as ctx:
                    save_reports(r, tmp, ["json"])
            self.assertIn("output folder", str(ctx.exception))


class GuiTests(unittest.TestCase):
    """The GUI must enforce the same guardrails as the CLI, on the server side."""

    def setUp(self):
        from sysaudit.gui import AuditSession
        self.tmp = tempfile.TemporaryDirectory()
        self.session = AuditSession(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_start_requires_phrase(self):
        from sysaudit.gui import RequestError
        with self.assertRaises(RequestError) as ctx:
            self.session.start({"target": "localhost", "confirm": "yes"})
        self.assertIn(ctx.exception.status, (400, 403))

    def test_scope_enforced_in_gui(self):
        from sysaudit.gui import RequestError
        with self.assertRaises(RequestError) as ctx:
            self.session.dry_run({"target": "8.8.8.8"})
        self.assertEqual(ctx.exception.status, 403)

    def test_bad_target_characters_rejected(self):
        from sysaudit.gui import RequestError
        with self.assertRaises(RequestError):
            self.session.dry_run({"target": "host;rm -rf /"})

    def test_report_path_traversal_blocked(self):
        os.makedirs(os.path.join(self.tmp.name, "sysaudit_x"))
        open(os.path.join(self.tmp.name, "sysaudit_x", "report.json"), "w").close()
        self.assertIsNotNone(self.session.resolve_report("sysaudit_x/report.json"))
        self.assertIsNone(self.session.resolve_report("../../etc/passwd"))
        self.assertIsNone(self.session.resolve_report("sysaudit_x/../../secret.json"))

    def test_http_requires_token_and_local_host(self):
        import threading
        import urllib.error
        import urllib.request
        from sysaudit.gui import create_server
        server = create_server(0, self.tmp.name)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = server.url.split("/?")[0]
        try:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(base + "/api/info")
            self.assertEqual(ctx.exception.code, 403)
            req = urllib.request.Request(base + "/api/info", headers={"X-SysAudit-Token": server.token})
            data = json.loads(urllib.request.urlopen(req).read())
            self.assertEqual(len(data["checks"]), len(REGISTRY))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
