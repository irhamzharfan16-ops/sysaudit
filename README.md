# SysAudit – Linux System Security Configuration Auditor (now also Windows 10/11)

![Python](https://img.shields.io/badge/python-3.8%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Category](https://img.shields.io/badge/category-5%20Auditing-orange) ![Mode](https://img.shields.io/badge/mode-read--only-brightgreen)

> **Course:** IKB31603 Ethical Hacking – UniKL MIIT
> **Group:** GB Squad
> **Attack Category:** Category 5 – Auditing (CIS benchmark checker / compliance scanner / configuration drift detector)

SysAudit is a **read-only** security tool with a command-line interface **and an interactive browser dashboard** that audits the security configuration of a system against controls taken from the **CIS Benchmarks**. On **Linux** it checks 45 settings (SSH, user accounts, file permissions, kernel parameters, network exposure, logging, patching). On **Windows 10/11** it checks 33 settings (password and lockout policy, Guest/Administrator accounts, UAC, firewall, Microsoft Defender, SMBv1, Remote Desktop, LLMNR, NTLM, BitLocker, Secure Boot, updates, audit policy and logging). SysAudit picks the right check set automatically. Every finding comes with **evidence, impact, a recommendation, a risk rating and its CIS / NIST compliance mapping**. Each audit produces a **compliance score** (0–100, Grade A–F), a **risk score** (0–100, Low → Critical), a security summary, a **professional HTML report**, a **remediation guide** with fix commands, and is kept in the **audit history** so new and fixed issues can be compared over time.

![SysAudit running](docs/screenshots/01_full_audit.png)

---

## Table of Contents
1. [Features](#features)
2. [Team](#team)
3. [Attack Lifecycle Mapping](#attack-lifecycle-mapping)
4. [Installation](#installation)
5. [Usage Examples](#usage-examples) – including the [GUI](#graphical-dashboard---gui)
6. [Checks Performed](#checks-performed)
7. [Project Structure](#project-structure)
8. [Ethical Considerations](#ethical-considerations)
9. [Rules of Engagement (RoE)](#rules-of-engagement-roe)
10. [Responsible Disclosure](#responsible-disclosure)
11. [Legal Disclaimer](#legal-disclaimer)
12. [Limitations](#limitations)
13. [License](#license)

---

## Features
| Feature | Description |
|---|---|
| 45 Linux checks | SSH, accounts, filesystem, kernel (sysctl), network, logging, patching |
| 33 Windows 10/11 checks | Password/lockout policy, Guest and built-in Administrator, auto-logon, UAC, WDigest, LSA protection, BitLocker, Secure Boot, AutoPlay, screen lock, open ports, SMBv1, RDP/NLA, LLMNR, NTLMv2, firewall profiles, Defender (real-time, signatures, tamper protection), updates, audit policy, Security log size, PowerShell logging |
| Accurate sshd parsing | Follows OpenSSH rules: first value wins, `Include` files, stops at `Match` blocks, uses OpenSSH defaults when a keyword is missing |
| Own `/proc/net` parser | Decodes little-endian hex addresses in `/proc/net/tcp{,6}` to find listening ports without `netstat`/`ss` |
| SUID/GTFOBins detection | Flags SUID binaries that give an instant root shell (bash, find, vim, python…) |
| **Risk scoring** | Every problem gets risk points = severity × likelihood (remote 1.0, local 0.7, post-compromise 0.5) × status (FAIL 1, WARN 0.5). Overall risk score 0–100 with level Low / Medium / High / Critical |
| **Compliance score** | Weighted pass score: CRITICAL=10, HIGH=7, MEDIUM=4, LOW=2; WARN = half marks; SKIP not counted; Grade A–F |
| **Detailed findings** | Each finding shows **Evidence** (what was found), **Impact** (what an attacker could do), **Recommendation**, risk and compliance references |
| **Security summary** | Checks run, pass rate, pass/fail/warn/skip totals, open problems by severity, compliance per category and per lifecycle phase |
| **Audit comparison** | `--compare last` (or a specific `report.json`) shows NEW and FIXED issues plus score and risk change |
| **HTML reporting** | Professional, printable report: executive summary, security summary, compliance mapping, remediation plan, detailed findings, drift, history chart, method and disclaimer |
| **Remediation guide** | `remediation.md` (step-by-step fixes sorted by risk, with verify commands) and `remediation.sh` (review-first script: every command commented out, saved without execute permission) |
| **Compliance mapping** | Every check mapped to its CIS Benchmark recommendation, CIS domain and NIST SP 800-53 Rev. 5 controls, with compliance % per domain and per NIST family |
| **Audit history** | Every audit is kept in `output/`; `--history` and the GUI History tab show score/risk trends over time |
| Local + remote | Same checks run locally or on an **in-scope** lab host over SSH (key-based, read-only commands) |
| Safe by default | Target defaults to `localhost`; remote needs a scope file + typed confirmation |
| Kill switch | Ctrl+C, SIGTERM, a `STOP` file or `--max-runtime` stops cleanly and saves a partial report marked **ABORTED** |
| Dry run | `--dry-run` lists every file that would be read without reading anything |
| Private reports | Saved only in `./output/` with `0700`/`0600` permissions and a CONFIDENTIAL label. No network upload, no password hashes stored |
| Interactive GUI | `--gui` opens a local dashboard: setup form, live progress, big STOP button, score gauge, results per lifecycle phase, filterable findings with copy-paste fixes, check library, drift view, report downloads |
| No dependencies | Pure Python 3.8+ standard library (GUI included – no Flask, no web fonts, works offline) |

## Team
| Name | Student ID | Role |
|---|---|---|
| MOHAMAD IRHAM ZHARFAN BIN SAMSUL BAHARI | 52215125239 | Core engine, collectors, SSH/remote mode |
| MUHAMMAD ADAM FARHAN BIN ZAINUDDIN | 52215125455 | Audit checks (accounts, filesystem, kernel, network) |
| MUHAMMAD ADAM DANIEL BIN BADROL HISHAM | 52215125254 | Safety features, reporting, README & testing |

> Change the roles to match what each member really did – the lecturer may ask during the oral interview.

---

## Attack Lifecycle Mapping
SysAudit is a **defensive** tool, but every check is mapped to the phase of the ethical hacking lifecycle where an attacker would abuse that weakness. This tells the defender *why* each setting matters.

| Phase | What an attacker does | What SysAudit checks | Check IDs |
|---|---|---|---|
| 1. Reconnaissance | Learns the OS, kernel and hostname to pick exploits | Collects OS name, kernel version, hostname | SYS-01 |
| 2. Scanning & Enumeration | Finds open ports and weak services | Lists listening TCP/UDP sockets, flags Telnet/FTP/rsh/SNMP/VNC, finds legacy servers | NET-01, NET-02, NET-03 |
| 3. Vulnerability Analysis / Gaining Access | Brute forces SSH, abuses weak passwords, SUID binaries, sudo NOPASSWD, missing patches, weak kernel settings | SSH hardening, password policy, empty passwords, shadow permissions, SUID/GTFOBins, firewall, sysctl, patch age | SSH-01–05, SSH-07, ACC-02, ACC-05–08, FS-02, FS-04, FS-06, KRN-01–10, NET-04, PAT-01–02 |
| 4. Maintaining Access (Persistence) | Adds a UID 0 backdoor user, plants cron jobs, writes to world-writable files | UID 0 accounts, duplicate UIDs, system account shells, passwd/group permissions, world-writable files, cron permissions, /tmp settings, SSH idle timeout | ACC-01, ACC-03, ACC-04, FS-01, FS-03, FS-05, FS-07–09, SSH-06 |
| 5. Covering Tracks | Deletes or edits logs, stops auditing | auditd running, syslog/journald running, log file and /var/log permissions | LOG-01–04 |
| 6. Reporting | (Defender) writes up results | Score, grade, top 5 priority fixes, drift report, TXT/JSON/HTML output | all |

Windows checks follow the same lifecycle: **Recon** WIN-SYS-01 · **Scanning** WIN-NET-01/02 · **Gaining access** password policy, UAC, BitLocker, Secure Boot, SMBv1, RDP, LLMNR, NTLM, firewall, Defender, updates · **Maintaining access** Guest/Administrator accounts, admin count, auto-logon, WDigest, LSA protection, screen lock · **Covering tracks** audit policy, Security log size, PowerShell logging, Defender tamper protection.

```
 Recon ──► Scanning ──► Vulnerability Analysis ──► Persistence ──► Covering Tracks ──► Report
 SYS-01    NET-01..03   SSH/ACC/FS/KRN/NET-04/PAT   ACC/FS/SSH-06    LOG-01..04         TXT/JSON/HTML
```

---

## Installation
Requirements: Linux, Python 3.8 or newer. No third-party packages are needed.

```bash
git clone https://github.com/<your-username>/sysaudit.git
cd sysaudit
python3 -m venv venv && source venv/bin/activate   # optional
pip install -r requirements.txt                     # nothing to install, kept for completeness
python3 -m sysaudit --help
```

Run as root (`sudo`) for full coverage. Without root, checks that need root (e.g. reading `/etc/shadow`, firewall rules) are **skipped**, not failed.

### Running on Windows 10/11 (PowerShell)
SysAudit audits **Windows itself** when you run it on Windows – no Linux needed. You only need Python 3.8+ (python.org or Anaconda).

```powershell
cd C:\Users\<you>\Downloads\sysaudit-gbsquad\sysaudit
python -m sysaudit --gui             # dashboard opens in your browser (use python3 if that is your command)
python -m sysaudit -y                # audit in the terminal
python -m sysaudit --compare last    # compare with the previous audit
python -m sysaudit --history         # audit history
python -m sysaudit --list-checks     # all Linux and Windows checks
```
Or simply double-click **`SysAudit.bat`**.

**Run as Administrator for full coverage.** Right-click *Windows PowerShell* (or `SysAudit.bat`) and choose **Run as administrator**. Without it, the BitLocker, Secure Boot and audit-policy checks are **skipped** (not failed), and the dashboard shows *"not Administrator: some checks will be skipped"*.

On Windows, SysAudit only reads: registry values (read-only), `net accounts` (password policy), `auditpol /get` (audit policy) and PowerShell `Get-*` cmdlets (firewall, Defender, ports, updates, accounts). Stored secrets such as an auto-logon password are never read or shown – only their presence. The fix script is `remediation.ps1` (every command commented out).

**Troubleshooting – "PermissionError: [WinError 5] Access is denied: ...\\output".** The `output` folder was created by an older SysAudit version from an Administrator PowerShell, so only an Administrator can open it. Open PowerShell **as Administrator** in the project folder and run `Remove-Item -Recurse -Force .\output` (or keep your reports with `takeown /f output /r /a` then `icacls output /reset /t`). The current version no longer creates locked folders.

*Optional:* `run-wsl.ps1` audits the WSL Ubuntu on the same PC with the Linux checks. From Windows you can also audit an in-scope Linux VM over SSH with the Linux checks (`-t <ip> --scope scope.txt --ssh-user <user>`).

## Usage Examples
```bash
# Full audit of this machine (shows disclaimer, asks for confirmation)
sudo python3 -m sysaudit

# List all 78 checks (45 Linux + 33 Windows) with severity and lifecycle phase
python3 -m sysaudit --list-checks

# Dry run – show what would be read, touch nothing
python3 -m sysaudit --dry-run

# Only SSH and account checks, show details for every check
sudo python3 -m sysaudit -c ssh,accounts -v

# Only critical and high findings, JSON report only
sudo python3 -m sysaudit --min-severity HIGH -f json

# Audit comparison: compare with the latest earlier audit of this target
sudo python3 -m sysaudit --compare last

# ...or with one specific older report
sudo python3 -m sysaudit --compare output/sysaudit_localhost_20261101_100000/report.json

# Audit history: list every saved audit with score, risk and trend
python3 -m sysaudit --history
python3 -m sysaudit --history -t localhost

# Audit an authorised lab VM over SSH (must be in scope.txt)
python3 -m sysaudit -t 192.168.56.101 --scope examples/scope.example.txt --ssh-user auditor

# Kill switch from another terminal
touch output/STOP
```

Example output:
```
 [FAIL ] HIGH     NET-04  A host firewall is active
                         Evidence: Firewall tools exist but no rule blocks incoming traffic (default ACCEPT)
 [PASS ] CRITICAL FS-02   /etc/shadow permissions are 640 or stricter
 ...
 Compliance  : 68.9/100 (Grade D)
 Risk        : 49.4/100 (High)
 Checks      : 45 run, 45 assessed, pass rate 57.8%
 Results     : 26 pass, 15 fail, 4 warn, 0 skipped, 0 error

 Compliance by category:
   accounts    [#########...........]  43.8%   3 pass, 4 fail, 1 warn, 0 skip
   filesystem  [#################...]  83.3%   7 pass, 1 fail, 1 warn, 0 skip
   ...
 Top priority fixes (highest risk first):
  1. [HIGH] NET-04 A host firewall is active  (risk 7, High)
     Fix: Enable a firewall, e.g. 'ufw default deny incoming && ufw enable'.
 Changes since 2026-11-24 20:38:56 (score 65.7, score change +3.2):
   - FIXED SSH-01 SSH root login is disabled (FAIL -> PASS)
```

### Files saved for each audit
Every audit gets its own folder `output/sysaudit_<target>_<date>_<time>/` (folder `0700`, files `0600`):

| File | Contents |
|---|---|
| `report.html` | Professional audit report – open in a browser and use *Print → Save as PDF* |
| `report.json` | All results in machine-readable form (used for comparison and history) |
| `report.txt` | Plain-text report with evidence, impact and recommendation |
| `remediation.md` | Step-by-step remediation guide, highest risk first, with commands and a verify step |
| `remediation.sh` | Review-first fix script: **every command is commented out** and the file is not executable, so the administrator must read and enable each fix on purpose |

### How the scores work
- **Compliance score** = (points of passed checks + half the points of warnings) ÷ points of assessed checks × 100. Points: CRITICAL 10, HIGH 7, MEDIUM 4, LOW 2. Grade: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, F below.
- **Risk points** of one problem = severity points × likelihood × status factor. Likelihood comes from how reachable the weakness is: **remote** (over the network) 1.0, **local** (needs an account) 0.7, **post** (matters after a break-in, e.g. log tampering) 0.5. Status factor: FAIL 1.0, WARN 0.5.
- **Risk score** = sum of all risk points, capped at 100. Level: Low < 15 ≤ Medium < 35 ≤ High < 60 ≤ Critical. Any failed CRITICAL check makes the level at least High.
- The two scores answer different questions: *how much is configured correctly* (compliance) and *how dangerous are the open problems* (risk).

![HTML report](docs/screenshots/05_html_report.png)

### Graphical dashboard (`--gui`)
```bash
sudo python3 -m sysaudit --gui              # opens your browser automatically
sudo python3 -m sysaudit --gui --no-browser # just print the link (e.g. inside WSL)
```
The terminal prints a link like `http://127.0.0.1:43521/?t=<secret-token>`. Open it in a browser on the same computer.

How to use it:
1. Read the legal disclaimer and tick the box to continue.
2. Set the target (default `localhost`). For a remote lab host, paste or load the scope list and give the SSH user.
3. Optional: choose categories, minimum severity, an earlier audit to compare with, or a max runtime.
4. Press **Preview checks** to see exactly which files will be read (dry run).
5. Press **Start audit** and type `I AM AUTHORIZED` to confirm.
6. Watch the live progress. Press **STOP AUDIT** at any time (kill switch).
7. Read the result: compliance score and grade, risk score and level, results by lifecycle phase (click a phase to filter), security summary, compliance mapping (CIS domains and NIST families), top fixes with a Copy button, and changes since the earlier audit.
8. Open the **Findings** tab to search and filter every result (each shows evidence, impact, recommendation, risk and compliance), the **History** tab for the score/risk trend, or download the HTML report, remediation guide and fix script.
9. Press **Close GUI** (or Ctrl+C in the terminal) when you are done.

Tip: tick **Slow pace for demos** so the progress and the STOP button are easy to show in a demo video.

![GUI dashboard](docs/screenshots/06_gui_dashboard.png)

### Exit codes
| Code | Meaning |
|---|---|
| 0 | Audit finished, no FAIL results |
| 1 | Audit finished, at least one FAIL |
| 2 | Error (cannot read target, bad options) |
| 3 | Refused – target out of scope or authorisation not confirmed |
| 130 | Aborted by kill switch |

---

## Checks Performed
**Linux checks (45)**

| Category | IDs | Examples |
|---|---|---|
| ssh | SSH-01 – SSH-07 | PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, MaxAuthTries, X11Forwarding, ClientAliveInterval, sshd_config permissions |
| accounts | ACC-01 – ACC-08 | UID 0 backdoors, empty passwords, duplicate UIDs, system account shells, PASS_MAX_DAYS / PASS_MIN_DAYS, UMASK, sudo NOPASSWD |
| filesystem | FS-01 – FS-09 | passwd/shadow/group/gshadow permissions, world-writable files, SUID/SGID review, /tmp sticky bit and mount options, cron permissions |
| kernel | KRN-01 – KRN-10 | ip_forward, ICMP redirects, source routing, SYN cookies, ASLR, suid_dumpable, dmesg_restrict, rp_filter |
| network | NET-01 – NET-04 | listening service inventory, clear-text services, legacy servers, host firewall |
| logging | LOG-01 – LOG-04 | auditd, syslog/journald, log file and directory permissions |
| patching | PAT-01 – PAT-02 | package list age, automatic security updates |
| system | SYS-01 | host information (recon) |

**Windows 10/11 checks (33)**

| Category | IDs | Examples |
|---|---|---|
| win-accounts | WIN-ACC-01 – 08 | minimum password length 14, max age 365, lockout ≤ 5, history 24, Guest disabled, built-in Administrator disabled, number of admins, auto-logon off |
| win-security | WIN-SEC-01 – 08 | UAC on, UAC secure-desktop prompt, WDigest off, LSA protection, BitLocker, Secure Boot, AutoPlay off, inactivity lock |
| win-network | WIN-NET-01 – 06 | listening ports, clear-text services, SMBv1 off, Remote Desktop off or NLA, LLMNR off, NTLMv2 only |
| win-firewall | WIN-FW-01 – 02 | firewall on for Domain/Private/Public, inbound blocked by default |
| win-defender | WIN-DEF-01 – 03 | real-time protection, signature age, tamper protection |
| win-updates | WIN-UPD-01 – 02 | update installed in the last 35 days, automatic updates not disabled |
| win-logging | WIN-LOG-01 – 03 | advanced audit policy, Security log ≥ 192 MB, PowerShell script block logging |
| win-system | WIN-SYS-01 | Windows edition, version and build (recon) |

Run `python3 -m sysaudit --list-checks` for the full list.

## Project Structure
```
sysaudit/
├── sysaudit/
│   ├── __main__.py        # python3 -m sysaudit
│   ├── cli.py             # argparse interface, main flow
│   ├── models.py          # Finding / CheckMeta dataclasses, @check registry
│   ├── collector.py       # LocalCollector, SSHCollector, WindowsCollector (read-only data layer)
│   ├── runner.py          # runs checks, compliance + risk scoring, summaries, comparison
│   ├── knowledge.py       # impact, exposure, CIS domain, NIST controls, fix commands per check
│   ├── report.py          # console output, TXT/JSON files, saving
│   ├── html_report.py     # professional HTML report
│   ├── remediation.py     # remediation guide (.md) and review-first script (.sh)
│   ├── history.py         # audit history and "--compare last"
│   ├── safety.py          # disclaimer, scope enforcement, kill switch
│   ├── gui.py             # local dashboard server (127.0.0.1 + token)
│   ├── web/index.html     # dashboard page (HTML/CSS/JS, no external files)
│   └── checks/            # one module per category (windows_checks.py = Windows 10/11)
├── tests/test_sysaudit.py # 39 unit tests (including a simulated Windows 11 PC) (python3 -m unittest discover -s tests)
├── SysAudit.bat           # double-click launcher for Windows (opens the dashboard)
├── run-wsl.ps1            # optional: audit the WSL Ubuntu on a Windows PC
├── examples/scope.example.txt
├── docs/screenshots/
├── requirements.txt
├── LICENSE
└── README.md
```

---

## Ethical Considerations
| Guardrail | How it is implemented | Why we chose it |
|---|---|---|
| Read-only design | Collectors only open files, `stat` them, or run fixed read commands (`cat`, `stat`, `find`, `ps`, `ufw status`). On Windows they open the registry with `KEY_READ` and run only `Get-*` cmdlets, `net accounts` and `auditpol /get`. No check can write, delete or restart anything. | An auditor must never break the system they are auditing. |
| Safe default target | `--target` defaults to `localhost`. | An accidental run can only ever touch the user's own machine. |
| Scope enforcement | Any non-local target must appear in a `--scope` file (hostname, IP or CIDR). Lines starting with `!` exclude hosts. Out-of-scope targets exit with code 3 before any connection. Public IPs get an extra warning. | Mirrors a real penetration testing contract where scope is written down. |
| Legal disclaimer | Startup banner cites the **Computer Crimes Act 1997 (Act 563)** sections 3, 4 and 5 and the PDPA 2010, and requires the user to type `I AM AUTHORIZED`. | Makes the user stop and think; satisfies the course requirement. |
| `--yes` only for localhost | Remote audits always require the typed phrase, and refuse to run without an interactive terminal. | Stops someone scripting SysAudit against many hosts. |
| Kill switch | Ctrl+C (once = stop after current check, twice = force quit), SIGTERM, `output/STOP` file, `--max-runtime`. Partial results are saved and marked ABORTED. | Emergency stop is part of every RoE; the STOP file works even from another terminal or over SSH. |
| Dry run | `--dry-run` prints each check and the files it would read. | Lets the system owner approve exactly what will be accessed. |
| Fixes stay human-controlled | The remediation script is generated with every command commented out and saved without execute permission. SysAudit never runs a fix itself. | Keeps the tool read-only; a person must review and approve each change. |
| Data minimisation | `/etc/shadow` is only checked for an *empty* password field; hashes are never printed or saved. On Windows a stored auto-logon password is only reported as present, never read out. | Reports must not become a new source of sensitive data. |
| Local, labelled output | Reports go only to `./output/sysaudit_<host>_<timestamp>/` with `0700` folder and `0600` files and a CONFIDENTIAL label. `--no-save` writes nothing. `output/` is in `.gitignore`. | Prevents leaking audit results to other users or to GitHub. |
| No exfiltration | The tool has no upload, telemetry or network code except the SSH connection to the in-scope target. | Collected data stays with the auditor. |
| Secure GUI | The dashboard binds to `127.0.0.1` only, needs a random secret token on every request, rejects foreign `Host` headers (DNS rebinding), sends a strict Content-Security-Policy, and re-checks scope, the typed phrase and the Linux check **on the server**. Report downloads are limited to files inside `output/` (no path traversal). | A GUI must not become a backdoor: other users, other machines and malicious web pages cannot drive it, and editing the page in the browser cannot skip a guardrail. |

---

## Rules of Engagement (RoE)
These rules apply to every use of SysAudit, including our own testing for this assignment.

**1. Authorised scope**
- Allowed: the auditor's own machine (`localhost`) and lab virtual machines owned by GB Squad or provided by UniKL for this course (e.g. host-only network `192.168.56.0/24`).
- Every remote host must be listed in a scope file and covered by written permission from the system owner (email or signed form naming the host, the dates and the tester).
- Not allowed: UniKL production servers, other students' machines, cloud or public IP addresses, or any system not listed in the scope file.

**2. Time windows**
- Lab audits: only during scheduled lab sessions or an agreed window (e.g. Monday–Friday, 09:00–17:00 MYT).
- Production-like systems: only inside the maintenance window written in the permission letter, with the system owner reachable by phone.
- Use `--max-runtime` so a forgotten audit cannot run outside the window.

**3. Permitted techniques**
- Reading configuration files, file metadata and kernel parameters.
- Listing processes and listening sockets.
- Running read-only status commands (`ufw status`, `nft list ruleset`, `iptables -S`).
- Key-based SSH login to in-scope hosts with an account given to the auditor.

**4. Prohibited actions**
- Exploiting any finding (e.g. actually using a SUID binary or brute forcing SSH).
- Modifying, deleting or creating files on the target, or restarting services.
- Cracking, copying or exporting password hashes or other personal data.
- Running against out-of-scope hosts, editing the scope check out of the code, or sharing reports outside the team and the system owner.
- Uploading reports to public sites, GitHub, or chat groups.

**5. Emergency stop procedure**
1. Press **Ctrl+C** once (or the **STOP AUDIT** button in the GUI) – SysAudit finishes the current check and stops (press Ctrl+C again to force quit).
2. If the terminal is frozen or remote, run `touch output/STOP` (or the path given by `--stop-file`) from another terminal, or `kill -TERM <pid>`.
3. Tell the system owner / lab lecturer immediately if anything unexpected happens (high CPU, service alerts, wrong host).
4. Keep the partial report (marked ABORTED) as evidence and write down what happened and when.
5. Do not restart the audit until the system owner agrees.

---

## Responsible Disclosure
**Findings on systems you audit**
- **Who:** report only to the system owner or their named security contact (for lab machines: the lab lecturer). Never to third parties or on social media.
- **When:** CRITICAL/HIGH findings within 24 hours of the audit; the full report within 7 days. Agree a fix deadline (normally 90 days); keep the details private until fixed or the deadline passes.
- **How:** send the report through a private channel (encrypted email or the organisation's ticket system). Include the check ID, evidence, impact and the fix. Delete local copies when the engagement ends.
- If the system belongs to a Malaysian organisation and the issue affects others, it can be coordinated with **MyCERT** (CyberSecurity Malaysia, cyber999@cybersecurity.my).

**Bugs in SysAudit itself**
If you find a security bug in SysAudit (e.g. a check that could modify the system or leak data), please do **not** open a public issue. Use GitHub's private "Report a vulnerability" feature on this repository or email the maintainers. We will reply within 7 days and credit you in the release notes.

---

## Legal Disclaimer
SysAudit is provided for **educational purposes and authorised security auditing only**. Using it on a computer without the owner's permission may be an offence under the **Computer Crimes Act 1997 (Act 563), Malaysia** – section 3 (unauthorised access: fine up to RM50,000 and/or up to 5 years jail), section 4 (unauthorised access with intent to commit a further offence: up to RM150,000 and/or 10 years) and section 5 (unauthorised modification: up to RM100,000 and/or 7 years). The **Cybercrimes Bill 2026**, passed by Parliament in July 2026, is expected to replace Act 563 in 2027. Personal data seen during an audit is also protected by the **Personal Data Protection Act 2010**. The authors and UniKL accept no responsibility for misuse. By running the tool you confirm that you have written authorisation for the target.

## Limitations
- Linux checks were tested on Ubuntu 24.04; patching and auto-update checks are written for Debian/Ubuntu and are skipped on other distributions.
- Windows checks were developed for Windows 10/11 and tested against a simulated Windows 11 PC in the unit tests; test them on your own PC. Some need Administrator (BitLocker, Secure Boot, audit policy) and are skipped otherwise. Settings managed by Intune/domain Group Policy are reported as they are on the PC. `net accounts` and `auditpol` text is parsed in English (password policy also works on other languages by position).
- On Windows, report files use normal Windows permissions of your user folder instead of `0600`.
- Covers 45 selected CIS controls, not the full benchmark (300+ controls); it is not an official CIS-certified tool.
- The SUID "known good" list is static and may report normal binaries on some distributions as WARN.
- Firewall check only understands ufw, nftables and iptables; process checks use process names, which can be spoofed.
- Remote mode needs the `ssh` client, key-based login and (for full coverage) root or sudo on the target.
- The tool reports problems but does not fix them (by design); the generated fix script must be reviewed and run by the administrator.
- CIS references use the section numbers of the CIS Linux benchmarks the checks were based on; numbering differs between benchmark versions, so check them against the version your organisation uses. NIST mappings are our own judgement of the closest SP 800-53 controls.
- The risk score is a simple, explainable model (severity × likelihood), not a full threat assessment of the organisation.
- The GUI serves one user on one computer and runs one audit at a time. On Ubuntu inside WSL, open the printed link in your Windows browser.
- Results show configuration at one point in time; use `--compare` regularly to track drift.

## License
Released under the [MIT License](LICENSE).
