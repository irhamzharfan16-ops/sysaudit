# Changelog

## [1.0.0] - 2026-11
### Added
- 45 CIS-based checks in 8 categories (ssh, accounts, filesystem, kernel, network, logging, patching, system)
- Local and SSH (remote, in-scope only) collectors
- Weighted security score and grade, top 5 priority fixes
- Configuration drift detection with `--compare`
- TXT / JSON / HTML reports in a private, labelled output folder
- Legal disclaimer (Computer Crimes Act 1997), scope file enforcement, kill switch, dry run
- Interactive browser dashboard (`--gui`): live progress, STOP button, lifecycle view, filterable findings, drift, report downloads; local-only with secret token
- Risk scoring (severity × likelihood × status) with overall risk score and level
- Detailed findings: evidence, impact, recommendation, risk, compliance for every check
- Security summary: pass rate, severity breakdown, compliance by category and lifecycle phase
- Compliance mapping to CIS Benchmark domains and NIST SP 800-53 Rev. 5 controls
- Professional HTML report (executive summary, remediation plan, history chart, printable)
- Remediation guide (`remediation.md`) and review-first fix script (`remediation.sh`)
- Audit comparison with `--compare last`, including score and risk change
- Audit history: `--history` command and GUI History tab with trend chart
- Windows 10/11 support: 33 Windows checks (CIS Windows 11 style), read-only WindowsCollector (registry, net accounts, auditpol, PowerShell Get-* cmdlets), remediation.ps1, automatic Linux/Windows selection
- `SysAudit.bat` (double-click dashboard on Windows) and optional `run-wsl.ps1` (audit the WSL Ubuntu)
- 39 unit tests
