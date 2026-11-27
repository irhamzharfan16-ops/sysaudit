"""Professional HTML audit report (self-contained, no scripts, prints cleanly to PDF).

Every value that comes from the audited system is escaped with html.escape,
because file names or settings on a target could contain HTML.
"""

import getpass
import html
import socket
from typing import Dict, List

from . import __version__
from .knowledge import LIKELIHOOD
from .models import PHASES, SEVERITY_ORDER, PASS, FAIL, WARN, SKIP, ERROR

E = html.escape
STATUS_ORDER = [FAIL, WARN, ERROR, PASS, SKIP]

CSS = """
:root{--ink:#1c2733;--soft:#5a6878;--rule:#c9d1da;--paper:#eef1f4;--blue:#2457a6;
--pass:#2e7d4f;--passw:#e2f1e7;--fail:#b3261e;--failw:#fbe4e2;--warn:#a35f00;--warnw:#fbefd9;--skip:#6b7682;--skipw:#eceff2}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:14.5px/1.55 "Ubuntu","Segoe UI","Noto Sans",Arial,sans-serif}
.page{max-width:1000px;margin:0 auto;background:#fff;padding:0 0 32px}
.conf{background:var(--fail);color:#fff;font-size:12.5px;padding:6px 40px}
.cover{background:var(--ink);color:#fff;padding:28px 40px 24px}
.cover h1{margin:0 0 4px;font-size:26px}.cover p{margin:0;color:#c9d3dd}
.meta{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:18px;font-size:13px}
.meta b{display:block;color:#fff;font-size:14.5px;font-weight:500;word-break:break-word}.meta span{color:#aebbc8}
section{padding:22px 40px 4px}h2{font-size:19px;margin:0 0 12px;padding-bottom:6px;border-bottom:2px solid var(--ink)}
h3{font-size:15.5px;margin:18px 0 8px}
.exec{display:grid;grid-template-columns:170px 170px 1fr;gap:20px;align-items:center}
.gauge{text-align:center}.gauge svg{width:150px;height:150px}.gauge .cap{font-size:13px;color:var(--soft)}
.risk{border-radius:12px;padding:16px;text-align:center;color:#fff}.risk b{display:block;font-size:40px;line-height:1.1}
.risk span{font-size:13px}.lvl-Critical{background:#7d1a14}.lvl-High{background:var(--fail)}.lvl-Medium{background:var(--warn)}
.lvl-Low{background:var(--blue)}.lvl-None{background:var(--pass)}
.verdict{font-size:15px;margin:0}
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:8px;margin-top:14px}
.kpis div{border:1px solid var(--rule);border-radius:8px;padding:8px 10px}.kpis b{display:block;font-size:20px}.kpis span{font-size:12px;color:var(--soft)}
table{width:100%;border-collapse:collapse;font-size:13.5px;margin:4px 0 8px}
th{background:var(--paper);text-align:left;font-weight:500;color:var(--soft);padding:7px 8px;border-bottom:1px solid var(--rule)}
td{padding:7px 8px;border-bottom:1px solid var(--skipw);vertical-align:top}
td.n{text-align:right;font-variant-numeric:tabular-nums}
.bar{height:8px;background:var(--skipw);border-radius:4px;overflow:hidden;min-width:90px}.bar i{display:block;height:100%}
.st{display:inline-block;min-width:46px;text-align:center;padding:0 6px;border-radius:4px;font-size:12px;font-weight:700}
.st.PASS{background:var(--passw);color:var(--pass)}.st.FAIL{background:var(--failw);color:var(--fail)}
.st.WARN{background:var(--warnw);color:var(--warn)}.st.SKIP{background:var(--skipw);color:var(--skip)}.st.ERROR{background:#efe3f6;color:#6a2c8a}
.sev{font-weight:700;font-size:12.5px}.sev.CRITICAL{color:#7d1a14}.sev.HIGH{color:var(--fail)}.sev.MEDIUM{color:var(--warn)}.sev.LOW{color:var(--blue)}.sev.INFO{color:var(--skip)}
.finding{border:1px solid var(--rule);border-left:5px solid var(--warn);border-radius:8px;padding:12px 14px;margin:10px 0;break-inside:avoid}
.finding.FAIL{border-left-color:var(--fail)}.finding.ERROR{border-left-color:#6a2c8a}
.finding h4{margin:0 0 6px;font-size:15px}.finding .tags{font-size:12.5px;color:var(--soft);margin-bottom:8px}
.finding dl{display:grid;grid-template-columns:130px 1fr;gap:4px 12px;margin:0}.finding dt{color:var(--soft)}.finding dd{margin:0;word-break:break-word}
code{font-family:"Ubuntu Mono",Consolas,monospace;background:var(--paper);padding:1px 5px;border-radius:3px}
.drift .new{color:var(--fail);font-weight:700}.drift .fixed{color:var(--pass);font-weight:700}
.note{color:var(--soft);font-size:13px}.abort{background:var(--failw);color:var(--fail);padding:10px 14px;border-radius:8px;font-weight:500;margin:0 0 12px}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:24px}
footer{padding:20px 40px 0;color:var(--soft);font-size:12px;border-top:1px solid var(--rule);margin-top:24px}
@media(max-width:760px){.exec,.cols{grid-template-columns:1fr}.meta,.kpis{grid-template-columns:repeat(2,1fr)}section,.cover{padding-left:18px;padding-right:18px}}
@media print{body{background:#fff}.page{max-width:none}section{break-inside:auto}h2{break-after:avoid}@page{size:A4;margin:14mm}}
"""


def _gauge(score) -> str:
    value = score or 0
    colour = "#2e7d4f" if value >= 80 else "#a35f00" if value >= 70 else "#b3261e"
    dash = value / 100 * 326.7
    label = "N/A" if score is None else f"{score:g}"
    return (f'<svg viewBox="0 0 120 120" role="img" aria-label="Compliance score {label}">'
            f'<circle cx="60" cy="60" r="52" fill="none" stroke="#eceff2" stroke-width="12"/>'
            f'<circle cx="60" cy="60" r="52" fill="none" stroke="{colour}" stroke-width="12" '
            f'stroke-linecap="round" stroke-dasharray="{dash:.1f} 327" transform="rotate(-90 60 60)"/>'
            f'<text x="60" y="58" text-anchor="middle" font-size="30" font-weight="700" fill="#1c2733">{label}</text>'
            f'<text x="60" y="78" text-anchor="middle" font-size="11" fill="#5a6878">out of 100</text></svg>')


def _bar(value, colour="#2457a6") -> str:
    if value is None:
        return '<span class="note">n/a</span>'
    return f'<div class="bar" title="{value}%"><i style="width:{value}%;background:{colour}"></i></div>'


def _group_table(groups: Dict, first_col: str, name_key=None) -> str:
    rows = []
    for key, g in groups.items():
        name = E(g.get(name_key, key)) if name_key else E(key)
        label = f"{E(key)} – {name}" if name_key else name
        comp = g["compliance"]
        rows.append(f"<tr><td>{label}</td><td class='n'>{g['total']}</td><td class='n'>{g[PASS]}</td>"
                    f"<td class='n'>{g[FAIL]}</td><td class='n'>{g[WARN]}</td><td class='n'>{g[SKIP]}</td>"
                    f"<td class='n'>{'n/a' if comp is None else f'{comp:g}%'}</td><td>{_bar(comp)}</td></tr>")
    return (f"<table><tr><th>{first_col}</th><th>Checks</th><th>Pass</th><th>Fail</th><th>Warn</th>"
            f"<th>Skip</th><th>Compliance</th><th></th></tr>{''.join(rows)}</table>")


def _history_chart(history: List[Dict]) -> str:
    pts = [h for h in history if h.get("score") is not None][-12:]
    if len(pts) < 2:
        return "<p class='note'>The trend chart appears after two or more complete audits of this target.</p>"
    w, h, pad = 640, 200, 36
    step = (w - 2 * pad) / (len(pts) - 1)

    def y(v):
        return pad / 2 + (h - pad) * (1 - v / 100)
    score_line = " ".join(f"{pad + i * step:.1f},{y(p['score']):.1f}" for i, p in enumerate(pts))
    risk_pts = [(i, p["risk_score"]) for i, p in enumerate(pts) if p.get("risk_score") is not None]
    risk_line = " ".join(f"{pad + i * step:.1f},{y(v):.1f}" for i, v in risk_pts)
    grid = "".join(f'<line x1="{pad}" x2="{w - pad}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="#eceff2"/>'
                   f'<text x="{pad - 6}" y="{y(v) + 4:.1f}" text-anchor="end" font-size="10" fill="#5a6878">{v}</text>'
                   for v in (0, 25, 50, 75, 100))
    labels = "".join(f'<text x="{pad + i * step:.1f}" y="{h + 2}" text-anchor="middle" font-size="9.5" fill="#5a6878">'
                     f'{E((p["started"] or "")[5:16])}</text>' for i, p in enumerate(pts))
    dots = "".join(f'<circle cx="{pad + i * step:.1f}" cy="{y(p["score"]):.1f}" r="3.5" fill="#2457a6"/>'
                   for i, p in enumerate(pts))
    return (f'<svg viewBox="0 0 {w} {h + 10}" width="100%" role="img" aria-label="Score and risk over time">{grid}'
            f'<polyline points="{score_line}" fill="none" stroke="#2457a6" stroke-width="2.5"/>'
            f'<polyline points="{risk_line}" fill="none" stroke="#b3261e" stroke-width="2" stroke-dasharray="5 4"/>'
            f'{dots}{labels}</svg><p class="note"><b style="color:#2457a6">Solid blue</b>: compliance score. '
            f'<b style="color:#b3261e">Dashed red</b>: risk score. Higher compliance and lower risk are better.</p>')


def _finding_card(f) -> str:
    phase = PHASES.get(f.phase, f.phase)
    return (f"<div class='finding {f.status}'><h4><span class='st {f.status}'>{f.status}</span> "
            f"{E(f.check_id)} – {E(f.title)}</h4>"
            f"<div class='tags'><span class='sev {f.severity}'>{f.severity}</span> · "
            f"Risk {f.risk_points:g} ({E(f.risk_level)}) · {E(phase)} · {E(f.category)}</div><dl>"
            f"<dt>Evidence</dt><dd>{E(f.detail)}</dd>"
            f"<dt>Impact</dt><dd>{E(f.impact)}</dd>"
            f"<dt>Recommendation</dt><dd>{E(f.remediation)}</dd>"
            f"<dt>Compliance</dt><dd>{E(f.reference)} · CIS domain: {E(f.domain)} · "
            f"NIST SP 800-53: {E(', '.join(f.nist))}</dd></dl></div>")


def to_html(result, history: List[Dict], label: str) -> str:
    d = result.to_dict()
    c, s = d["counts"], d["summary"]
    findings = result.findings
    problems = sorted([f for f in findings if f.status in (FAIL, WARN, ERROR)],
                      key=lambda f: (-f.risk_points, STATUS_ORDER.index(f.status)))
    sev_open = d["severity_breakdown"]
    crit = sev_open["CRITICAL"][FAIL] + sev_open["CRITICAL"][WARN]
    high = sev_open["HIGH"][FAIL] + sev_open["HIGH"][WARN]
    top = result.priority_fixes(1)
    rate = "N/A" if s["pass_rate"] is None else f"{s['pass_rate']:g}%"
    verdict = (f"The system passed {c[PASS]} of {s['assessed']} assessed checks ({rate}). "
               f"{s['problems']} problem(s) were found, including {crit} critical and {high} high severity. "
               f"The overall risk is <b>{E(d['risk_level'])}</b>.")
    if top:
        verdict += f" The most urgent fix is <b>{E(top[0].check_id)} – {E(top[0].title)}</b>."
    try:
        auditor = getpass.getuser()
    except Exception:
        auditor = "unknown"

    sev_rows = "".join(
        f"<tr><td><span class='sev {sev}'>{sev}</span></td><td class='n'>{sev_open[sev][FAIL]}</td>"
        f"<td class='n'>{sev_open[sev][WARN]}</td><td class='n'>{sev_open[sev][FAIL] + sev_open[sev][WARN]}</td></tr>"
        for sev in SEVERITY_ORDER if sev != "INFO")
    phase_groups = {PHASES[k]: v for k, v in d["phases"].items()}
    fix_rows = "".join(
        f"<tr><td class='n'>{i}</td><td>{E(f.check_id)} – {E(f.title)}</td><td><span class='sev {f.severity}'>{f.severity}</span></td>"
        f"<td class='n'>{f.risk_points:g}</td><td><code>{E(f.remediation)}</code></td></tr>"
        for i, f in enumerate(result.priority_fixes(10), 1))
    ok_rows = "".join(
        f"<tr><td><span class='st {f.status}'>{f.status}</span></td><td>{E(f.check_id)}</td><td>{E(f.title)}</td>"
        f"<td>{E(f.detail)}</td></tr>" for f in findings if f.status in (PASS, SKIP))

    drift_html = ""
    if result.drift:
        dr = result.drift
        change = "" if dr["score_change"] is None else f" Compliance score change: <b>{dr['score_change']:+g}</b>."
        if dr.get("risk_change") is not None:
            change += f" Risk score change: <b>{dr['risk_change']:+g}</b>."
        items = ([f"<li><span class='new'>New</span> {E(i)}</li>" for i in dr["new_issues"]] +
                 [f"<li><span class='fixed'>Fixed</span> {E(i)}</li>" for i in dr["fixed"]])
        drift_html = (f"<section class='drift'><h2>6. Changes since the previous audit</h2>"
                      f"<p>Compared with the audit of {E(str(dr['baseline_date']))} (score {E(str(dr['baseline_score']))}).{change}</p>"
                      f"<ul>{''.join(items) or '<li>No new or fixed problems.</li>'}</ul>"
                      f"<p class='note'>{dr['unchanged_issues']} problem(s) unchanged.</p></section>")

    hist_rows = "".join(
        f"<tr><td>{E(str(h['started']))}</td><td class='n'>{'N/A' if h['score'] is None else h['score']}</td>"
        f"<td class='n'>{E(str(h['grade']))}</td><td class='n'>{'-' if h['risk_score'] is None else h['risk_score']}</td>"
        f"<td>{E(str(h['risk_level'] or '-'))}</td><td class='n'>{h['fail']}</td><td class='n'>{h['warn']}</td></tr>"
        for h in reversed(history[-10:]))
    likelihood = ", ".join(f"{k} ×{v}" for k, v in LIKELIHOOD.items())
    if getattr(result, "platform", "linux") == "windows":
        method = ("SysAudit only reads registry values, the local password and audit policy, and the "
                  "status reported by Windows PowerShell cmdlets (firewall, Defender, updates, ports).")
    else:
        method = ("SysAudit only reads configuration files, file permissions, kernel parameters, "
                  "process and socket lists.")

    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SysAudit report – {E(result.target)} – {E(result.started)}</title><style>{CSS}</style></head>
<body><div class="page">
<div class="conf">{E(label)}</div>
<div class="cover"><h1>Security Configuration Audit Report</h1>
<p>{'Windows' if getattr(result, 'platform', 'linux') == 'windows' else 'Linux'} system audit against CIS Benchmark controls, produced by SysAudit {__version__}</p>
<div class="meta"><div><span>Target</span><b>{E(result.target)}</b></div><div><span>Audit date</span><b>{E(result.started)}</b></div>
<div><span>Mode / duration</span><b>{E(result.mode)} · {result.duration:.2f} s</b></div>
<div><span>Run by</span><b>{E(auditor)}@{E(socket.gethostname())}</b></div></div></div>

<section><h2>1. Executive summary</h2>
{f"<p class='abort'>ABORTED: {E(result.aborted)}. This report contains partial results only.</p>" if result.aborted else ""}
<div class="exec"><div class="gauge">{_gauge(d['score'])}<div class="cap">Compliance score<br>Grade {E(d['grade'])}</div></div>
<div class="risk lvl-{E(d['risk_level'])}"><b>{d['risk_score']:g}</b><span>Risk score / 100<br>{E(d['risk_level'])} risk</span></div>
<p class="verdict">{verdict}</p></div>
<div class="kpis"><div><b>{s['total']}</b><span>checks run</span></div><div><b>{rate}</b><span>pass rate</span></div>
<div><b style="color:var(--fail)">{c[FAIL]}</b><span>failed</span></div><div><b style="color:var(--warn)">{c[WARN]}</b><span>warnings</span></div>
<div><b style="color:var(--pass)">{c[PASS]}</b><span>passed</span></div><div><b style="color:var(--skip)">{c[SKIP] + c[ERROR]}</b><span>skipped / error</span></div></div>
</section>

<section><h2>2. Security summary</h2><div class="cols">
<div><h3>Open problems by severity</h3><table><tr><th>Severity</th><th>Fail</th><th>Warn</th><th>Total</th></tr>{sev_rows}</table></div>
<div><h3>Results by attack lifecycle phase</h3>{_group_table(phase_groups, 'Phase')}</div></div>
<h3>Results by category</h3>{_group_table(d['categories'], 'Category')}</section>

<section><h2>3. Compliance mapping</h2>
<p class="note">Each check is mapped to a CIS Benchmark recommendation, its CIS domain and related NIST SP 800-53 Rev. 5 controls.
Compliance % = (pass + half of warnings) ÷ assessed checks.</p>
<h3>CIS Benchmark domains</h3>{_group_table(d['compliance']['cis'], 'CIS domain')}
<h3>NIST SP 800-53 control families</h3>{_group_table(d['compliance']['nist'], 'Family', name_key='name')}</section>

<section><h2>4. Remediation plan (highest risk first)</h2>
{f"<table><tr><th>#</th><th>Problem</th><th>Severity</th><th>Risk</th><th>Recommended fix</th></tr>{fix_rows}</table>" if fix_rows else "<p>No problems to fix.</p>"}
<p class="note">Step-by-step commands are in <code>remediation.md</code> and the review-first script <code>remediation.sh</code> saved next to this report.</p></section>

<section><h2>5. Detailed findings</h2>
<p class="note">{len(problems)} finding(s) that need attention, sorted by risk. Each shows the evidence collected, the impact if it is left unfixed, the recommendation and the compliance references.</p>
{''.join(_finding_card(f) for f in problems) or '<p>No failed or warning checks.</p>'}
<h3>Passed and skipped checks</h3><table><tr><th>Result</th><th>ID</th><th>Check</th><th>Evidence</th></tr>{ok_rows}</table></section>

{drift_html}

<section><h2>{'6' if not drift_html else '7'}. Audit history for {E(result.target)}</h2>
{_history_chart(history)}
{f"<table><tr><th>Date</th><th>Score</th><th>Grade</th><th>Risk</th><th>Level</th><th>Fail</th><th>Warn</th></tr>{hist_rows}</table>" if hist_rows else ""}</section>

<section><h2>Scope, method and disclaimer</h2>
<p><b>Scope:</b> {E(result.target)} ({E(result.mode)} audit). <b>Method:</b> {method} It does not exploit, change or delete anything.</p>
<p><b>Compliance score</b> = weighted share of passed checks (CRITICAL 10, HIGH 7, MEDIUM 4, LOW 2 points; warnings earn half; skipped checks are not counted).
<b>Risk score</b> = sum of risk points of open problems, capped at 100, where risk points = severity points × likelihood ({likelihood}) × 1 for FAIL or 0.5 for WARN.
Risk levels: Low &lt; 15 ≤ Medium &lt; 35 ≤ High &lt; 60 ≤ Critical. Any failed CRITICAL check makes the risk at least High.</p>
<p><b>Legal:</b> This report was produced for an authorised audit only. Unauthorised access to computer material is an offence under the
Computer Crimes Act 1997 (Act 563), Malaysia. Personal data is protected by the PDPA 2010. Share this report only with the system owner.</p></section>
<footer>{E(label)} · Generated by SysAudit {__version__} · GB Squad · IKB31603 Ethical Hacking</footer>
</div></body></html>"""
