"""Runs the selected checks, scores the results, rates the risk and compares audits."""

import json
import time
from typing import Dict, List, Optional

from .collector import CollectorError
from .knowledge import LIKELIHOOD, NIST_FAMILIES, info
from .models import (CheckMeta, Finding, SEVERITY_WEIGHT, SEVERITY_ORDER,
                     PHASES, PASS, FAIL, WARN, SKIP, ERROR)

STATUS_FACTOR = {FAIL: 1.0, WARN: 0.5}
RISK_LEVELS = [(60, "Critical"), (35, "High"), (15, "Medium"), (0.01, "Low")]


def finding_risk(severity: str, status: str, exposure: str):
    """Risk points (0-10) for ONE finding = severity points x likelihood x status factor.

    Example: a HIGH (7) problem that is reachable over the network (x1.0) and
    FAILED (x1.0) is worth 7 risk points. The same problem needing a local
    account (x0.7) as a WARN (x0.5) is worth 2.45 points.
    """
    points = SEVERITY_WEIGHT[severity] * LIKELIHOOD.get(exposure, 0.7) * STATUS_FACTOR.get(status, 0)
    points = round(points, 2)
    if points >= 8:
        level = "Critical"
    elif points >= 5:
        level = "High"
    elif points >= 2.5:
        level = "Medium"
    elif points > 0:
        level = "Low"
    else:
        level = "None"
    return points, level


class AuditResult:
    def __init__(self, target: str, mode: str, platform: str = "linux"):
        self.target, self.mode, self.platform = target, mode, platform
        self.findings: List[Finding] = []
        self.started = time.strftime("%Y-%m-%d %H:%M:%S")
        self.duration = 0.0
        self.aborted: Optional[str] = None
        self.drift: Optional[Dict] = None

    # ---------- compliance score (how much is configured correctly) ----------
    def score(self) -> Optional[float]:
        """Weighted compliance score: PASS earns full weight, WARN half, FAIL 0.

        SKIP/ERROR/INFO checks are left out, so a machine is not punished for
        a service it does not have.
        """
        earned = possible = 0.0
        for f in self.findings:
            weight = SEVERITY_WEIGHT[f.severity]
            if weight == 0 or f.status in (SKIP, ERROR):
                continue
            possible += weight
            earned += weight if f.status == PASS else weight / 2 if f.status == WARN else 0
        return round(100 * earned / possible, 1) if possible else None

    def grade(self) -> str:
        s = self.score()
        if s is None:
            return "N/A"
        for limit, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
            if s >= limit:
                return letter
        return "F"

    def score_text(self) -> str:
        s = self.score()
        return "N/A (no scored checks completed)" if s is None else f"{s}/100 (Grade {self.grade()})"

    # ---------- risk score (how dangerous the open problems are) ----------
    def risk_score(self) -> float:
        """Overall risk = sum of every problem's risk points, capped at 100."""
        return round(min(100.0, sum(f.risk_points for f in self.findings)), 1)

    def risk_level(self) -> str:
        score = self.risk_score()
        level = next((name for limit, name in RISK_LEVELS if score >= limit), "None")
        # One open CRITICAL problem is serious on its own, whatever the total.
        if any(f.severity == "CRITICAL" and f.status == FAIL for f in self.findings) \
                and level in ("None", "Low", "Medium"):
            level = "High"
        return level

    # ---------- summaries ----------
    def counts(self) -> Dict[str, int]:
        out = {k: 0 for k in (PASS, FAIL, WARN, SKIP, ERROR)}
        for f in self.findings:
            out[f.status] += 1
        return out

    def summary(self) -> Dict:
        c = self.counts()
        assessed = c[PASS] + c[FAIL] + c[WARN]
        return {"total": len(self.findings), "assessed": assessed,
                "pass_rate": round(100 * c[PASS] / assessed, 1) if assessed else None,
                "problems": c[FAIL] + c[WARN]}

    def severity_breakdown(self) -> Dict[str, Dict[str, int]]:
        """Open problems per severity: {'HIGH': {'FAIL': 2, 'WARN': 1}, ...}"""
        out = {s: {FAIL: 0, WARN: 0} for s in SEVERITY_ORDER}
        for f in self.findings:
            if f.status in (FAIL, WARN):
                out[f.severity][f.status] += 1
        return out

    def _group(self, key) -> Dict[str, Dict]:
        groups: Dict[str, Dict] = {}
        for f in self.findings:
            for name in key(f):
                g = groups.setdefault(name, {"total": 0, PASS: 0, FAIL: 0, WARN: 0, SKIP: 0, ERROR: 0})
                g["total"] += 1
                g[f.status] += 1
        for g in groups.values():
            assessed = g[PASS] + g[FAIL] + g[WARN]
            g["compliance"] = round(100 * (g[PASS] + 0.5 * g[WARN]) / assessed, 1) if assessed else None
        return groups

    def category_summary(self) -> Dict[str, Dict]:
        return dict(sorted(self._group(lambda f: [f.category]).items()))

    def phase_summary(self) -> Dict[str, Dict]:
        groups = self._group(lambda f: [f.phase])
        return {k: groups[k] for k in PHASES if k in groups}

    def compliance_summary(self) -> Dict[str, Dict]:
        """Compliance per CIS Benchmark domain and per NIST SP 800-53 control family."""
        cis = dict(sorted(self._group(lambda f: [f.domain]).items()))
        nist = self._group(lambda f: sorted({n.split("-")[0] for n in f.nist}))
        nist = {fam: dict(nist[fam], name=NIST_FAMILIES.get(fam, fam)) for fam in sorted(nist)}
        return {"cis": cis, "nist": nist}

    def priority_fixes(self, limit: int = 5) -> List[Finding]:
        """Highest risk first, then severity, FAIL before WARN."""
        bad = [f for f in self.findings if f.status in (FAIL, WARN)]
        bad.sort(key=lambda f: (-f.risk_points, SEVERITY_ORDER.index(f.severity), f.status != FAIL))
        return bad[:limit]

    def to_dict(self) -> Dict:
        return {
            "tool": "SysAudit", "target": self.target, "mode": self.mode,
            "platform": self.platform,
            "started": self.started, "duration_seconds": round(self.duration, 2),
            "aborted": self.aborted, "score": self.score(), "grade": self.grade(),
            "risk_score": self.risk_score(), "risk_level": self.risk_level(),
            "counts": self.counts(), "summary": self.summary(),
            "severity_breakdown": self.severity_breakdown(),
            "categories": self.category_summary(), "phases": self.phase_summary(),
            "compliance": self.compliance_summary(), "drift": self.drift,
            "priority": [f.check_id for f in self.priority_fixes()],
            "findings": [f.to_dict() for f in self.findings],
        }


def run_checks(collector, checks: List[CheckMeta], kill_switch, target: str, mode: str,
               progress=None, max_runtime: Optional[float] = None) -> AuditResult:
    result = AuditResult(target, mode, getattr(collector, "platform", "linux"))
    start = time.time()
    root = collector.is_root()
    for index, meta in enumerate(checks, 1):
        if max_runtime is not None and time.time() - start > max_runtime:
            kill_switch.trigger(f"max runtime of {max_runtime}s reached")
        if kill_switch.triggered:
            result.aborted = kill_switch.reason
            break
        if meta.needs_root and not root:
            status, detail = SKIP, "Requires root privileges (run with sudo for full coverage)"
        else:
            try:
                status, detail = meta.func(collector)
            except CollectorError as exc:
                status, detail = SKIP, f"Could not read data: {exc}"
            except Exception as exc:  # one broken check must not crash the whole audit
                status, detail = ERROR, f"{type(exc).__name__}: {exc}"
        know = info(meta.check_id)
        points, level = finding_risk(meta.severity, status, know["exposure"])
        finding = Finding(meta.check_id, meta.title, meta.category, meta.severity,
                          meta.phase, status, detail, meta.remediation, meta.reference,
                          impact=know["impact"], exposure=know["exposure"],
                          risk_points=points, risk_level=level,
                          domain=know["domain"], nist=list(know["nist"]))
        result.findings.append(finding)
        if progress:
            progress(index, len(checks), finding)
    result.duration = time.time() - start
    return result


def compare_baseline(result: AuditResult, baseline_path: str) -> Dict:
    """Configuration drift detection against an earlier JSON report."""
    with open(baseline_path, encoding="utf-8") as handle:
        old = json.load(handle)
    old_status = {f["check_id"]: f["status"] for f in old.get("findings", [])}
    new_score, old_score = result.score(), old.get("score")
    old_risk = old.get("risk_score")
    drift = {"baseline": baseline_path, "baseline_date": old.get("started"),
             "baseline_score": old_score, "baseline_risk": old_risk,
             "score_change": round(new_score - old_score, 1)
             if new_score is not None and old_score is not None else None,
             "risk_change": round(result.risk_score() - old_risk, 1) if old_risk is not None else None,
             "new_issues": [], "fixed": [], "unchanged_issues": 0}
    for f in result.findings:
        before = old_status.get(f.check_id)
        bad_now = f.status in (FAIL, WARN)
        bad_before = before in (FAIL, WARN)
        if bad_now and not bad_before:
            drift["new_issues"].append(f"{f.check_id} {f.title} ({before or 'new check'} -> {f.status})")
        elif bad_before and f.status == PASS:
            drift["fixed"].append(f"{f.check_id} {f.title} ({before} -> PASS)")
        elif bad_now and bad_before:
            drift["unchanged_issues"] += 1
    result.drift = drift
    return drift
