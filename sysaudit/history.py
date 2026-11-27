"""Audit history: every saved audit stays in its own folder under output/.

This module reads those folders back so users can see how the security of a
machine changes over time and can compare with the latest earlier audit.
"""

import json
import os
from typing import Dict, List, Optional


def load_history(output_dir: str, target: Optional[str] = None,
                 include_aborted: bool = True) -> List[Dict]:
    """Return saved audits, oldest first. Each item is a short summary."""
    items = []
    try:
        names = sorted(os.listdir(output_dir))
    except OSError:  # missing folder, or no permission to open it
        return items
    for name in names:
        path = os.path.join(output_dir, name, "report.json")
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            continue  # skip broken or half-written reports
        if target and data.get("target") != target:
            continue
        if data.get("aborted") and not include_aborted:
            continue
        counts = data.get("counts", {})
        items.append({"name": name, "path": path, "target": data.get("target"),
                      "started": data.get("started"), "score": data.get("score"),
                      "grade": data.get("grade"), "risk_score": data.get("risk_score"),
                      "risk_level": data.get("risk_level"), "aborted": data.get("aborted"),
                      "fail": counts.get("FAIL", 0), "warn": counts.get("WARN", 0),
                      "pass": counts.get("PASS", 0)})
    items.sort(key=lambda i: (i["started"] or "", i["name"]))
    return items


def latest_report(output_dir: str, target: str) -> Optional[str]:
    """Path of the most recent complete (not aborted) audit of this target."""
    items = load_history(output_dir, target, include_aborted=False)
    return items[-1]["path"] if items else None


def trend_text(items: List[Dict]) -> str:
    """Small text trend such as '61.0 -> 66.3 -> 82.5 (improving)'."""
    scores = [i["score"] for i in items if i["score"] is not None]
    if len(scores) < 2:
        return "not enough audits for a trend"
    direction = ("improving" if scores[-1] > scores[0] else
                 "getting worse" if scores[-1] < scores[0] else "no change")
    shown = scores[-6:]
    return " -> ".join(f"{s:g}" for s in shown) + f" ({direction})"


def print_history(output_dir: str, target: Optional[str] = None) -> int:
    items = load_history(output_dir, target)
    if not items:
        print(f"No saved audits found in '{output_dir}'" + (f" for {target}." if target else "."))
        return 0
    print(f"{'Date':<20}{'Target':<18}{'Score':>7}{'Grade':>7}{'Risk':>7}  {'Level':<9}"
          f"{'Fail':>5}{'Warn':>5}{'Pass':>5}  Report folder")
    for i in items:
        score = "N/A" if i["score"] is None else f"{i['score']:g}"
        risk = "-" if i["risk_score"] is None else f"{i['risk_score']:g}"
        note = "  (aborted)" if i["aborted"] else ""
        print(f"{i['started'] or '?':<20}{str(i['target'])[:17]:<18}{score:>7}{i['grade'] or '-':>7}"
              f"{risk:>7}  {str(i['risk_level'] or '-'):<9}{i['fail']:>5}{i['warn']:>5}{i['pass']:>5}"
              f"  {i['name']}{note}")
    by_target = {}
    for i in items:
        if not i["aborted"]:
            by_target.setdefault(i["target"], []).append(i)
    print()
    for tgt, rows in by_target.items():
        print(f"Trend for {tgt}: {trend_text(rows)}")
    return 0
