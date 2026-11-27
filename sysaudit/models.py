"""Data models and the check registry used by every audit module."""

from dataclasses import dataclass, field, asdict
from typing import Callable, Dict, List, Optional, Tuple

# Severity weight is used for the security score (higher = more important).
SEVERITY_WEIGHT = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 2, "INFO": 0}
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# Possible results of one check.
PASS, FAIL, WARN, SKIP, ERROR = "PASS", "FAIL", "WARN", "SKIP", "ERROR"

# Ethical hacking lifecycle phases (used for the attack lifecycle mapping).
PHASES = {
    "recon": "1. Reconnaissance",
    "scan": "2. Scanning & Enumeration",
    "vuln": "3. Vulnerability Analysis (Gaining Access)",
    "persist": "4. Maintaining Access (Persistence)",
    "tracks": "5. Covering Tracks (Log Integrity)",
}


@dataclass
class CheckMeta:
    """Static information about a check (what it is, why it matters)."""
    check_id: str
    title: str
    category: str
    severity: str
    phase: str
    reference: str
    remediation: str
    needs_root: bool = False
    reads: Tuple[str, ...] = ()
    platform: str = "linux"   # "linux" or "windows"
    func: Optional[Callable] = field(default=None, repr=False, compare=False)


@dataclass
class Finding:
    """Result of running one check against the target."""
    check_id: str
    title: str
    category: str
    severity: str
    phase: str
    status: str
    detail: str
    remediation: str
    reference: str
    # Extra context filled in from knowledge.py by the runner
    impact: str = ""
    exposure: str = "local"
    risk_points: float = 0.0
    risk_level: str = "None"
    domain: str = ""
    nist: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return asdict(self)


PLATFORMS = {"linux": "Linux", "windows": "Windows"}

REGISTRY: Dict[str, CheckMeta] = {}


def check(check_id: str, title: str, category: str, severity: str, phase: str,
          reference: str, remediation: str, needs_root: bool = False,
          reads: Tuple[str, ...] = (), platform: str = "linux"):
    """Decorator that registers an audit check function in REGISTRY.

    The decorated function receives a Collector and must return a tuple
    (status, detail).
    """
    if severity not in SEVERITY_WEIGHT:
        raise ValueError(f"Unknown severity {severity} for {check_id}")
    if phase not in PHASES:
        raise ValueError(f"Unknown phase {phase} for {check_id}")
    if platform not in PLATFORMS:
        raise ValueError(f"Unknown platform {platform} for {check_id}")

    def wrapper(func: Callable) -> Callable:
        if check_id in REGISTRY:
            raise ValueError(f"Duplicate check id {check_id}")
        REGISTRY[check_id] = CheckMeta(check_id, title, category, severity, phase,
                                       reference, remediation, needs_root, reads, platform, func)
        return func
    return wrapper


def select_checks(categories: Optional[List[str]] = None,
                  skip: Optional[List[str]] = None,
                  only_ids: Optional[List[str]] = None,
                  platform: Optional[str] = "linux") -> List[CheckMeta]:
    """Filter the registry by platform, category and check id (stable order).

    platform=None returns checks of every platform (used by --list-checks).
    """
    cats = {c.lower() for c in categories} if categories else None
    skips = {s.lower() for s in skip} if skip else set()
    ids = {i.upper() for i in only_ids} if only_ids else None
    chosen = []
    for meta in sorted(REGISTRY.values(), key=lambda m: m.check_id):
        if platform and meta.platform != platform:
            continue
        if cats and meta.category not in cats:
            continue
        if meta.category in skips or meta.check_id.lower() in skips:
            continue
        if ids and meta.check_id not in ids:
            continue
        chosen.append(meta)
    return chosen
