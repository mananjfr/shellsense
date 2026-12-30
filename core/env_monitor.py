"""Session Environment Baseline & Injection Monitor (PATH, LD_PRELOAD, LD_LIBRARY_PATH)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


SUSPICIOUS_PATH_DIRS = ("/tmp", "/var/tmp", "/dev/shm", ".", "")
INLINE_ENV_ASSIGN_RE = re.compile(
    r"\b(PATH|LD_PRELOAD|LD_LIBRARY_PATH)=(\"[^\"]*\"|'[^']*'|[^\s;|]+)"
)


@dataclass
class EnvDiff:
    """Represents a change in a tracked environment variable."""

    variable: str
    old_value: str
    new_value: str
    reason: str
    risk_points: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "variable": self.variable,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "reason": self.reason,
            "risk_points": self.risk_points,
        }


@dataclass
class EnvAnalysis:
    """Result of environment monitoring for a command event."""

    score: int
    diffs: List[EnvDiff] = field(default_factory=list)
    factors: List[str] = field(default_factory=list)
    path_hijack_detected: bool = False
    ld_injection_detected: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "diffs": [d.to_dict() for d in self.diffs],
            "factors": self.factors,
            "path_hijack_detected": self.path_hijack_detected,
            "ld_injection_detected": self.ld_injection_detected,
        }


class EnvMonitor:
    """Tracks session baseline for PATH, LD_PRELOAD, and LD_LIBRARY_PATH."""

    TRACKED_VARS = ("PATH", "LD_PRELOAD", "LD_LIBRARY_PATH")

    def __init__(self, initial_baseline: Optional[Dict[str, str]] = None) -> None:
        self.baseline: Dict[str, str] = {}
        if initial_baseline:
            for k in self.TRACKED_VARS:
                if k in initial_baseline:
                    self.baseline[k] = initial_baseline[k]
        self.last_seen: Dict[str, str] = dict(self.baseline)

    def analyze(self, command: str, env_snapshot: Optional[Dict[str, str]] = None) -> EnvAnalysis:
        """Analyze env snapshot & inline env assignments against session baseline."""
        current: Dict[str, str] = {}
        if env_snapshot:
            for k in self.TRACKED_VARS:
                if k in env_snapshot and env_snapshot[k] is not None:
                    current[k] = str(env_snapshot[k])

        # Also extract inline assignments like LD_PRELOAD=/tmp/lib.so ./app or export PATH=/tmp:$PATH
        inline_overrides: Dict[str, str] = {}
        for match in INLINE_ENV_ASSIGN_RE.finditer(command or ""):
            var_name = match.group(1)
            val = match.group(2).strip("'\"")
            inline_overrides[var_name] = val

        # Establish baseline on first observation if not set yet
        if not self.baseline and current:
            self.baseline = {k: current.get(k, "") for k in self.TRACKED_VARS}
            self.last_seen = dict(self.baseline)

        diffs: List[EnvDiff] = []
        factors: List[str] = []
        path_hijack = False
        ld_injection = False

        # Check PATH
        effective_path = inline_overrides.get("PATH", current.get("PATH", self.last_seen.get("PATH", "")))
        base_path = self.baseline.get("PATH", "")
        if effective_path:
            entries = [e for e in effective_path.split(":")]
            for idx, entry in enumerate(entries):
                norm = entry.rstrip("/") if entry != "/" else "/"
                if norm in SUSPICIOUS_PATH_DIRS or norm.startswith("/tmp/") or norm.startswith("/dev/shm/"):
                    path_hijack = True
                    pts = 35 if idx == 0 else 25
                    label = (
                        f"PATH hijack: unsafe directory '{entry or '.'}' prepended"
                        if idx == 0
                        else f"PATH contains unsafe directory '{entry or '.'}'"
                    )
                    diffs.append(EnvDiff("PATH", base_path, effective_path, label, pts))
                    factors.append(f"+{pts} {label}")
                    break

            if not path_hijack and base_path and effective_path != base_path and "PATH" in inline_overrides:
                diffs.append(EnvDiff("PATH", base_path, effective_path, "PATH modified inline", 15))
                factors.append("+15 PATH modified from session baseline")
            elif not path_hijack and base_path and current.get("PATH") and current["PATH"] != self.last_seen.get("PATH", base_path):
                old_p = self.last_seen.get("PATH", base_path)
                diffs.append(EnvDiff("PATH", old_p, current["PATH"], "PATH modified in session", 15))
                factors.append("+15 PATH modified in session")

        # Check LD_PRELOAD
        effective_preload = inline_overrides.get(
            "LD_PRELOAD", current.get("LD_PRELOAD", "")
        )
        base_preload = self.baseline.get("LD_PRELOAD", "")
        unsafe_preload = any(
            seg.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "./"))
            for seg in re.split(r"[:\s]+", effective_preload)
        )
        # A library in a temporary folder is suspect even if it was there from the start
        if effective_preload and (effective_preload != base_preload or unsafe_preload):
            ld_injection = True
            pts = 45
            reason = f"LD_PRELOAD injection detected ({effective_preload})"
            diffs.append(EnvDiff("LD_PRELOAD", base_preload, effective_preload, reason, pts))
            factors.append(f"+{pts} {reason}")

        # Check LD_LIBRARY_PATH
        effective_ld_lib = inline_overrides.get(
            "LD_LIBRARY_PATH", current.get("LD_LIBRARY_PATH", "")
        )
        base_ld_lib = self.baseline.get("LD_LIBRARY_PATH", "")
        if effective_ld_lib and effective_ld_lib != base_ld_lib:
            ld_injection = True
            has_tmp = any(
                seg.startswith(("/tmp", "/dev/shm", "."))
                for seg in effective_ld_lib.split(":")
                if seg
            )
            pts = 35 if has_tmp else 25
            reason = f"LD_LIBRARY_PATH modified ({effective_ld_lib})"
            diffs.append(EnvDiff("LD_LIBRARY_PATH", base_ld_lib, effective_ld_lib, reason, pts))
            factors.append(f"+{pts} {reason}")

        if current:
            for k in self.TRACKED_VARS:
                if k in current:
                    self.last_seen[k] = current[k]

        total = min(100, sum(d.risk_points for d in diffs))
        return EnvAnalysis(
            score=total,
            diffs=diffs,
            factors=factors,
            path_hijack_detected=path_hijack,
            ld_injection_detected=ld_injection,
        )
