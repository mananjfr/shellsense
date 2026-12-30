"""System Impact Correlator: service changes, user/privilege ops, and procfs indicators."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SERVICE_CMD_RE = re.compile(
    r"\b(?:systemctl|service|svcadm|rc-service)\s+(?:start|stop|restart|reload|enable|disable|mask|daemon-reload)\b"
)
SSHD_RE = re.compile(r"\bsshd\b|/etc/ssh/sshd_config\b")
# Only when run as a command, so reading /etc/passwd or "man passwd" does not count
ACCOUNT_MOD_RE = re.compile(
    r"(?:^|[;&|(]\s*)(?:(?:sudo|doas)(?:\s+-\S+)*\s+)?(?:\S*/)?"
    r"(?:useradd|usermod|userdel|groupadd|adduser|deluser|passwd|visudo|chsh)(?=$|[\s;&|)])"
)
PROCESS_KILL_RE = re.compile(r"\b(?:kill|pkill|killall)\b")
MOUNT_RE = re.compile(r"\b(?:mount|umount|losetup)\b")
CONTAINER_PRIV_RE = re.compile(r"\bdocker\b[^\n]*(?:--privileged|-v\s+/:/|--pid=host|--net=host)")


@dataclass
class SystemImpactAnalysis:
    """Result of correlating a command with system/service/procfs impact."""

    score: int = 0
    impacts: List[str] = field(default_factory=list)
    factors: List[str] = field(default_factory=list)
    procfs_snapshot: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "impacts": self.impacts,
            "factors": self.factors,
            "procfs_snapshot": self.procfs_snapshot,
        }


def read_procfs_indicators(pid: Optional[int] = None) -> Dict[str, Any]:
    """Collect lightweight procfs indicators on Linux (safe no-op on non-Linux)."""
    indicators: Dict[str, Any] = {}
    loadavg_path = Path("/proc/loadavg")
    if loadavg_path.exists():
        try:
            parts = loadavg_path.read_text(encoding="utf-8", errors="ignore").split()
            if parts:
                indicators["load_1m"] = float(parts[0])
        except (OSError, ValueError):
            pass

    if pid and pid > 0:
        status_path = Path(f"/proc/{pid}/status")
        if status_path.exists():
            try:
                for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith(("Name:", "Uid:", "PPid:", "Threads:")):
                        k, _, v = line.partition(":")
                        indicators[f"proc_{k.lower()}"] = v.strip()
            except OSError:
                pass
        exe_path = Path(f"/proc/{pid}/exe")
        if exe_path.exists():
            try:
                indicators["proc_exe"] = os.readlink(exe_path)
            except OSError:
                pass
    return indicators


class SystemImpactCorrelator:
    """Correlates commands with process, service, account, and procfs changes."""

    def analyze(self, command: str, pid: Optional[int] = None, probe_procfs: bool = True) -> SystemImpactAnalysis:
        cmd = (command or "").strip()
        if not cmd:
            return SystemImpactAnalysis()

        impacts: List[str] = []
        factors: List[str] = []
        points = 0

        checks: List[Tuple[re.Pattern[str], str, int, str]] = [
            (SERVICE_CMD_RE, "service_lifecycle", 25, "systemd/service state modification"),
            (SSHD_RE, "sshd_surface", 30, "SSH daemon or sshd_config interaction"),
            (ACCOUNT_MOD_RE, "account_change", 35, "local user/group/sudoers modification"),
            (PROCESS_KILL_RE, "process_termination", 15, "process termination signal"),
            (MOUNT_RE, "filesystem_mount", 20, "filesystem mount/unmount operation"),
            (CONTAINER_PRIV_RE, "privileged_container", 40, "privileged container escape surface"),
        ]

        for pattern, impact_tag, pts, label in checks:
            if pattern.search(cmd):
                impacts.append(impact_tag)
                points += pts
                factors.append(f"+{pts} {label}")

        proc_info = read_procfs_indicators(pid) if probe_procfs else {}
        if proc_info.get("proc_uid"):
            uid_parts = proc_info["proc_uid"].split()
            if uid_parts and uid_parts[0] == "0":
                impacts.append("root_euid")
                points += 15
                factors.append("+15 executed under root UID (procfs)")

        return SystemImpactAnalysis(
            score=min(100, points),
            impacts=impacts,
            factors=factors,
            procfs_snapshot=proc_info,
        )
