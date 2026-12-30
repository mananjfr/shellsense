"""Explainable Command Risk, Privilege, Payload & Obfuscation Analyzer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple


SENSITIVE_PATHS: List[Tuple[str, str, int]] = [
    (r"/etc/shadow\b", "/etc/shadow", 35),
    (r"/etc/sudoers(?:\.d)?\b", "/etc/sudoers", 35),
    (r"/etc/passwd\b", "/etc/passwd", 25),
    (r"(?:~|/home/[^/\s]+|/root)/\.ssh(?:/|\b)", "~/.ssh/", 30),
    (r"/etc/ssh\b", "/etc/ssh", 25),
    (r"/etc/systemd/system\b", "/etc/systemd/system", 25),
    (r"/etc(?:/|\b)", "/etc", 25),
    (r"/root(?:/|\b)", "/root", 20),
    (r"/boot(?:/|\b)", "/boot", 25),
    (r"/var/log(?:/|\b)", "/var/log", 15),
]

# A single pipe into a shell, or into an interpreter that runs what it reads
_PIPE_INTO_RUNNER = (
    r"(?<!\|)\|(?!\|)\s*(?:sudo(?:\s+-\S+)*\s+)?(?:\S*/)?"
    r"(?:(?:ba|z|da)?sh\b|(?:python[23]?|perl|ruby|node)(?:\s+-)?\s*(?=$|[;&|]))"
)

REMOTE_EXEC_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget|fetch)\b[^\n]*" + _PIPE_INTO_RUNNER + r"|"
    r"\b(?:ba)?sh\s+<\(\s*(?:curl|wget)\b)"
)

DECODE_TO_RUNNER_RE = re.compile(
    r"(?i)\b(?:base64\b[^\n]*(?:-d|--decode)|xxd\s+-r|openssl\s+enc\b[^\n]*-d)\b[^\n]*" + _PIPE_INTO_RUNNER
)

# rm aimed at the whole system or the whole home folder
RM_EVERYTHING_RE = re.compile(
    r"\brm\b[^\n;&|]*\s[\"']?(?:/|~|\$HOME|\$\{HOME\})/?\*?[\"']?(?=\s*(?:$|[;&|])|\s)"
)

FIND_DELETE_RE = re.compile(r"\bfind\b[^\n;&|]*\s(?:-delete\b|-exec\s+rm\b)")
FIND_BROAD_RE = re.compile(r"\bfind\s+(?:/|~|\$HOME|/home|/etc|/var|/usr)/?(?=\s)")

HISTORY_TAMPER_RE = re.compile(
    r"(?:\bhistory\s+-[a-z]*c|\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null|\bHIST(?:FILE)?SIZE=0\b|"
    r"\b(?:rm|shred|truncate)\b[^\n;&|]*\.bash_history)"
)

REVERSE_SHELL_RE = re.compile(
    r"(?i)(?:/dev/(?:tcp|udp)/[0-9a-zA-Z.-]+/\d+|"
    r"\b(?:nc|ncat|netcat)\b[^\n]*(?:\s-e\s|\s-c\s|--exec\b)|"
    r"\bmkfifo\b[^\n]*\b(?:nc|ncat|sh|bash)\b|"
    r"\bpython[23]?\s+-c\s+[^\n]*socket\b)"
)

BASE64_DECODE_RE = re.compile(r"(?i)\bbase64\b[^\n]*(?:-d|--decode|-D)\b")
HEX_OBFUSCATION_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){3,}|(?:\$'\\x[0-9a-fA-F]{2})")
EVAL_EXEC_RE = re.compile(r"(?i)(?:\beval\s+['\"$]|\b(?:python[23]?|perl|ruby)\s+-c\s+['\"])")
RECURSIVE_FLAG_RE = re.compile(r"(?:^|\s)(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)(?:\s|$)")


@dataclass
class RiskFactor:
    """Single explainable risk contribution."""

    points: int
    label: str
    category: str

    def to_dict(self) -> Dict[str, Any]:
        return {"points": self.points, "label": self.label, "category": self.category}

    def format(self) -> str:
        return f"+{self.points} {self.label}"


@dataclass
class RiskAnalysis:
    """Output of command risk scoring."""

    score: int
    severity: str
    factors: List[RiskFactor] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)
    sensitive_paths_hit: List[str] = field(default_factory=list)
    uses_sudo: bool = False
    is_remote_exec: bool = False
    has_payload_obfuscation: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "severity": self.severity,
            "factors": [f.to_dict() for f in self.factors],
            "factor_strings": [f.format() for f in self.factors],
            "categories": self.categories,
            "sensitive_paths_hit": self.sensitive_paths_hit,
            "uses_sudo": self.uses_sudo,
            "is_remote_exec": self.is_remote_exec,
            "has_payload_obfuscation": self.has_payload_obfuscation,
        }


def severity_from_score(score: int) -> str:
    """Map numeric score (0-100) to human-readable severity level."""
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


class RiskEngine:
    """Rule-based explainable command risk engine."""

    def analyze(self, command: str) -> RiskAnalysis:
        """Evaluate command risk and return explicit factor breakdown (0-100)."""
        cmd = (command or "").strip()
        if not cmd:
            return RiskAnalysis(score=0, severity="LOW")

        factors: List[RiskFactor] = []
        categories: set[str] = set()
        sensitive_paths_hit: List[str] = []

        def add(points: int, label: str, category: str) -> None:
            factors.append(RiskFactor(points=points, label=label, category=category))
            categories.add(category)

        # 1. Privilege usage
        uses_sudo = bool(re.search(r"(?:^|[;&|]\s*)(?:sudo|su|doas|pkexec)\b", cmd))
        if uses_sudo:
            add(25, "sudo privilege", "privilege")

        # 2. Recursive operations
        if RECURSIVE_FLAG_RE.search(cmd):
            add(15, "recursive operation", "scope")

        # 3. Sensitive directories & files
        matched_paths: set[str] = set()
        for pattern, display_path, pts in SENSITIVE_PATHS:
            if re.search(pattern, cmd):
                # Avoid double counting /etc if /etc/passwd or /etc/shadow already matched
                if display_path == "/etc" and any(p.startswith("/etc/") for p in matched_paths):
                    continue
                matched_paths.add(display_path)
                sensitive_paths_hit.append(display_path)
                add(pts, f"sensitive directory/file: {display_path}", "sensitive_path")

        # 4. Dangerous permission / destructive commands
        if re.search(r"\bchmod\b[^\n]*\b(?:0?777|a\+rwx|\+s|4[0-7]{3})\b", cmd):
            add(30, "unsafe permission modification (777/setuid)", "destructive")

        if re.search(
            r"\brm\b[^\n]*(?:-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)|(?:-r|--recursive)\s+[^\n]*(?:-f|--force)|(?:-f|--force)\s+[^\n]*(?:-r|--recursive))",
            cmd,
        ):
            if RM_EVERYTHING_RE.search(cmd):
                add(50, "deletes the whole system or home folder (rm -rf)", "destructive")
            else:
                pts = 35 if sensitive_paths_hit else 20
                add(pts, "destructive recursive deletion (rm -rf)", "destructive")

        if FIND_DELETE_RE.search(cmd):
            pts = 50 if FIND_BROAD_RE.search(cmd) else 20
            add(pts, "bulk file deletion (find -delete)", "destructive")

        if HISTORY_TAMPER_RE.search(cmd):
            add(45, "erases or disables command history", "defense_evasion")

        if re.search(r"\b(?:mkfs(?:\.[a-z0-9]+)?|shred|wipefs)\b", cmd) or re.search(
            r"\bdd\b[^\n]*\bof=/dev/", cmd
        ):
            add(45, "low-level disk/device overwrite", "destructive")

        # 5. Remote script execution & reverse shells
        is_remote_exec = bool(REMOTE_EXEC_RE.search(cmd))
        if is_remote_exec:
            add(50, "remote script execution (pipe to shell)", "remote_exec")

        if REVERSE_SHELL_RE.search(cmd):
            add(50, "reverse shell / socket redirection pattern", "reverse_shell")

        # 6. Payload & obfuscation detection
        has_payload_obfuscation = False
        if BASE64_DECODE_RE.search(cmd):
            has_payload_obfuscation = True
            add(25, "base64 decoding", "obfuscation")

        if HEX_OBFUSCATION_RE.search(cmd):
            has_payload_obfuscation = True
            add(25, "hex-escaped payload obfuscation", "obfuscation")

        if EVAL_EXEC_RE.search(cmd):
            has_payload_obfuscation = True
            add(20, "dynamic inline code evaluation", "obfuscation")

        if DECODE_TO_RUNNER_RE.search(cmd):
            has_payload_obfuscation = True
            add(30, "hidden (encoded) text run as a command", "obfuscation")

        if re.search(r"(?i)\b(?:xxd\s+-r|openssl\s+enc\s+-d)\b", cmd):
            has_payload_obfuscation = True
            add(20, "encoded payload decoding", "obfuscation")

        # 7. Persistence / firewall / kernel tampering
        if re.search(r"\b(?:insmod|rmmod|modprobe)\b", cmd):
            add(30, "kernel module manipulation", "persistence")

        if re.search(r"\b(?:crontab|at)\b[^\n]*(?:-e|-l|-r|/)|/etc/cron", cmd):
            add(20, "scheduled task / cron modification", "persistence")

        if re.search(r"\b(?:iptables|ufw|nft)\b[^\n]*(?:flush|-F|disable|ALLOW)", cmd):
            add(25, "firewall rule modification", "defense_evasion")

        if re.search(r">\s*~?/(?:\.bashrc|\.bash_profile|\.profile|\.ssh/authorized_keys)", cmd):
            add(35, "shell startup or SSH authorized_keys modification", "persistence")

        total = min(100, sum(f.points for f in factors))
        return RiskAnalysis(
            score=total,
            severity=severity_from_score(total),
            factors=factors,
            categories=sorted(categories),
            sensitive_paths_hit=sensitive_paths_hit,
            uses_sudo=uses_sudo,
            is_remote_exec=is_remote_exec,
            has_payload_obfuscation=has_payload_obfuscation,
        )
