"""Bash History & Workflow Recommendation Engine."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.behavior_engine import extract_base_command
from core.redactor import SecretRedactor


@dataclass
class WorkflowSuggestion:
    """Detected repeated multi-command workflow and recommended shell alias/function."""

    sequence: List[str]
    occurrences: int
    suggested_name: str
    suggestion_type: str  # "alias" or "function"
    snippet: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sequence": self.sequence,
            "occurrences": self.occurrences,
            "suggested_name": self.suggested_name,
            "suggestion_type": self.suggestion_type,
            "snippet": self.snippet,
        }


@dataclass
class HistoryAnalysis:
    """Aggregated command statistics, failures, and workflow recommendations."""

    total_commands: int = 0
    top_commands: List[Tuple[str, int]] = field(default_factory=list)
    top_base_commands: List[Tuple[str, int]] = field(default_factory=list)
    failed_commands: List[Dict[str, Any]] = field(default_factory=list)
    workflows: List[WorkflowSuggestion] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_commands": self.total_commands,
            "top_commands": self.top_commands,
            "top_base_commands": self.top_base_commands,
            "failed_commands": self.failed_commands,
            "workflows": [w.to_dict() for w in self.workflows],
        }


def _make_alias_name(cmds: List[str], used: set[str]) -> str:
    joined = "_".join(re.sub(r"[^a-zA-Z0-9]", "", extract_base_command(c))[:4] for c in cmds[:3])
    # Special friendly names for common workflows
    joined_lower = " && ".join(cmds).lower()
    if "git status" in joined_lower and "git push" in joined_lower:
        base = "gpush"
    elif "git add" in joined_lower and "git commit" in joined_lower:
        base = "gac"
    elif "docker build" in joined_lower and "docker run" in joined_lower:
        base = "dbrun"
    elif "pytest" in joined_lower:
        base = "runtests"
    else:
        base = f"wf_{joined}" if joined else "wf_cmd"

    candidate = base
    idx = 2
    while candidate in used:
        candidate = f"{base}{idx}"
        idx += 1
    used.add(candidate)
    return candidate


class HistoryWorkflowAnalyzer:
    """Finds top commands, failed commands, and repeated workflows for alias/function suggestions."""

    def __init__(self, redactor: Optional[SecretRedactor] = None) -> None:
        self.redactor = redactor or SecretRedactor()

    def load_bash_history(self, history_path: Optional[Path] = None, max_lines: int = 1000) -> List[str]:
        """Read and redact lines from ~/.bash_history (supports Bash timestamp lines)."""
        path = history_path or (Path.home() / ".bash_history")
        if not path.exists():
            return []
        try:
            raw_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return []

        commands: List[str] = []
        for line in raw_lines[-max_lines:]:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            red = self.redactor.redact_command(stripped).redacted_command
            commands.append(red)
        return commands

    def analyze(
        self,
        events: Optional[List[Dict[str, Any]]] = None,
        history_commands: Optional[List[str]] = None,
        min_repeat: int = 2,
    ) -> HistoryAnalysis:
        """Analyze logged events and/or bash history commands."""
        events = events or []
        seq_commands: List[str] = []
        failed: List[Dict[str, Any]] = []

        for ev in events:
            cmd = str(ev.get("command", "")).strip()
            if not cmd:
                continue
            seq_commands.append(cmd)
            exit_code = ev.get("exit_code")
            if isinstance(exit_code, int) and exit_code != 0:
                failed.append(
                    {
                        "timestamp": ev.get("timestamp", ""),
                        "command": cmd,
                        "exit_code": exit_code,
                        "cwd": ev.get("cwd", ""),
                    }
                )

        if history_commands:
            for raw_cmd in history_commands:
                cleaned = self.redactor.redact_command(raw_cmd.strip()).redacted_command
                if cleaned:
                    seq_commands.append(cleaned)

        if not seq_commands:
            return HistoryAnalysis()

        full_counts = Counter(seq_commands)
        base_counts = Counter(extract_base_command(c) for c in seq_commands if extract_base_command(c))

        # Detect repeated multi-command n-grams (preferring longer sequences first: 4, 3, 2)
        ngram_counts: Dict[Tuple[str, ...], int] = {}
        for n in (4, 3, 2):
            if len(seq_commands) < n:
                continue
            counts = Counter(tuple(seq_commands[i : i + n]) for i in range(len(seq_commands) - n + 1))
            for seq, cnt in counts.items():
                if cnt >= min_repeat and len(set(seq)) > 1:
                    ngram_counts[seq] = cnt

        # Deduplicate sub-sequences already covered by a higher-length sequence with same count
        sorted_seqs = sorted(ngram_counts.items(), key=lambda kv: (len(kv[0]), kv[1]), reverse=True)
        selected: List[Tuple[Tuple[str, ...], int]] = []
        for seq, cnt in sorted_seqs:
            seq_str = "\n".join(seq)
            if any(seq_str in "\n".join(existing) and existing_cnt >= cnt for existing, existing_cnt in selected):
                continue
            selected.append((seq, cnt))
            if len(selected) >= 8:
                break

        used_names: set[str] = set()
        workflows: List[WorkflowSuggestion] = []
        for seq, cnt in selected:
            cmds = list(seq)
            name = _make_alias_name(cmds, used_names)
            joined = " && ".join(cmds)
            if len(cmds) >= 3 or "'" in joined:
                body = "\n  ".join(cmds)
                snippet = f"{name}() {{\n  {body}\n}}"
                stype = "function"
            else:
                snippet = f"alias {name}='{joined}'"
                stype = "alias"
            workflows.append(
                WorkflowSuggestion(
                    sequence=cmds,
                    occurrences=cnt,
                    suggested_name=name,
                    suggestion_type=stype,
                    snippet=snippet,
                )
            )

        # Also recommend aliases for frequently repeated long single commands (>= 25 chars, >= 3 runs)
        for cmd, cnt in full_counts.most_common(10):
            if cnt >= max(3, min_repeat) and len(cmd) >= 24 and len(workflows) < 10:
                name = _make_alias_name([cmd], used_names)
                safe_cmd = cmd.replace("'", "'\"'\"'")
                workflows.append(
                    WorkflowSuggestion(
                        sequence=[cmd],
                        occurrences=cnt,
                        suggested_name=name,
                        suggestion_type="alias",
                        snippet=f"alias {name}='{safe_cmd}'",
                    )
                )

        return HistoryAnalysis(
            total_commands=len(seq_commands),
            top_commands=full_counts.most_common(10),
            top_base_commands=base_counts.most_common(10),
            failed_commands=failed[-20:],
            workflows=workflows,
        )
