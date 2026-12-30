"""Secret & Credential Leak Detector and Redactor (Stage 1 of ShellSense pipeline).

Runs strictly in-memory BEFORE any event hits disk logs or the TUI.
"""

from __future__ import annotations

import math
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


REDACTED_TOKEN = "***REDACTED***"

# Known credential / token prefixes
KNOWN_PREFIX_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{12,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,}\b")),
    ("openai_or_api_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]{4,}){1,2}\b"),
    ),
]

# CLI flags that accept secret values (--flag value, --flag=value, including quoted spaces)
SECRET_CLI_FLAG_RE = re.compile(
    r"(?i)(--(?:token|password|passwd|pwd|api[-_]?key|secret|access[-_]?token|auth[-_]?token|bearer|client[-_]?secret))"
    r"(?:=|\s+)"
    r"(?:(['\"])([^'\"]+)\2|([^\s'\";|&]+))"
)

# curl / http basic auth: -u user:pass or --user user:pass
BASIC_AUTH_FLAG_RE = re.compile(
    r"(?i)(?:^|\s)(-u|--user)(?:=|\s+)(['\"]?)([^\s'\";|&]+:[^\s'\";|&]+)\2"
)

# URL embedded credentials: https://user:pass@host
URL_CRED_RE = re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)")

# Authorization: Bearer <token> or Basic <token>
AUTH_HEADER_RE = re.compile(
    r"(?i)(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([A-Za-z0-9._~+/=-]{6,})"
)

# Inline secret env assignments: AWS_SECRET_ACCESS_KEY=xyz, API_KEY=xyz, PASSWORD=xyz
INLINE_ENV_SECRET_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH)[A-Z0-9_]*)"
    r"=(['\"]?)([^\s'\";|&]+)\2"
)

# Tools that take a password straight after -p, with or without a space
TOOL_PASSWORD_RE = re.compile(
    r"(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n;&|]*?\s-p"
    r"|\bsshpass\b[^\n;&|]*?\s-p[ \t]*"
    r"|\b(?:docker|podman)\s+login\b[^\n;&|]*?\s-p[ \t]*)"
    r"('[^']*'|\"[^\"]*\"|[^\s'\";|&]+)"
)

# Env / stdout exposure commands
ENV_EXPOSURE_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("env_dump", re.compile(r"^\s*(?:sudo\s+)?(?:env|printenv)(?:\s|$)")),
    (
        "secret_env_echo",
        re.compile(
            r"(?i)\becho\s+[^\n]*\$\{?[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|KEY|CRED|AUTH)[A-Z0-9_]*\}?"
        ),
    ),
    (
        "dotenv_read",
        re.compile(
            r"(?i)\b(?:cat|head|tail|less|more|bat|grep|awk|sed)\b[^\n]*?(?:^|[\s/])\.env(?:\.[A-Za-z0-9_-]+)?(?:\s|$)"
        ),
    ),
]

FILE_EXT_RE = re.compile(
    r"\.(?:py|sh|bash|zsh|txt|md|json|jsonl|ya?ml|toml|ini|conf|cfg|log|html|css|js|ts|c|cpp|h|rs|go|tar|gz|zip|xz|so|service)$",
    re.IGNORECASE,
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def _is_probable_path_or_benign(token: str) -> bool:
    """Return True if token looks like a filesystem path, URL, or CLI flag name."""
    if not token:
        return True
    if token.startswith(("/", "./", "../", "~/", "--")):
        return True
    if token.startswith(("http://", "https://", "ssh://", "git://")):
        return True
    if "/" in token and not token.startswith("eyJ"):
        return True
    if "\\" in token:
        return True
    if FILE_EXT_RE.search(token):
        return True
    # Pure lowercase kebab-case identifiers (e.g., long-command-flag-name)
    if re.fullmatch(r"[a-z]+(?:-[a-z]+){2,}", token):
        return True
    return False


@dataclass
class LeakFinding:
    """Single secret or credential leak finding."""

    leak_type: str
    description: str
    entropy: float = 0.0
    redacted: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "leak_type": self.leak_type,
            "description": self.description,
            "entropy": self.entropy,
            "redacted": self.redacted,
        }


@dataclass
class RedactionResult:
    """Result of running secret detection and redaction on a command."""

    redacted_command: str
    has_leak: bool
    alert_title: Optional[str] = None
    findings: List[LeakFinding] = field(default_factory=list)
    max_entropy: float = 0.0
    risk_contribution: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "redacted_command": self.redacted_command,
            "has_leak": self.has_leak,
            "alert_title": self.alert_title,
            "findings": [f.to_dict() for f in self.findings],
            "max_entropy": self.max_entropy,
            "risk_contribution": self.risk_contribution,
        }


class SecretRedactor:
    """Detects and masks secrets/credentials in command strings before logging."""

    def __init__(self, entropy_threshold: float = 4.2, min_token_len: int = 16) -> None:
        self.entropy_threshold = max(0.1, min(8.0, float(entropy_threshold)))
        self.min_token_len = max(4, int(min_token_len))

    def redact_command(self, raw_command: Optional[str]) -> RedactionResult:
        """Scan `raw_command` for secrets, mask them with ***REDACTED***, and return details."""
        if not raw_command:
            return RedactionResult(redacted_command="", has_leak=False)
        raw_command = str(raw_command)

        masked = raw_command
        findings: List[LeakFinding] = []
        seen_types: set[str] = set()
        max_entropy = 0.0

        def add_finding(leak_type: str, description: str, entropy: float = 0.0, redacted: bool = True) -> None:
            nonlocal max_entropy
            if entropy > max_entropy:
                max_entropy = entropy
            key = f"{leak_type}:{description}"
            if key not in seen_types:
                seen_types.add(key)
                findings.append(
                    LeakFinding(
                        leak_type=leak_type,
                        description=description,
                        entropy=entropy,
                        redacted=redacted,
                    )
                )

        # 1. Known key prefixes (ghp_, AKIA, sk-, eyJ, xoxb-)
        for leak_type, pattern in KNOWN_PREFIX_PATTERNS:
            def _prefix_sub(match: re.Match[str], ltype: str = leak_type) -> str:
                val = match.group(0)
                ent = shannon_entropy(val)
                add_finding(ltype, f"Matched known credential prefix ({ltype})", entropy=ent, redacted=True)
                return REDACTED_TOKEN

            masked = pattern.sub(_prefix_sub, masked)

        # 2. Authorization: Bearer / Basic / Token header
        def _auth_sub(match: re.Match[str]) -> str:
            token_val = match.group(2)
            if REDACTED_TOKEN in token_val:
                return match.group(0)
            ent = shannon_entropy(token_val)
            add_finding("auth_header", "Authorization header credential detected", entropy=ent, redacted=True)
            return f"{match.group(1)}{REDACTED_TOKEN}"

        masked = AUTH_HEADER_RE.sub(_auth_sub, masked)

        # 3. URL embedded credentials (https://user:pass@host)
        def _url_cred_sub(match: re.Match[str]) -> str:
            secret = match.group(2)
            if REDACTED_TOKEN in secret:
                return match.group(0)
            ent = shannon_entropy(secret)
            add_finding("url_credential", "Embedded password in URL", entropy=ent, redacted=True)
            return f"{match.group(1)}{REDACTED_TOKEN}{match.group(3)}"

        masked = URL_CRED_RE.sub(_url_cred_sub, masked)

        # 4. Basic auth flag (-u user:pass / --user user:pass)
        def _basic_auth_sub(match: re.Match[str]) -> str:
            cred = match.group(3)
            if REDACTED_TOKEN in cred:
                return match.group(0)
            user_part, _, pass_part = cred.partition(":")
            ent = shannon_entropy(pass_part)
            add_finding("cli_basic_auth", f"Credential pair passed via {match.group(1)}", entropy=ent, redacted=True)
            prefix = match.group(0)[: match.group(0).find(cred)]
            return f"{prefix}{user_part}:{REDACTED_TOKEN}"

        masked = BASIC_AUTH_FLAG_RE.sub(_basic_auth_sub, masked)

        # 5. CLI secret flags (--token, --password, --pwd, --api-key, --secret)
        def _cli_flag_sub(match: re.Match[str]) -> str:
            flag = match.group(1)
            quote = match.group(2) or ""
            val = match.group(3) if match.group(3) is not None else (match.group(4) or "")
            if not val or REDACTED_TOKEN in val:
                return match.group(0)
            ent = shannon_entropy(val)
            add_finding("cli_secret_flag", f"Secret passed via CLI flag {flag}", entropy=ent, redacted=True)
            sep = "=" if f"{flag}=" in match.group(0) else " "
            return f"{flag}{sep}{quote}{REDACTED_TOKEN}{quote}"

        masked = SECRET_CLI_FLAG_RE.sub(_cli_flag_sub, masked)

        # 6. Inline env assignments (API_KEY=..., AWS_SECRET_ACCESS_KEY=...)
        def _inline_env_sub(match: re.Match[str]) -> str:
            var_name = match.group(1)
            quote = match.group(2)
            val = match.group(3)
            if REDACTED_TOKEN in val or val.startswith("$"):
                return match.group(0)
            ent = shannon_entropy(val)
            add_finding("inline_env_secret", f"Secret assigned to {var_name}", entropy=ent, redacted=True)
            return f"{var_name}={quote}{REDACTED_TOKEN}{quote}"

        masked = INLINE_ENV_SECRET_RE.sub(_inline_env_sub, masked)

        # 6b. Passwords passed to mysql, sshpass and docker login
        def _tool_password_sub(match: re.Match[str]) -> str:
            val = match.group(2).strip("'\"")
            if not val or REDACTED_TOKEN in val or val.startswith("$"):
                return match.group(0)
            add_finding("tool_password", "Password passed on the command line", entropy=shannon_entropy(val))
            return f"{match.group(1)}{REDACTED_TOKEN}"

        masked = TOOL_PASSWORD_RE.sub(_tool_password_sub, masked)

        # 7. High-entropy tokens on remaining non-path arguments (16+ chars, entropy > 4.2)
        masked = self._redact_high_entropy_tokens(masked, add_finding)

        # 8. Env / stdout secret exposure patterns (env, printenv, echo $AWS_SECRET..., cat .env)
        for leak_type, pattern in ENV_EXPOSURE_PATTERNS:
            if pattern.search(raw_command):
                add_finding(
                    leak_type,
                    f"Potential secret exposure via {leak_type.replace('_', ' ')}",
                    entropy=0.0,
                    redacted=False,
                )

        has_leak = len(findings) > 0
        risk_contribution = 0
        if has_leak:
            # Literal leaked credentials are critical; exposure commands are high
            has_literal = any(f.redacted for f in findings)
            risk_contribution = 45 if has_literal else 30
            if len(findings) > 1:
                risk_contribution = min(60, risk_contribution + 10)

        return RedactionResult(
            redacted_command=masked,
            has_leak=has_leak,
            alert_title="SECRET LEAK WARNING" if has_leak else None,
            findings=findings,
            max_entropy=max_entropy,
            risk_contribution=risk_contribution,
        )

    def _redact_high_entropy_tokens(self, command: str, add_finding: Any) -> str:
        """Scan arguments for high Shannon entropy tokens and mask them."""
        try:
            tokens = shlex.split(command, posix=True)
        except ValueError:
            tokens = command.split()

        result = command
        for raw_tok in tokens:
            candidates = [raw_tok]
            if "=" in raw_tok and not raw_tok.startswith("="):
                _, _, rhs = raw_tok.partition("=")
                candidates.append(rhs)

            for cand in candidates:
                cleaned = cand.strip("'\",;()")
                if REDACTED_TOKEN in cleaned:
                    continue
                if len(cleaned) < self.min_token_len:
                    continue
                if _is_probable_path_or_benign(cleaned):
                    continue
                ent = shannon_entropy(cleaned)
                if ent > self.entropy_threshold:
                    add_finding(
                        "high_entropy_token",
                        f"High-entropy token ({len(cleaned)} chars, {ent:.2f} bits/char)",
                        entropy=ent,
                        redacted=True,
                    )
                    result = result.replace(cleaned, REDACTED_TOKEN)
        return result

    def redact_env(self, env_snapshot: Optional[Dict[str, str]]) -> Dict[str, str]:
        """Sanitize an environment snapshot so no secret tokens are persisted."""
        if not env_snapshot:
            return {}
        sanitized: Dict[str, str] = {}
        allowed_keys = {"PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "USER", "HOME", "SHELL", "PWD"}
        for k, v in env_snapshot.items():
            if not isinstance(v, str):
                continue
            if k in allowed_keys:
                res = self.redact_command(v)
                sanitized[k] = res.redacted_command
            elif any(s in k.upper() for s in ("SECRET", "TOKEN", "PASS", "KEY", "AUTH")):
                sanitized[k] = REDACTED_TOKEN
            else:
                res = self.redact_command(v)
                sanitized[k] = res.redacted_command
        return sanitized
