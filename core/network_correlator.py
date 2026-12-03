"""Network & Outbound Connection Correlator (procfs, ss, getent, and command parser)."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


NETWORK_COMMANDS = {
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "ssh",
    "scp",
    "rsync",
    "socat",
    "telnet",
    "sftp",
    "ftp",
}

SUSPICIOUS_PORTS = {4444, 1337, 8080, 31337, 9001, 5555, 6666, 6667, 1234, 9999}
STANDARD_PORTS = {21, 22, 25, 53, 80, 110, 143, 443, 587, 873, 993, 995}

URL_RE = re.compile(r"(https?|ftp|ssh|rsync)://([^\s'\"/]+)(?::(\d+))?([^\s'\"]*)?", re.IGNORECASE)
IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
PIPE_TO_SHELL_RE = re.compile(r"(?i)\|\s*(?:sudo\s+)?(?:ba)?sh\b")


def is_ip_literal(host: str) -> bool:
    """Return True if host is an IPv4 or IPv6 literal address."""
    if not host:
        return False
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _decode_proc_hex_ip(hex_ip: str) -> str:
    """Decode little-endian 32-bit hex IP from /proc/net/tcp into dotted IPv4."""
    if len(hex_ip) == 8:
        raw = bytes.fromhex(hex_ip)
        return ".".join(str(b) for b in reversed(raw))
    return hex_ip


def read_proc_sockets_for_pid(pid: Optional[int]) -> List[Dict[str, Any]]:
    """Correlate a PID's open socket inodes in /proc/<PID>/fd with /proc/net/tcp."""
    if not pid or pid <= 0 or not Path(f"/proc/{pid}/fd").exists():
        return []

    inodes: set[str] = set()
    try:
        for entry in Path(f"/proc/{pid}/fd").iterdir():
            try:
                target = os.readlink(entry)
                if target.startswith("socket:[") and target.endswith("]"):
                    inodes.add(target[8:-1])
            except OSError:
                continue
    except OSError:
        return []

    if not inodes:
        return []

    results: List[Dict[str, Any]] = []
    tcp_path = Path("/proc/net/tcp")
    if not tcp_path.exists():
        return results

    try:
        lines = tcp_path.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
        for line in lines:
            parts = line.split()
            if len(parts) < 10:
                continue
            rem_addr = parts[2]
            inode = parts[9]
            if inode not in inodes:
                continue
            rem_ip_hex, _, rem_port_hex = rem_addr.partition(":")
            rem_ip = _decode_proc_hex_ip(rem_ip_hex)
            rem_port = int(rem_port_hex, 16)
            if rem_ip == "0.0.0.0" and rem_port == 0:
                continue
            results.append(
                {
                    "ip": rem_ip,
                    "port": rem_port,
                    "protocol": "tcp",
                    "pid": pid,
                    "source": "procfs",
                }
            )
    except OSError:
        pass
    return results


def query_ss_for_pid(pid: Optional[int]) -> List[Dict[str, Any]]:
    """Query `ss -tunap` for active sockets matching `pid`."""
    if not pid or pid <= 0 or not shutil.which("ss"):
        return []
    try:
        proc = subprocess.run(
            ["ss", "-tunap"],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        if proc.returncode != 0:
            return []
        matches: List[Dict[str, Any]] = []
        pid_marker = f"pid={pid},"
        pid_marker_alt = f"pid={pid})"
        for line in proc.stdout.splitlines():
            if pid_marker not in line and pid_marker_alt not in line:
                continue
            cols = line.split()
            if len(cols) < 6:
                continue
            proto = cols[0].lower()
            peer = cols[5]
            host, _, port_str = peer.rpartition(":")
            host = host.strip("[]")
            port = int(port_str) if port_str.isdigit() else 0
            if host and host != "*":
                matches.append(
                    {
                        "ip": host if is_ip_literal(host) else "",
                        "domain": "" if is_ip_literal(host) else host,
                        "port": port,
                        "protocol": proto,
                        "pid": pid,
                        "source": "ss",
                    }
                )
        return matches
    except (OSError, subprocess.SubprocessError):
        return []


def resolve_host(host: str) -> str:
    """Resolve hostname using `getent hosts` first, falling back to socket.getaddrinfo."""
    if not host:
        return ""
    if is_ip_literal(host):
        return host.strip("[]")

    if shutil.which("getent"):
        try:
            proc = subprocess.run(
                ["getent", "hosts", host],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                first_line = proc.stdout.strip().splitlines()[0]
                resolved_ip = first_line.split()[0]
                if is_ip_literal(resolved_ip):
                    return resolved_ip
        except (OSError, subprocess.SubprocessError):
            pass

    try:
        info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        if info:
            return str(info[0][4][0])
    except OSError:
        pass
    return ""


@dataclass
class NetworkConnection:
    """Correlated outbound/listening network endpoint."""

    ip: str
    domain: str
    port: int
    protocol: str
    pid: Optional[int]
    source: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "domain": self.domain,
            "port": self.port,
            "protocol": self.protocol,
            "pid": self.pid,
            "source": self.source,
        }


@dataclass
class NetworkAnalysis:
    """Result of network & outbound connection correlation."""

    is_network_command: bool
    score: int = 0
    connections: List[NetworkConnection] = field(default_factory=list)
    factors: List[str] = field(default_factory=list)
    raw_ip_destination: bool = False
    non_standard_port: bool = False
    pipe_to_shell: bool = False
    post_sensitive_access: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_network_command": self.is_network_command,
            "score": self.score,
            "connections": [c.to_dict() for c in self.connections],
            "factors": self.factors,
            "raw_ip_destination": self.raw_ip_destination,
            "non_standard_port": self.non_standard_port,
            "pipe_to_shell": self.pipe_to_shell,
            "post_sensitive_access": self.post_sensitive_access,
        }


class NetworkCorrelator:
    """Correlates network commands with active PID sockets or command-parsed endpoints."""

    def __init__(self, c_helper_path: Optional[Path] = None, sensitive_window_sec: float = 120.0) -> None:
        self.c_helper_path = c_helper_path
        self.sensitive_window_sec = sensitive_window_sec
        self.last_sensitive_access_ts: Optional[float] = None
        self.last_sensitive_path: str = ""

    def record_sensitive_access(self, paths: List[str], ts: Optional[float] = None) -> None:
        """Record timestamp of recent sensitive file/directory read."""
        if paths:
            self.last_sensitive_access_ts = ts if ts is not None else time.time()
            self.last_sensitive_path = paths[0]

    @staticmethod
    def is_network_capable(command: str) -> bool:
        """Return True if the command invokes a network-capable tool."""
        cmd = (command or "").strip()
        if not cmd:
            return False
        if re.search(r"\bpython[23]?\s+-m\s+http\.server\b", cmd):
            return True
        # Check command tokens across pipes/chains (ignoring sudo/env prefixes)
        segments = re.split(r"[|;&]+", cmd)
        for seg in segments:
            try:
                parts = shlex.split(seg.strip())
            except ValueError:
                parts = seg.strip().split()
            for tok in parts:
                if "=" in tok and not tok.startswith("-"):
                    continue
                if tok in {"sudo", "env", "nohup", "timeout", "time"}:
                    continue
                base = os.path.basename(tok)
                if base in NETWORK_COMMANDS:
                    return True
                break
        return False

    def _query_c_helper(self, pid: Optional[int]) -> List[Dict[str, Any]]:
        if not pid or not self.c_helper_path or not self.c_helper_path.exists():
            return []
        try:
            proc = subprocess.run(
                [str(self.c_helper_path), "--sockets", str(pid)],
                capture_output=True,
                text=True,
                timeout=1.0,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                if isinstance(data, list):
                    return data
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            pass
        return []

    def parse_command_targets(
        self,
        command: str,
        pid: Optional[int] = None,
        resolve: bool = True,
    ) -> List[NetworkConnection]:
        """Fallback parser extracting host, port, and protocol from a network command string."""
        connections: List[NetworkConnection] = []
        seen: set[Tuple[str, str, int, str]] = set()

        def add_conn(host: str, port: int, proto: str) -> None:
            host = host.strip("[]")
            if not host:
                return
            if not isinstance(port, int) or port < 0 or port > 65535:
                port = 0
            if is_ip_literal(host):
                ip = host
                domain = ""
            else:
                domain = host
                ip = resolve_host(host) if resolve else ""
            key = (ip, domain, port, proto)
            if key not in seen:
                seen.add(key)
                connections.append(
                    NetworkConnection(
                        ip=ip or "unresolved",
                        domain=domain,
                        port=port,
                        protocol=proto,
                        pid=pid,
                        source="command_parser",
                    )
                )

        # 1. URLs (http://, https://, ftp://, ssh://)
        for m in URL_RE.finditer(command):
            scheme = m.group(1).lower()
            raw_host = m.group(2)
            # Strip user@ if present
            if "@" in raw_host:
                raw_host = raw_host.split("@", 1)[1]
            try:
                parsed = urlparse(f"{scheme}://{raw_host}")
                host = parsed.hostname or raw_host.split(":")[0]
                parsed_port = parsed.port
            except ValueError:
                host = raw_host.split(":")[0]
                parsed_port = None
            port_str = m.group(3)
            default_port = {"https": 443, "http": 80, "ftp": 21, "ssh": 22, "rsync": 873}.get(scheme, 80)
            if port_str and port_str.isdigit():
                cand_port = int(port_str)
                port = cand_port if 1 <= cand_port <= 65535 else default_port
            elif parsed_port and 1 <= parsed_port <= 65535:
                port = parsed_port
            else:
                port = default_port
            add_conn(host, port, "tcp")

        # 2. python -m http.server [port]
        http_srv = re.search(r"\bpython[23]?\s+-m\s+http\.server(?:\s+(\d+))?", command)
        if http_srv:
            port = int(http_srv.group(1)) if http_srv.group(1) else 8000
            add_conn("0.0.0.0", port, "tcp-listen")

        # 3. nc / ncat / netcat / telnet <host> <port>
        nc_match = re.search(
            r"\b(?:nc|ncat|netcat|telnet)\b([^\n|;&]*)", command
        )
        if nc_match:
            args_str = nc_match.group(1)
            try:
                args = shlex.split(args_str)
            except ValueError:
                args = args_str.split()
            proto = "udp" if "-u" in args else "tcp"
            positional: List[str] = []
            skip_next = False
            for tok in args:
                if skip_next:
                    skip_next = False
                    continue
                if tok in {"-p", "-s", "-w", "-e", "-c", "-i"}:
                    skip_next = True
                    continue
                if tok.startswith("-"):
                    continue
                positional.append(tok)
            if len(positional) >= 2 and positional[1].isdigit():
                add_conn(positional[0], int(positional[1]), proto)
            elif len(positional) == 1 and positional[0].isdigit():
                add_conn("0.0.0.0", int(positional[0]), f"{proto}-listen")

        # 4. ssh / scp / rsync ([user@]host[:path])
        ssh_match = re.search(r"\b(ssh|scp|rsync|sftp)\b([^\n|;&]*)", command)
        if ssh_match and not connections:
            tool = ssh_match.group(1)
            rest = ssh_match.group(2)
            try:
                args = shlex.split(rest)
            except ValueError:
                args = rest.split()
            port = 873 if tool == "rsync" else 22
            for idx, tok in enumerate(args):
                if tok in {"-p", "-P"} and idx + 1 < len(args) and args[idx + 1].isdigit():
                    port = int(args[idx + 1])
            for tok in args:
                if tok.startswith("-"):
                    continue
                if "@" in tok or ":" in tok:
                    candidate = tok.split("@")[-1].split(":")[0]
                    if candidate and not candidate.startswith("/"):
                        add_conn(candidate, port, "tcp")
                        break
                elif tool in {"ssh", "sftp"} and not tok.isdigit() and not tok.startswith("/"):
                    add_conn(tok, port, "tcp")
                    break

        # 5. Any bare IPv4 address if nothing parsed yet
        if not connections:
            for ip_m in IPV4_RE.finditer(command):
                add_conn(ip_m.group(1), 0, "tcp")

        return connections

    def analyze(
        self,
        command: str,
        pid: Optional[int] = None,
        now_ts: Optional[float] = None,
        resolve: bool = True,
        live_probe: bool = True,
    ) -> NetworkAnalysis:
        """Correlate network command with live sockets / parsed targets and score risks."""
        if not self.is_network_capable(command):
            return NetworkAnalysis(is_network_command=False)

        now = now_ts if now_ts is not None else time.time()
        connections: List[NetworkConnection] = []

        # Attempt live PID correlation (C helper -> procfs -> ss) if live_probe enabled
        if live_probe and pid:
            raw_live = self._query_c_helper(pid) or read_proc_sockets_for_pid(pid) or query_ss_for_pid(pid)
            for item in raw_live:
                connections.append(
                    NetworkConnection(
                        ip=str(item.get("ip", "")),
                        domain=str(item.get("domain", "")),
                        port=int(item.get("port", 0)),
                        protocol=str(item.get("protocol", "tcp")),
                        pid=pid,
                        source=str(item.get("source", "procfs")),
                    )
                )

        # Fallback command parser when short-lived command already exited
        if not connections:
            connections = self.parse_command_targets(command, pid=pid, resolve=resolve)

        factors: List[str] = []
        points = 0
        raw_ip_dest = False
        non_std_port = False
        pipe_to_shell = bool(PIPE_TO_SHELL_RE.search(command))
        post_sensitive = False

        for conn in connections:
            if not conn.domain and conn.ip not in {"", "0.0.0.0", "127.0.0.1", "::1", "unresolved"}:
                raw_ip_dest = True
            if conn.port and (conn.port in SUSPICIOUS_PORTS or conn.port not in STANDARD_PORTS):
                # Allow 8000 for python http.server unless flagged
                non_std_port = True

        if raw_ip_dest:
            points += 30
            factors.append("+30 raw IP destination (no domain)")

        if non_std_port:
            ports_str = ", ".join(str(c.port) for c in connections if c.port and c.port not in STANDARD_PORTS)
            points += 25
            factors.append(f"+25 non-standard port ({ports_str})")

        if pipe_to_shell:
            points += 35
            factors.append("+35 outbound download piped directly to shell")

        if (
            self.last_sensitive_access_ts is not None
            and 0 <= (now - self.last_sensitive_access_ts) <= self.sensitive_window_sec
        ):
            post_sensitive = True
            points += 30
            factors.append(
                f"+30 outbound transfer shortly after accessing {self.last_sensitive_path}"
            )

        if connections and points == 0:
            points = 10
            factors.append("+10 standard outbound network activity")

        return NetworkAnalysis(
            is_network_command=True,
            score=min(100, points),
            connections=connections,
            factors=factors,
            raw_ip_destination=raw_ip_dest,
            non_standard_port=non_std_port,
            pipe_to_shell=pipe_to_shell,
            post_sensitive_access=post_sensitive,
        )
