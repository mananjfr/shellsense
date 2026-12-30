#!/usr/bin/env bash
# ShellSense 2.0 Non-Intrusive Bash Hook
# Captures command text, exit code, cwd, timestamp, PID, and sensitive env vars
# and streams events to the local ShellSense collector (redacted in memory before logging).

# Guard against double-sourcing or non-interactive shells
[[ -z "${BASH_VERSION:-}" ]] && return 0
[[ $- != *i* ]] && return 0
[[ -n "${__SHELLSENSE_HOOK_LOADED:-}" ]] && return 0
export __SHELLSENSE_HOOK_LOADED=1

SHELLSENSE_ROOT="${SHELLSENSE_HOME:-$HOME/.shellsense}"
SHELLSENSE_REPO_DIR="${SHELLSENSE_REPO_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
if [[ -z "${SHELLSENSE_PYTHON:-}" ]]; then
    if [[ -x "${SHELLSENSE_ROOT}/venv/bin/python3" ]]; then
        SHELLSENSE_PYTHON="${SHELLSENSE_ROOT}/venv/bin/python3"
    else
        SHELLSENSE_PYTHON="python3"
    fi
fi

__shellsense_first_cmd=""   # first simple command seen by the DEBUG trap (fallback only)
__shellsense_armed=0         # 1 from the moment a typed line starts until the next prompt
__shellsense_last_num=""     # history number of the last line already handled
__shellsense_ready=0

# PS0 is expanded once, only when a typed line is about to run. The array
# subscript is arithmetic, so it sets the flag in the current shell and prints nothing.
PS0="${PS0:-}"'${__shellsense_ps0[__shellsense_armed=1,0]-}'

# Ignoring duplicates would stop the history number advancing on a repeated
# command, so keep only the "ignorespace" part of HISTCONTROL.
case ":${HISTCONTROL:-}:" in
    *:ignoreboth:*|*:ignorespace:*) HISTCONTROL=ignorespace ;;
    *) HISTCONTROL="" ;;
esac

__shellsense_preexec() {
    [[ "${__shellsense_armed}" -eq 1 ]] || return 0
    [[ -n "${__shellsense_first_cmd}" ]] && return 0
    [[ ${#FUNCNAME[@]} -gt 1 ]] && return 0
    case "${BASH_COMMAND}" in
        __shellsense_*) return 0 ;;
    esac
    __shellsense_first_cmd="${BASH_COMMAND}"
}

__shellsense_precmd() {
    local last_exit=$?
    local ran="${__shellsense_armed}"
    local first="${__shellsense_first_cmd}"
    __shellsense_armed=0
    __shellsense_first_cmd=""

    # History holds the full typed line (pipes, chains, subshells included)
    local entry num="" line="" cmd=""
    entry="$(HISTTIMEFORMAT='' builtin history 1 2>/dev/null)"
    if [[ "${entry}" =~ ^[[:space:]]*([0-9]+)[*\ ]\ (.*)$ ]]; then
        num="${BASH_REMATCH[1]}"
        line="${BASH_REMATCH[2]}"
    fi

    # The first prompt only records where history currently ends
    if [[ "${__shellsense_ready}" -eq 1 && "${ran}" -eq 1 ]]; then
        if [[ -n "${num}" && "${num}" != "${__shellsense_last_num}" ]]; then
            cmd="${line}"
        else
            # Kept out of history (leading space, HISTIGNORE, history off)
            cmd="${first}"
        fi
    fi
    __shellsense_ready=1
    __shellsense_last_num="${num}"

    if [[ -n "${cmd}" ]]; then
        local cwd="${PWD}"
        local shell_pid="$$"
        local ks_file="/tmp/.shellsense_ks_${shell_pid}.json"

        # Serialize safely via Python and pipe to local collector asynchronously
        (
            PYTHONPATH="${SHELLSENSE_REPO_DIR}" "${SHELLSENSE_PYTHON}" -c '
import json, os, sys
from datetime import datetime, timezone
from core.pipeline import ShellSensePipeline

ks_stats = None
ks_path = sys.argv[5]
if ks_path and os.path.isfile(ks_path):
    try:
        with open(ks_path, "r", encoding="utf-8") as fh:
            ks_stats = json.load(fh)
    except Exception:
        ks_stats = None
    try:
        os.unlink(ks_path)
    except OSError:
        pass

payload = {
    "command": sys.argv[1],
    "exit_code": int(sys.argv[2]),
    "cwd": sys.argv[3],
    "pid": int(sys.argv[4]),
    "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "source": "bash_hook",
    "env": {
        "PATH": os.environ.get("PATH", ""),
        "LD_PRELOAD": os.environ.get("LD_PRELOAD", ""),
        "LD_LIBRARY_PATH": os.environ.get("LD_LIBRARY_PATH", ""),
    },
}
if isinstance(ks_stats, dict) and ks_stats.get("total_keys", 0) >= 2:
    payload["keystroke_stats"] = ks_stats
ShellSensePipeline().process_event(payload, persist=True, update_profile=True)
' "${cmd}" "${last_exit}" "${cwd}" "${shell_pid}" "${ks_file}" >/dev/null 2>&1
        ) &
        disown 2>/dev/null || true
    fi

    return "${last_exit}"
}

if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
    PROMPT_COMMAND=("__shellsense_precmd" "${PROMPT_COMMAND[@]}")
elif [[ -n "${PROMPT_COMMAND:-}" ]]; then
    PROMPT_COMMAND="__shellsense_precmd; ${PROMPT_COMMAND}"
else
    PROMPT_COMMAND="__shellsense_precmd"
fi

trap '__shellsense_preexec' DEBUG
