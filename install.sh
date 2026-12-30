#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHELLSENSE_DIR="${SHELLSENSE_HOME:-$HOME/.shellsense}"
VENV_DIR="${SHELLSENSE_DIR}/venv"
WITH_AI=0
WATCH=1
UNINSTALL=0
BASHRC="$HOME/.bashrc"
START="# >>> shellsense >>>"
END="# <<< shellsense <<<"

for arg in "$@"; do
    case "${arg}" in
        --with-ai) WITH_AI=1 ;;
        --no-watch) WATCH=0 ;;
        --uninstall) UNINSTALL=1 ;;
    esac
done

# Take out any block a previous install added (and nothing else)
remove_block() {
    if [[ -f "$BASHRC" ]] && grep -qF "$START" "$BASHRC" && grep -qF "$END" "$BASHRC"; then
        sed -i "/^${START}\$/,/^${END}\$/d" "$BASHRC"
    fi
}

if [[ "$UNINSTALL" -eq 1 ]]; then
    remove_block
    if [[ -x "$SHELLSENSE_DIR/bin/shellsense" ]]; then
        rm -rf "$SHELLSENSE_DIR"
    fi
    echo "ShellSense removed. Open a new terminal to finish."
    exit 0
fi

echo "[ShellSense 2.0] Setting up local directories under ${SHELLSENSE_DIR}..."
mkdir -p "${SHELLSENSE_DIR}/reports" "${SHELLSENSE_DIR}/bin" "${SHELLSENSE_DIR}/models"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ShellSense 2.0] ERROR: python3 is required (sudo apt install python3 python3-venv python3-pip)." >&2
    exit 1
fi

PYTHON_BIN="python3"

# Prefer an isolated venv (avoids PEP 668 externally-managed-environment errors on Ubuntu 23.04+/24.04+)
if python3 -m venv "${VENV_DIR}" >/dev/null 2>&1 && [[ -x "${VENV_DIR}/bin/pip" ]]; then
    echo "[ShellSense 2.0] Using isolated virtualenv at ${VENV_DIR}..."
    PYTHON_BIN="${VENV_DIR}/bin/python3"
    "${PYTHON_BIN}" -m pip install --upgrade pip >/dev/null 2>&1 || true
    "${PYTHON_BIN}" -m pip install -r "${REPO_DIR}/requirements.txt"
elif python3 -m venv --without-pip "${VENV_DIR}" >/dev/null 2>&1 && [[ -x "${VENV_DIR}/bin/python3" ]]; then
    echo "[ShellSense 2.0] Bootstrapping pip inside isolated virtualenv at ${VENV_DIR}..."
    PYTHON_BIN="${VENV_DIR}/bin/python3"
    GET_PIP="${SHELLSENSE_DIR}/get-pip.py"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL https://bootstrap.pypa.io/get-pip.py -o "${GET_PIP}"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "${GET_PIP}" https://bootstrap.pypa.io/get-pip.py
    else
        echo "[ShellSense 2.0] ERROR: curl or wget required to bootstrap pip." >&2
        exit 1
    fi
    "${PYTHON_BIN}" "${GET_PIP}" >/dev/null
    rm -f "${GET_PIP}"
    "${PYTHON_BIN}" -m pip install -r "${REPO_DIR}/requirements.txt"
else
    rm -rf "${VENV_DIR}"
    echo "[ShellSense 2.0] python3-venv unavailable; installing with pip --user..."
    python3 -m pip install --user -r "${REPO_DIR}/requirements.txt" \
        || python3 -m pip install --user --break-system-packages -r "${REPO_DIR}/requirements.txt"
fi

# Create convenient launcher script in ~/.shellsense/bin/shellsense
cat > "${SHELLSENSE_DIR}/bin/shellsense" <<EOF
#!/usr/bin/env bash
exec "${PYTHON_BIN}" "${REPO_DIR}/shellsense.py" "\$@"
EOF
chmod +x "${SHELLSENSE_DIR}/bin/shellsense" "${REPO_DIR}/hooks/shellsense_hook.sh" "${REPO_DIR}/shellsense.py" 2>/dev/null || true

# Compile lightweight C helper (optional fast procfs/termios helper; requires libc6-dev/build-essential)
if command -v gcc >/dev/null 2>&1; then
    echo "[ShellSense 2.0] Compiling native C helper..."
    if gcc -O2 -Wall -Wextra "${REPO_DIR}/native/shellsense_helper.c" -lutil -o "${SHELLSENSE_DIR}/bin/shellsense_helper" 2>/dev/null; then
        echo "[ShellSense 2.0] Compiled ${SHELLSENSE_DIR}/bin/shellsense_helper"
    else
        echo "[ShellSense 2.0] NOTE: C headers missing (install build-essential/libc6-dev to enable C helper); using Python procfs fallback."
    fi
elif command -v cc >/dev/null 2>&1; then
    echo "[ShellSense 2.0] Compiling native C helper with cc..."
    if cc -O2 "${REPO_DIR}/native/shellsense_helper.c" -lutil -o "${SHELLSENSE_DIR}/bin/shellsense_helper" 2>/dev/null; then
        echo "[ShellSense 2.0] Compiled ${SHELLSENSE_DIR}/bin/shellsense_helper"
    else
        echo "[ShellSense 2.0] NOTE: C headers missing (install build-essential/libc6-dev to enable C helper); using Python procfs fallback."
    fi
else
    echo "[ShellSense 2.0] gcc/cc not found; skipping C helper (Python procfs fallback will be used)."
fi

if [[ "${WITH_AI}" -eq 1 ]]; then
    echo "[ShellSense 2.0] Setting up 100% local Ollama LLM (no sudo required)..."
    "${PYTHON_BIN}" "${REPO_DIR}/shellsense.py" --setup-ai || true
fi

remove_block
{
    echo "$START"
    echo "export PATH=\"${SHELLSENSE_DIR}/bin:\$PATH\""
    if [[ "$WATCH" -eq 1 ]]; then
        cat <<RC
if [[ \$- == *i* && -z "\${SHELLSENSE_PTY:-}" && -t 0 && -t 1 && -x "${SHELLSENSE_DIR}/bin/shellsense_helper" ]]; then
    SHELL="\$BASH" exec "${SHELLSENSE_DIR}/bin/shellsense_helper" --pty
fi
export SHELLSENSE_REPO_DIR="${REPO_DIR}"
source "${REPO_DIR}/hooks/shellsense_hook.sh"
RC
    fi
    echo "$END"
} >> "$BASHRC"

echo ""
echo "[ShellSense 2.0] Setup complete!"
echo "Open a NEW terminal, then type:   shellsense"
if [[ "$WATCH" -eq 1 ]]; then
    echo "Every new Bash terminal is now watched, also after a restart."
    echo "Secrets are hidden before saving, and everything stays in ${SHELLSENSE_DIR}."
fi
echo "Remove it any time with:   bash \"${REPO_DIR}/install.sh\" --uninstall"
