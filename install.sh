#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHELLSENSE_DIR="${SHELLSENSE_HOME:-$HOME/.shellsense}"
VENV_DIR="${SHELLSENSE_DIR}/venv"
WITH_AI=0

for arg in "$@"; do
    case "${arg}" in
        --with-ai) WITH_AI=1 ;;
    esac
done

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

echo ""
echo "[ShellSense 2.0] Setup complete!"
echo "Add the following line to your ~/.bashrc to enable real-time monitoring:"
echo ""
echo "  export SHELLSENSE_REPO_DIR=\"${REPO_DIR}\" && source \"${REPO_DIR}/hooks/shellsense_hook.sh\""
echo ""
echo "Launch the TUI dashboard with:"
echo "  \"${SHELLSENSE_DIR}/bin/shellsense\""
echo "  # or with safe simulated demo events:"
echo "  \"${SHELLSENSE_DIR}/bin/shellsense\" --demo"
echo ""
echo "Enable/update the free local Ollama LLM (runs 100% offline):"
echo "  \"${SHELLSENSE_DIR}/bin/shellsense\" --setup-ai"
echo "  \"${SHELLSENSE_DIR}/bin/shellsense\" --ai-summary"
