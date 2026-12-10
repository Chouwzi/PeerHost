#!/usr/bin/env bash
# PeerHost v3 Linux Interactive Setup Bootstrapper.
# Checks/installs minimal prerequisites, provisions .venv (.[server]),
# and hands off cleanly to `peerhost-setup` with least privileges.
set -euo pipefail

if [ "$(uname -s)" != "Linux" ]; then
    echo "Error: setup.sh targets Linux VPS hosts. On client PCs, install PeerHost with: pip install -e '.[client]'" >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REINSTALL=0
NON_INTERACTIVE=0
PASS_ARGS=()
IS_ROOT=0
if [ "$(id -u)" -eq 0 ]; then
    IS_ROOT=1
fi

for arg in "$@"; do
    case "$arg" in
        --reinstall)
            REINSTALL=1
            ;;
        --non-interactive)
            NON_INTERACTIVE=1
            PASS_ARGS+=("$arg")
            ;;
        --repo*)
            if [ "${IS_ROOT}" -eq 1 ]; then
                echo "Error: --repo-root override is disallowed when running setup.sh as root." >&2
                exit 2
            fi
            PASS_ARGS+=("$arg")
            ;;
        *)
            PASS_ARGS+=("$arg")
            ;;
    esac
done

SUDO_PREFIX=""
if [ "${IS_ROOT}" -ne 1 ]; then
    if command -v sudo >/dev/null 2>&1; then
        SUDO_PREFIX="sudo"
    fi
fi

# When invoked via sudo from a regular account, drop back to SUDO_USER for
# Python venv creation, pip install, AND peerhost-setup execution (never
# execute unprivileged-owned .venv/src as root). Direct root stays in-place.
RUN_AS_USER=""
if [ "${IS_ROOT}" -eq 1 ] && [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
    RUN_AS_USER="${SUDO_USER}"
fi

run_as_target() {
    if [ -n "${RUN_AS_USER}" ]; then
        sudo -u "${RUN_AS_USER}" -- "$@"
    else
        "$@"
    fi
}

python_is_311_plus() {
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1
}

python_has_venv() {
    python3 -c 'import venv, ensurepip' >/dev/null 2>&1
}

docker_compose_ready() {
    command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1
}

MISSING_PKGS=()
if ! python_is_311_plus; then
    MISSING_PKGS+=("python3 (>= 3.11)")
fi
if python_is_311_plus && ! python_has_venv; then
    MISSING_PKGS+=("python3-venv")
fi
if ! docker_compose_ready; then
    MISSING_PKGS+=("docker + docker compose v2")
fi

if [ "${#MISSING_PKGS[@]}" -gt 0 ]; then
    echo "Missing recommended Linux packages: ${MISSING_PKGS[*]}"
    if command -v apt-get >/dev/null 2>&1; then
        INSTALL_OK=0
        if [ "${NON_INTERACTIVE}" -eq 0 ] && [ -t 0 ]; then
            printf "Install missing packages automatically via apt-get? [Y/n]: "
            read -r ans || ans="n"
            case "${ans:-y}" in
                [Yy]*|"") INSTALL_OK=1 ;;
                *) INSTALL_OK=0 ;;
            esac
        fi
        if [ "${INSTALL_OK}" -eq 1 ]; then
            ${SUDO_PREFIX} apt-get update -y
            APT_PY=()
            if ! python_is_311_plus || ! python_has_venv; then
                APT_PY+=("python3" "python3-venv" "python3-pip")
            fi
            if [ "${#APT_PY[@]}" -gt 0 ]; then
                ${SUDO_PREFIX} apt-get install -y "${APT_PY[@]}"
            fi
            if ! docker_compose_ready; then
                if apt-cache show docker-compose-v2 >/dev/null 2>&1; then
                    ${SUDO_PREFIX} apt-get install -y docker.io docker-compose-v2
                elif apt-cache show docker-compose-plugin >/dev/null 2>&1; then
                    ${SUDO_PREFIX} apt-get install -y docker.io docker-compose-plugin
                else
                    ${SUDO_PREFIX} apt-get install -y docker.io || true
                    echo "Notice: docker-compose-v2 package not found in default apt repo (e.g. Debian 12)."
                    echo "Install Docker Compose v2 plugin from https://docs.docker.com/compose/install/linux/"
                fi
                if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
                    ${SUDO_PREFIX} systemctl enable --now docker >/dev/null 2>&1 || true
                fi
            fi
        fi
    else
        echo "Please install the missing packages using your Linux distribution package manager."
    fi
fi

if ! python_is_311_plus; then
    echo "Error: Python 3.11 or newer is required to run peerhost-setup." >&2
    exit 1
fi

VENV_DIR="${REPO_ROOT}/.venv"
if [ ! -x "${VENV_DIR}/bin/python" ] || [ ! -x "${VENV_DIR}/bin/pip" ]; then
    echo "Creating Python virtual environment at ${VENV_DIR}..."
    rm -rf "${VENV_DIR}"
    run_as_target python3 -m venv "${VENV_DIR}"
fi

if [ "${REINSTALL}" -eq 1 ] || [ ! -x "${VENV_DIR}/bin/peerhost-setup" ]; then
    echo "Installing PeerHost server and setup tools into ${VENV_DIR}..."
    run_as_target "${VENV_DIR}/bin/pip" install --quiet --upgrade pip
    run_as_target "${VENV_DIR}/bin/pip" install --quiet -e "${REPO_ROOT}[server]"
fi

if [ -n "${RUN_AS_USER}" ]; then
    exec sudo -u "${RUN_AS_USER}" -- "${VENV_DIR}/bin/peerhost-setup" --repo-root "${REPO_ROOT}" ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}
fi
exec "${VENV_DIR}/bin/peerhost-setup" --repo-root "${REPO_ROOT}" ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}
