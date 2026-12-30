#!/usr/bin/env bash
# On-demand starter for the macOS PCP + pmhost stack (launchd or Homebrew PCP rc scripts).
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ERROR: start-pcp-stack.sh is for macOS (Darwin)." >&2
    exit 1
fi
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "ERROR: Run with sudo/root privileges to manage system LaunchDaemons." >&2
    exit 1
fi

PCP_CONF_FILE=""
for cand in /etc/pcp.conf /opt/homebrew/etc/pcp.conf /usr/local/etc/pcp.conf; do
    if [[ -f "${cand}" && ! -L "${cand}" ]]; then
        PCP_CONF_FILE="${cand}"
        break
    fi
done
if [[ -z "${PCP_CONF_FILE}" ]]; then
    echo "ERROR: No pcp.conf found in /etc, /opt/homebrew/etc, or /usr/local/etc." >&2
    exit 1
fi

# Safe key=value lookup without sourcing unprivileged Homebrew pcp.conf as root
PCP_RC_DIR="$(awk -F= '/^[[:space:]]*PCP_RC_DIR=/{gsub(/["'"'"']/, "", $2); print $2; exit}' "${PCP_CONF_FILE}")"

LAUNCHD_USED=0
for svc in io.pcp.pmcd io.pcp.pmproxy io.pcp.pmlogger io.pcp.pmie; do
    plist="/Library/LaunchDaemons/${svc}.plist"
    if [[ -f "${plist}" ]]; then
        LAUNCHD_USED=1
        if launchctl print "system/${svc}" >/dev/null 2>&1; then
            echo "Kickstarting system/${svc}..."
            launchctl kickstart -k "system/${svc}"
        else
            echo "Bootstrapping system/${svc}..."
            launchctl bootstrap system "${plist}"
        fi
    fi
done

if [[ "${LAUNCHD_USED}" -eq 0 && -n "${PCP_RC_DIR}" ]]; then
    for rc in pmcd pmproxy pmlogger pmie; do
        if [[ -x "${PCP_RC_DIR}/${rc}" ]]; then
            echo "Starting Homebrew PCP ${rc}..."
            "${PCP_RC_DIR}/${rc}" start || "${PCP_RC_DIR}/${rc}" restart || true
        fi
    done
fi

if [[ -f /Library/LaunchDaemons/com.pmhost.agent.plist ]]; then
    if launchctl print system/com.pmhost.agent >/dev/null 2>&1; then
        launchctl kickstart -k system/com.pmhost.agent
    else
        launchctl bootstrap system /Library/LaunchDaemons/com.pmhost.agent.plist
    fi
fi

echo "Stack start requested. Check status with status-pcp-stack.sh."
