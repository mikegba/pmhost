#!/usr/bin/env bash
# Health & security posture status check for the macOS PCP + pmhost stack.
set -euo pipefail

PCP_CONF_FILE=""
for cand in /etc/pcp.conf /opt/homebrew/etc/pcp.conf /usr/local/etc/pcp.conf; do
    if [[ -f "${cand}" && ! -L "${cand}" ]]; then
        PCP_CONF_FILE="${cand}"
        break
    fi
done
if [[ -n "${PCP_CONF_FILE}" ]]; then
    PCP_VAR_DIR="$(awk -F= '/^[[:space:]]*PCP_VAR_DIR=/{gsub(/["'"'"']/, "", $2); print $2; exit}' "${PCP_CONF_FILE}")"
    PCP_LOG_DIR="$(awk -F= '/^[[:space:]]*PCP_LOG_DIR=/{gsub(/["'"'"']/, "", $2); print $2; exit}' "${PCP_CONF_FILE}")"
    echo "PCP config: ${PCP_CONF_FILE} (VAR=${PCP_VAR_DIR:-unset}, LOG=${PCP_LOG_DIR:-unset})"
else
    echo "WARNING: No pcp.conf found in /etc, /opt/homebrew/etc, or /usr/local/etc"
fi

echo "--- launchd Daemons ---"
for svc in io.pcp.pmcd io.pcp.pmproxy io.pcp.pmlogger io.pcp.pmie com.pmhost.agent com.pmfleet.agent; do
    if launchctl print "system/${svc}" >/dev/null 2>&1; then
        state="$(launchctl print "system/${svc}" 2>/dev/null | awk '/state =/{print $3; exit}')"
        echo "  [OK]   system/${svc} (${state:-loaded})"
    elif launchctl print "gui/$(id -u)/${svc}" >/dev/null 2>&1; then
        echo "  [OK]   gui/$(id -u)/${svc}"
    else
        echo "  [DOWN] ${svc}"
    fi
done

echo "--- Loopback Security Binding Check (ports 44321 / 44322 / 8765) ---"
if command -v lsof >/dev/null 2>&1; then
    for port in 44321 44322 8765; do
        binds="$(lsof -nP -iTCP:${port} -sTCP:LISTEN 2>/dev/null | awk 'NR>1 {print $9}' | sort -u | tr '\n' ' ')"
        if [[ -z "${binds}" ]]; then
            echo "  [DOWN] TCP :${port} not listening"
        elif echo "${binds}" | grep -Eq '(\*:|0\.0\.0\.0:|\[::\]:)'; then
            echo "  [WARN] TCP :${port} exposed on non-loopback address: ${binds}"
        else
            echo "  [OK]   TCP :${port} loopback-bound: ${binds}"
        fi
    done
fi

echo "--- PCP Derived Metrics & PMAPI ---"
if command -v pminfo >/dev/null 2>&1; then
    if pminfo -h local: -f darwin.pressure.model_version >/dev/null 2>&1; then
        echo "  [OK]   darwin.conf derived metrics loaded"
    else
        echo "  [WARN] darwin.pressure.model_version unavailable (check $PCP_VAR_DIR/config/derived/darwin.conf)"
    fi
fi

if command -v curl >/dev/null 2>&1; then
    if curl -fsS --max-time 2 "http://127.0.0.1:44322/pmapi/metric?names=hinv.ncpu" >/dev/null 2>&1; then
        echo "  [OK]   pmproxy PMAPI responding on 127.0.0.1:44322"
    else
        echo "  [DOWN] pmproxy PMAPI unreachable on 127.0.0.1:44322"
    fi
    if curl -fsS --max-time 2 "http://127.0.0.1:8765/api/stats?window=60" >/dev/null 2>&1; then
        echo "  [OK]   pmhost HTTP API responding on 127.0.0.1:8765"
    else
        echo "  [DOWN] pmhost HTTP API unreachable on 127.0.0.1:8765"
    fi
fi

echo "--- TCP Stats Sysctl ---"
if [[ -x /usr/sbin/sysctl ]]; then
    /usr/sbin/sysctl net.inet.tcp.disable_access_to_stats 2>/dev/null || true
fi
