#!/usr/bin/env bash
# Production macOS installer for pmhost + loopback-locked PCP stack (launchd).
# Supports official PCP .pkg/.dmg (/etc/pcp.conf), Apple Silicon Homebrew (/opt/homebrew/etc/pcp.conf),
# and Intel Homebrew (/usr/local/etc/pcp.conf).
#
# Security defaults:
# - Never `source`s unprivileged Homebrew pcp.conf as root (parses whitelisted key=value lines only).
# - Loopback-locks BOTH pmcd AND pmproxy atomically (comments out any existing non-loopback -i flags).
# - Refuses symlinks on all root-written files; writes atomically via mkstemp + os.replace().
# - Ensures pcp:pcp account exists (via dscl if absent on Homebrew), runs com.pmhost.agent as pcp:pcp.
# - Wires darwin.pmlogger.conf and darwin.pmie into control.d/local and places pmdajson posture in
#   $PCP_VAR_DIR/pmdas/json/pmhost/ (separate from config.json).
# - NEVER lowers net.inet.tcp.disable_access_to_stats unless --enable-tcp-stats is explicitly passed.
set -euo pipefail

ENABLE_TCP_STATS=0
INSTALL_DIR="/Library/Application Support/pmhost/app"
PYTHON_BIN=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --install-dir)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "ERROR: --install-dir requires a path argument." >&2
                exit 2
            fi
            INSTALL_DIR="$2"
            shift 2
            ;;
        --python)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "ERROR: --python requires an executable path." >&2
                exit 2
            fi
            PYTHON_BIN="$2"
            shift 2
            ;;
        --enable-tcp-stats)
            ENABLE_TCP_STATS=1
            shift
            ;;
        -h|--help)
            cat <<'USAGE'
Usage: sudo ./install-macos.sh [--install-dir DIR] [--python /path/to/python3.12] [--enable-tcp-stats]

Options:
  --install-dir DIR    Target pmhost checkout directory (default: /Library/Application Support/pmhost/app)
  --python PATH        Absolute path to Python 3.12+ binary (auto-detected if omitted)
  --enable-tcp-stats   OPT-IN ONLY: install io.pmhost.tcpstats.plist to set
                       net.inet.tcp.disable_access_to_stats=0 (dedicated CI/build servers only)
USAGE
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ERROR: install-macos.sh must be run on macOS (Darwin)." >&2
    exit 1
fi
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "ERROR: Run with sudo/root privileges to install LaunchDaemons and PCP configs." >&2
    exit 1
fi

# Validate --install-dir before any rsync --delete
case "${INSTALL_DIR}" in
    ""|"/"|"/usr"|"/usr/"|"/Library"|"/Library/"|"/System"|"/System/"|"/etc"|"/etc/"|"/var"|"/var/"|"/opt"|"/opt/"|"/Users"|"/Users/")
        echo "ERROR: Refusing unsafe --install-dir: ${INSTALL_DIR}" >&2
        exit 2
        ;;
    /*) ;;
    *)
        echo "ERROR: --install-dir must be an absolute path: ${INSTALL_DIR}" >&2
        exit 2
        ;;
esac

# 1. Resolve Python 3.12+ first (used for safe pcp.conf parsing & atomic file writes)
if [[ -z "${PYTHON_BIN}" ]]; then
    for cand in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3 /usr/local/bin/python3.12 /usr/local/bin/python3 /usr/bin/python3; do
        if [[ -x "${cand}" ]] && "${cand}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
            PYTHON_BIN="${cand}"
            break
        fi
    done
fi
if [[ -z "${PYTHON_BIN}" || ! -x "${PYTHON_BIN}" ]]; then
    echo "ERROR: Python 3.12+ not found. Install via 'brew install python@3.12' or pass --python." >&2
    exit 1
fi

# 2. 3-way PCP prefix discovery (safe key=value parsing — NEVER `source` unprivileged Homebrew pcp.conf as root!)
PCP_CONF_FILE=""
for cand in /etc/pcp.conf /opt/homebrew/etc/pcp.conf /usr/local/etc/pcp.conf; do
    if [[ -f "${cand}" && ! -L "${cand}" ]]; then
        PCP_CONF_FILE="${cand}"
        break
    fi
done
if [[ -z "${PCP_CONF_FILE}" ]]; then
    echo "ERROR: No pcp.conf found in /etc, /opt/homebrew/etc, or /usr/local/etc. Install PCP first." >&2
    exit 1
fi

eval "$("${PYTHON_BIN}" - "${PCP_CONF_FILE}" <<'PY'
import re, shlex, sys
from pathlib import Path

allowed = {"PCP_VAR_DIR", "PCP_LOG_DIR", "PCP_SYSCONF_DIR", "PCP_BIN_DIR", "PCP_PMDAS_DIR", "PCP_RC_DIR"}
safe_val = re.compile(r"^[A-Za-z0-9_./:+ -]+$")
found = {}
for raw in Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").splitlines():
    s = raw.strip()
    if not s or s.startswith("#") or "=" not in s:
        continue
    k, v = s.split("=", 1)
    k = k.strip()
    v = v.strip().strip('"').strip("'")
    if k in allowed and v and safe_val.match(v) and ".." not in v.split("/"):
        found[k] = v
for req in ("PCP_VAR_DIR", "PCP_LOG_DIR", "PCP_SYSCONF_DIR", "PCP_BIN_DIR"):
    if req not in found:
        sys.exit(f"Missing or invalid {req} in {sys.argv[1]}")
for k, v in found.items():
    print(f"{k}={shlex.quote(v)}")
PY
)"
PCP_PMDAS_DIR="${PCP_PMDAS_DIR:-${PCP_VAR_DIR}/pmdas}"

# 3. Provision pcp:pcp system group & user if absent (required on Homebrew PCP installs)
if ! dscl . -read /Groups/pcp >/dev/null 2>&1; then
    GID_CAND=432
    while dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "${GID_CAND}"; do
        GID_CAND=$((GID_CAND + 1))
    done
    dscl . -create /Groups/pcp
    dscl . -create /Groups/pcp PrimaryGroupID "${GID_CAND}"
    dscl . -create /Groups/pcp RealName "Performance Co-Pilot"
fi
PCP_GID="$(dscl . -read /Groups/pcp PrimaryGroupID | awk '{print $2}')"
if ! dscl . -read /Users/pcp >/dev/null 2>&1; then
    UID_CAND=432
    while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "${UID_CAND}"; do
        UID_CAND=$((UID_CAND + 1))
    done
    dscl . -create /Users/pcp
    dscl . -create /Users/pcp UniqueID "${UID_CAND}"
    dscl . -create /Users/pcp PrimaryGroupID "${PCP_GID}"
    dscl . -create /Users/pcp UserShell /usr/bin/false
    dscl . -create /Users/pcp NFSHomeDirectory "${PCP_VAR_DIR}"
    dscl . -create /Users/pcp RealName "Performance Co-Pilot"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# 4. Copy isolated pmhost checkout (root-owned, readable by pcp)
if [[ "${INSTALL_DIR}" != "${REPO_ROOT}" ]]; then
    mkdir -p "${INSTALL_DIR}"
    rsync -a --delete --exclude '.git' --exclude '__pycache__' --exclude '.pytest_cache' \
        "${REPO_ROOT}/" "${INSTALL_DIR}/"
    chown -h -R root:wheel "${INSTALL_DIR}"
fi

# 5. Atomically loopback-lock BOTH pmcd AND pmproxy (comments out any pre-existing non-loopback -i flags!)
"${PYTHON_BIN}" - "${PCP_SYSCONF_DIR}/pmcd/pmcd.options" "${PCP_SYSCONF_DIR}/pmproxy/pmproxy.options" <<'PY'
import os, re, sys, tempfile
from pathlib import Path

iface_re = re.compile(r"^\s*-i\s+(\S+)")
for raw_path in sys.argv[1:]:
    dest = Path(raw_path)
    if dest.is_symlink():
        raise SystemExit(f"Refusing to modify symlink: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    lines = dest.read_text(encoding="utf-8", errors="replace").splitlines() if dest.exists() else []
    out = []
    has_loopback = False
    for ln in lines:
        m = iface_re.match(ln)
        if m:
            addr = m.group(1).strip()
            if addr in ("127.0.0.1", "localhost", "::1"):
                has_loopback = True
                out.append(ln)
            else:
                out.append(f"# Disabled by pmhost loopback-lock: {ln}")
        else:
            out.append(ln)
    if not has_loopback:
        out.append("# Loopback-locked by pmhost install-macos.sh")
        out.append("-i 127.0.0.1")
    payload = ("\n".join(out) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(dir=str(dest.parent), prefix=".pmhost_opts_", suffix=".tmp")
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, str(dest))
    except Exception:
        Path(tmp).unlink(missing_ok=True)
        raise
PY

# 6. Install derived metrics, pmlogger, and pmie configs & wire into control.d/local
mkdir -p "${PCP_VAR_DIR}/config/derived" \
         "${PCP_SYSCONF_DIR}/pmlogger" \
         "${PCP_SYSCONF_DIR}/pmie"
install -m 0644 "${SCRIPT_DIR}/darwin.conf" "${PCP_VAR_DIR}/config/derived/darwin.conf"
install -m 0644 "${SCRIPT_DIR}/darwin.pmlogger.conf" "${PCP_SYSCONF_DIR}/pmlogger/darwin.pmlogger.conf"
install -m 0644 "${SCRIPT_DIR}/darwin.pmie" "${PCP_SYSCONF_DIR}/pmie/darwin.pmie"

"${PYTHON_BIN}" - "${PCP_SYSCONF_DIR}/pmlogger/control.d/local" "darwin.pmlogger.conf" \
                  "${PCP_SYSCONF_DIR}/pmie/control.d/local" "darwin.pmie" <<'PY'
import os, re, sys, tempfile
from pathlib import Path

pairs = [(Path(sys.argv[1]), sys.argv[2]), (Path(sys.argv[3]), sys.argv[4])]
for ctrl, cfg_name in pairs:
    if not ctrl.exists() or ctrl.is_symlink():
        continue
    orig = ctrl.read_text(encoding="utf-8", errors="replace")
    if cfg_name in orig:
        continue
    updated = re.sub(r"-c\s+config\.default\b", f"-c {cfg_name}", orig)
    if updated != orig:
        backup = Path(f"{ctrl}.orig")
        if not backup.exists() and not backup.is_symlink():
            backup.write_text(orig, encoding="utf-8")
        fd, tmp = tempfile.mkstemp(dir=str(ctrl.parent), prefix=".pmhost_ctrl_", suffix=".tmp")
        try:
            os.fchmod(fd, 0o644)
            with os.fdopen(fd, "wb") as fh:
                fh.write(updated.encode("utf-8"))
                fh.flush()
            os.replace(tmp, str(ctrl))
        except Exception:
            Path(tmp).unlink(missing_ok=True)
            raise
PY

# 7. Provision writable state, log, and pmdajson/pmhost directories (pcp:pcp, symlink-safe atomic writes)
JSON_DIR="${PCP_VAR_DIR}/pmdas/json"
JSON_PMHOST_DIR="${JSON_DIR}/pmhost"
STATE_DIR="/Library/Application Support/pmhost/state"
mkdir -p "${JSON_PMHOST_DIR}" "${STATE_DIR}" /Library/Logs/pmhost
chown -h pcp:pcp "${JSON_DIR}" "${JSON_PMHOST_DIR}" "${STATE_DIR}" /Library/Logs/pmhost
chmod 0750 "${JSON_PMHOST_DIR}" "${STATE_DIR}" /Library/Logs/pmhost

"${PYTHON_BIN}" - "${JSON_DIR}/config.json" "${JSON_PMHOST_DIR}" "${JSON_PMHOST_DIR}/metadata.json" <<'PY'
import json, os, pwd, grp, sys, tempfile
from pathlib import Path

cfg_path, scan_dir, meta_path = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
pcp_uid = pwd.getpwnam("pcp").pw_uid
pcp_gid = grp.getgrnam("pcp").gr_gid

cfg_payload = {"directory_list": [scan_dir]}
meta_payload = {
    "prefix": "pmhost_posture",
    "metrics": [
        {"name": "lens2_software_rung", "pointer": "/lens2_software_rung", "type": "integer", "description": "Lens 2 Software Currency rung"},
        {"name": "lens3_patch_rung", "pointer": "/lens3_patch_rung", "type": "integer", "description": "Lens 3 Patch Currency rung"},
        {"name": "lens4_config_rung", "pointer": "/lens4_config_rung", "type": "integer", "description": "Lens 4 Config Posture rung"},
        {"name": "lens5_security_rung", "pointer": "/lens5_security_rung", "type": "integer", "description": "Lens 5 Security Posture rung"},
        {"name": "lens6_observability_rung", "pointer": "/lens6_observability_rung", "type": "integer", "description": "Lens 6 Observability Posture rung"},
        {"name": "days_to_eos", "pointer": "/days_to_eos", "type": "integer", "description": "Days remaining until OS major line EOS"},
        {"name": "reboot_pending", "pointer": "/reboot_pending", "type": "integer", "description": "1 if staged OS update requires reboot"},
        {"name": "kev_count", "pointer": "/kev_count", "type": "integer", "description": "Count of matched CISA KEV CVEs"},
        {"name": "patch_latency_days", "pointer": "/patch_latency_days", "type": "double", "description": "Days since last Apple security receipt"},
        {"name": "failed_controls_count", "pointer": "/failed_controls_count", "type": "integer", "description": "Count of failed CIS security controls"},
    ],
}

for dest, obj in ((cfg_path, cfg_payload), (meta_path, meta_payload)):
    if dest.is_symlink():
        raise SystemExit(f"Refusing to overwrite symlink: {dest}")
    raw = (json.dumps(obj, indent=2) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(dir=str(dest.parent), prefix=".pmhost_json_", suffix=".tmp")
    try:
        os.fchown(fd, pcp_uid, pcp_gid)
        os.fchmod(fd, 0o640)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, str(dest))
    except Exception:
        Path(tmp).unlink(missing_ok=True)
        raise
PY

# 8. Atomically render XML-escaped concrete paths into com.pmhost.agent.plist
PLIST_DEST="/Library/LaunchDaemons/com.pmhost.agent.plist"
"${PYTHON_BIN}" - "${SCRIPT_DIR}/com.pmhost.agent.plist" "${PLIST_DEST}" \
    "${PYTHON_BIN}" "${INSTALL_DIR}" "${PCP_VAR_DIR}" "${PCP_LOG_DIR}" <<'PY'
import os, sys, tempfile
from pathlib import Path
from xml.sax.saxutils import escape

src, dst_s, py_bin, app_dir, var_dir, log_dir = sys.argv[1:7]
dst = Path(dst_s)
if dst.is_symlink():
    raise SystemExit(f"Refusing to overwrite symlink: {dst}")
txt = Path(src).read_text(encoding="utf-8")
txt = (
    txt.replace("__PMHOST_PYTHON__", escape(py_bin))
       .replace("__PMHOST_DIR__", escape(app_dir))
       .replace("__PCP_VAR_DIR__", escape(var_dir))
       .replace("__PCP_LOG_DIR__", escape(log_dir))
)
fd, tmp = tempfile.mkstemp(dir=str(dst.parent), prefix=".pmhost_plist_", suffix=".tmp")
try:
    os.fchown(fd, 0, 0)
    os.fchmod(fd, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(txt.encode("utf-8"))
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, str(dst))
except Exception:
    Path(tmp).unlink(missing_ok=True)
    raise
PY

# 9. Optional strictly opt-in tcpstats plist
if [[ "${ENABLE_TCP_STATS}" -eq 1 ]]; then
    echo "Installing OPT-IN io.pmhost.tcpstats.plist (net.inet.tcp.disable_access_to_stats=0)..."
    install -o root -g wheel -m 0644 "${SCRIPT_DIR}/io.pmhost.tcpstats.plist" \
        /Library/LaunchDaemons/io.pmhost.tcpstats.plist
    launchctl bootout system/io.pmhost.tcpstats 2>/dev/null || true
    sleep 1
    launchctl bootstrap system /Library/LaunchDaemons/io.pmhost.tcpstats.plist
fi

# 10. Start/restart PCP daemons (LaunchDaemons for official .pkg, or rc scripts for Homebrew)
_reload_launchd() {
    local svc="$1"
    local plist="/Library/LaunchDaemons/${svc}.plist"
    if [[ ! -f "${plist}" ]]; then
        return 1
    fi
    if launchctl print "system/${svc}" >/dev/null 2>&1; then
        launchctl bootout "system/${svc}" 2>/dev/null || true
        for _ in 1 2 3 4 5; do
            launchctl print "system/${svc}" >/dev/null 2>&1 || break
            sleep 0.5
        done
    fi
    launchctl bootstrap system "${plist}"
    launchctl kickstart -k "system/${svc}" 2>/dev/null || true
    return 0
}

PCP_LAUNCHD_FOUND=0
if _reload_launchd io.pcp.pmcd; then
    PCP_LAUNCHD_FOUND=1
elif [[ -n "${PCP_RC_DIR:-}" && -x "${PCP_RC_DIR}/pmcd" ]]; then
    "${PCP_RC_DIR}/pmcd" restart || "${PCP_RC_DIR}/pmcd" start
fi

# Wait up to 15s for pmcd before starting pmproxy/pmlogger/pmie/pmhost
for _ in $(seq 1 15); do
    if "${PCP_BIN_DIR}/pminfo" -h local: hinv.ncpu >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

# Register pmdajson if installed in this PCP build and not yet in pmcd.conf
if [[ -x "${PCP_PMDAS_DIR}/json/Install" ]]; then
    if ! grep -Eq '^[[:space:]]*json[[:space:]]' "${PCP_SYSCONF_DIR}/pmcd/pmcd.conf" 2>/dev/null; then
        (cd "${PCP_PMDAS_DIR}/json" && ./Install </dev/null >/dev/null 2>&1 || true)
    fi
else
    echo "NOTE: Optional pmdajson is not bundled in this PCP build; local Plane C posture JSON will still be exported atomically."
fi

if [[ "${PCP_LAUNCHD_FOUND}" -eq 1 ]]; then
    for svc in io.pcp.pmproxy io.pcp.pmlogger io.pcp.pmie; do
        _reload_launchd "${svc}" || true
    done
elif [[ -n "${PCP_RC_DIR:-}" ]]; then
    for rc in pmproxy pmlogger pmie; do
        if [[ -x "${PCP_RC_DIR}/${rc}" ]]; then
            "${PCP_RC_DIR}/${rc}" restart || "${PCP_RC_DIR}/${rc}" start || true
        fi
    done
fi

_reload_launchd com.pmhost.agent

echo "pmhost macOS installation complete."
echo "  PCP config:  ${PCP_CONF_FILE}"
echo "  App dir:     ${INSTALL_DIR}"
echo "  State dir:   ${STATE_DIR}"
echo "  UI URLs:     http://127.0.0.1:8765/  and  http://127.0.0.1:8765/slo"
echo "  Verify with: ${SCRIPT_DIR}/status-pcp-stack.sh"
