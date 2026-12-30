#!/usr/bin/env bash
# Reproducible macOS installer package (.pkg) builder for pmhost (MDM / Jamf rollout).
# Builds a component package via `pkgbuild` and wraps it with `productbuild`.
# Optional: set INSTALLER_SIGN_IDENTITY="Developer ID Installer: ..." to sign the .pkg.
# Security invariant: NEVER installs io.pmhost.tcpstats.plist by default.
set -euo pipefail

VERSION="${1:-0.4.0}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
STAGE="${DIST_DIR}/pkg-pmhost-${VERSION}"
PAYLOAD="${STAGE}/payload"
SCRIPTS="${STAGE}/scripts"
COMP_PKG="${STAGE}/pmhost-component-${VERSION}.pkg"
FINAL_PKG="${DIST_DIR}/pmhost-${VERSION}-macos.pkg"

rm -rf "${STAGE}" "${FINAL_PKG}"
mkdir -p "${PAYLOAD}/Library/Application Support/pmhost/app" \
         "${PAYLOAD}/usr/local/bin" \
         "${SCRIPTS}"

cp -a "${REPO_ROOT}/pmhost" "${PAYLOAD}/Library/Application Support/pmhost/app/pmhost"
cp -a "${REPO_ROOT}/deploy" "${PAYLOAD}/Library/Application Support/pmhost/app/deploy"
cp -a "${REPO_ROOT}/grafana" "${PAYLOAD}/Library/Application Support/pmhost/app/grafana"
cp -a "${REPO_ROOT}/scripts" "${PAYLOAD}/Library/Application Support/pmhost/app/scripts"
find "${PAYLOAD}" -type d -name "__pycache__" -exec rm -rf {} +
find "${PAYLOAD}/Library/Application Support/pmhost/app" -type f -exec chmod 0644 {} +
find "${PAYLOAD}/Library/Application Support/pmhost/app" -type d -exec chmod 0755 {} +
chmod 0755 "${PAYLOAD}/Library/Application Support/pmhost/app/deploy/macos/"*.sh

_write_wrapper() {
    local bin_name="$1"
    local mod_name="$2"
    cat > "${PAYLOAD}/usr/local/bin/${bin_name}" <<EOF
#!/usr/bin/env sh
export PYTHONPATH="/Library/Application Support/pmhost/app\${PYTHONPATH:+:\$PYTHONPATH}"
for py in /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3 /usr/local/bin/python3.12 /usr/local/bin/python3 /usr/bin/python3; do
    if [ -x "\$py" ] && "\$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
        exec "\$py" -u -m ${mod_name} "\$@"
    fi
done
echo "ERROR: Python 3.12+ not found. Install via 'brew install python@3.12'." >&2
exit 1
EOF
    chmod 0755 "${PAYLOAD}/usr/local/bin/${bin_name}"
}

_write_wrapper "pmhost" "pmhost.web_server"
_write_wrapper "pmhost-slo" "pmhost.slo_app"
_write_wrapper "pmhost-pill" "pmhost.app"

cat > "${SCRIPTS}/postinstall" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# Provision loopback-locked PCP configs and com.pmhost.agent LaunchDaemon (never lowers disable_access_to_stats).
# Fails non-zero on error so MDM/Jamf surfaces real install failures; logs to /var/log/pmhost-pkg-install.log.
exec >> /var/log/pmhost-pkg-install.log 2>&1
date -u "+%Y-%m-%dT%H:%M:%SZ pmhost postinstall start"
"/Library/Application Support/pmhost/app/deploy/macos/install-macos.sh" \
    --install-dir "/Library/Application Support/pmhost/app"
date -u "+%Y-%m-%dT%H:%M:%SZ pmhost postinstall complete"
EOF
chmod 0755 "${SCRIPTS}/postinstall"

if command -v pkgbuild >/dev/null 2>&1 && command -v productbuild >/dev/null 2>&1; then
    pkgbuild \
        --root "${PAYLOAD}" \
        --scripts "${SCRIPTS}" \
        --ownership recommended \
        --identifier "com.pmhost.agent" \
        --version "${VERSION}" \
        --install-location "/" \
        "${COMP_PKG}"
    SIGN_ARGS=()
    if [[ -n "${INSTALLER_SIGN_IDENTITY:-}" ]]; then
        SIGN_ARGS=(--sign "${INSTALLER_SIGN_IDENTITY}")
    fi
    productbuild \
        "${SIGN_ARGS[@]}" \
        --package "${COMP_PKG}" \
        "${FINAL_PKG}"
    echo "Built macOS installer package: ${FINAL_PKG}"
else
    echo "Staged macOS pkg tree at ${STAGE} (run on macOS with pkgbuild + productbuild to assemble ${FINAL_PKG})"
fi
