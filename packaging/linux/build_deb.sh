#!/usr/bin/env bash
# Reproducible Debian (.deb) package builder for pmhost v0.3.0.
# Security invariant: static root ownership via `dpkg-deb --root-owner-group` and explicit
# non-recursive `install -m` calls (no recursive `chown -R` or `chmod -R` in maintainer scripts).
set -euo pipefail

VERSION="${1:-0.3.0}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
STAGE="${DIST_DIR}/deb-pmhost-${VERSION}"
DEB_OUT="${DIST_DIR}/pmhost_${VERSION}_all.deb"

rm -rf "${STAGE}" "${DEB_OUT}"
mkdir -p "${STAGE}/DEBIAN" \
         "${STAGE}/usr/lib/pmhost" \
         "${STAGE}/usr/bin" \
         "${STAGE}/usr/lib/systemd/user"

cp -a "${REPO_ROOT}/pmhost" "${STAGE}/usr/lib/pmhost/pmhost"
find "${STAGE}/usr/lib/pmhost/pmhost" -type d -name "__pycache__" -exec rm -rf {} +
find "${STAGE}/usr/lib/pmhost/pmhost" -type f -exec chmod 0644 {} +
find "${STAGE}/usr/lib/pmhost/pmhost" -type d -exec chmod 0755 {} +

install -m 0644 "${REPO_ROOT}/deploy/linux/pmhost.service" "${STAGE}/usr/lib/systemd/user/pmhost.service"

cat > "${STAGE}/usr/bin/pmhost" <<'EOF'
#!/usr/bin/env sh
export PYTHONPATH="/usr/lib/pmhost${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m pmhost "$@"
EOF
chmod 0755 "${STAGE}/usr/bin/pmhost"

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: pmhost
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: all
Depends: python3 (>= 3.12)
Maintainer: Mike Gigante <mikegba@users.noreply.github.com>
Description: Glanceable Tri-OS Good-Minute SLO, PSI, and Six-Lens posture telemetry agent
 Zero-dependency Python 3.12+ stdlib single-host telemetry server and headless edge shipper
 backed by PCP pmcd/pmproxy PMAPI.
EOF
chmod 0644 "${STAGE}/DEBIAN/control"

if command -v dpkg-deb >/dev/null 2>&1; then
  dpkg-deb --root-owner-group --build "${STAGE}" "${DEB_OUT}"
  echo "Built Debian package: ${DEB_OUT}"
else
  echo "Staged Debian tree at ${STAGE} (install dpkg-deb to assemble ${DEB_OUT})"
fi
