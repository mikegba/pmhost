Name:           pmhost
Version:        0.3.0
Release:        1%{?dist}
Summary:        Glanceable Tri-OS Good-Minute SLO, PSI, and Six-Lens posture telemetry agent
License:        MIT
URL:            https://github.com/mikegba/pmhost
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
Requires:       python3 >= 3.12

%description
Zero-dependency Python 3.12+ stdlib single-host Good-Minute SLO, PSI, per-socket
telemetry, 28-day pmlogger horizon, and Six-Lens posture agent backed by PCP pmcd/pmproxy.

%prep
%autosetup

%build
# Pure Python stdlib package; no native compilation required.

%install
mkdir -p %{buildroot}/usr/lib/pmhost %{buildroot}/usr/bin %{buildroot}%{_userunitdir}
cp -a pmhost %{buildroot}/usr/lib/pmhost/pmhost
find %{buildroot}/usr/lib/pmhost/pmhost -type d -name "__pycache__" -exec rm -rf {} +
install -m 0644 deploy/linux/pmhost.service %{buildroot}%{_userunitdir}/pmhost.service
cat > %{buildroot}/usr/bin/pmhost <<'EOF'
#!/usr/bin/env sh
export PYTHONPATH="/usr/lib/pmhost${PYTHONPATH:+:$PYTHONPATH}"
exec python3 -m pmhost "$@"
EOF
chmod 0755 %{buildroot}/usr/bin/pmhost

%files
%defattr(0644,root,root,0755)
/usr/lib/pmhost/pmhost
%{_userunitdir}/pmhost.service
%attr(0755,root,root) /usr/bin/pmhost

%changelog
* Tue Dec 22 2026 Mike Gigante <mikegba@users.noreply.github.com> - 0.3.0-1
- v0.3.0 release: allowlisted ?host= LRU PMAPI pool, Tier 2 adaptive culprits,
  pmlogger archive replay, watchdog telemetry, headless edge shipper, and atomic JSON posture export.
