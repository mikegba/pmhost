# deploy

## Overview

OS service and task registration manifests for running the `pmhost` dual-app web server (`pmhost.web_server`) automatically from an isolated checkout on Windows, Linux, and macOS.

## Subdirectories & Boundaries

- **windows**: [`./windows/README.md`](./windows/README.md) — PowerShell installer (`[windows/Register-PmhostTask.ps1:$TaskName]`, `[windows/Register-PmhostTask.ps1:$AppDir]`, `[windows/Register-PmhostTask.ps1:$BindHost]`, `[windows/Register-PmhostTask.ps1:$Port]`, `[windows/Register-PmhostTask.ps1:$AtStartup]`, `[windows/Register-PmhostTask.ps1:$WithPcpServices]`, `[windows/Register-PmhostTask.ps1:$Unregister]`) that registers or removes the `pmhost` Windows Scheduled Task and optionally starts PCP Windows services.
- **linux**: [`./linux/README.md`](./linux/README.md) — `systemd --user` unit (`[linux/pmhost.service:ExecStart]`, `[linux/pmhost.service:WorkingDirectory]`) that runs `/usr/bin/python3 -m pmhost.web_server --host 127.0.0.1 --port 8765` from `%h/.local/share/pmhost/app`.
- **macos**: `deploy/macos/` — Production macOS `launchd` LaunchDaemon (`com.pmhost.agent.plist`, `UserName=pcp`, `GroupName=pcp`), 3-way `pcp.conf` loopback-locking installer (`install-macos.sh`), stack lifecycle scripts (`start-pcp-stack.sh`, `status-pcp-stack.sh`), PCP configs (`darwin.conf`, `darwin.pmlogger.conf`, `darwin.pmie`), and strictly opt-in `io.pmhost.tcpstats.plist` (never installed by default).

## Invariants

- All deployment targets run from a dedicated checkout (`$env:LOCALAPPDATA\pmhost\app` on Windows, `~/.local/share/pmhost/app` on Linux, `/Library/Application Support/pmhost/app` on macOS) rather than an active development working tree.
- All deployment targets bind strictly to loopback `127.0.0.1:8765` by default (and macOS `install-macos.sh` also loopback-locks both `pmcd` and `pmproxy` to `127.0.0.1`) with unbuffered Python output and bounded restart-on-failure.

## Side Effects

- Windows deployment creates `$env:LOCALAPPDATA\pmhost\logs`, registers/starts or removes the `pmhost` Scheduled Task, and optionally configures PCP Windows services.
- Linux deployment runs `pmhost.web_server` under the user's `systemd` instance (`WantedBy=default.target`).
- macOS deployment creates `/Library/Logs/pmhost` and `/Library/Application Support/pmhost/state` (`pcp:pcp`, `0750`), loopback-locks `pmcd.options`/`pmproxy.options`, installs `darwin.conf`/`darwin.pmlogger.conf`/`darwin.pmie`, and bootstraps `system/com.pmhost.agent` (never lowering `disable_access_to_stats` by default).

## Verification

- Run: `python -m unittest discover -s tests -p "test_*.py" -v`
