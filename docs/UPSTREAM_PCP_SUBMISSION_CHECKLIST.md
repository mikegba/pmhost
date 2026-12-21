# Upstream PCP Submission & Windows MinGW Verification Checklist (Track 4)

*   **Date:** 2026-12-21
*   **Status:** Verified Locally — Gated on Owner Sign-Off Before Filing on `performancecopilot/pcp`

---

## 1. Windows MinGW `pmchart` Views Audit (Live `pmcd` Verification)

Audited all 6 Windows `pmchart` view files in `pcp/src/pmchart/views/Windows*` against the live Windows `pmcd` daemon (`127.0.0.1:44321`, exporting `713` metrics) and synced byte-for-byte into `C:\Users\adm1xrw\msys64\mingw64\var\lib\pcp\config\pmchart\`:

| View File | Metrics Checked | Live `pmcd` Resolution | Installed MSYS2 Sync |
| :--- | :---: | :---: | :---: |
| `WindowsETWLatencyAndNetwork` | 5 / 5 | 100% OK (0 missing) | Byte-identical |
| `WindowsHardwareAndThermals` | 8 / 8 | 100% OK (0 missing) | Byte-identical |
| `WindowsHyperVVirtualization` | 8 / 8 | 100% OK (0 missing) | Byte-identical |
| `WindowsMemoryAndPools` | 8 / 8 | 100% OK (0 missing) | Byte-identical |
| `WindowsStorageAndMiniFilters` | 7 / 7 | 100% OK (0 missing) | Byte-identical |
| `WindowsSystemOverview` | 12 / 12 | 100% OK (0 missing; `kernel.all.syscalls` verified) | Synced & byte-identical |

**Total:** `48 / 48` view metrics verified live with zero unknown-metric errors.

---

## 2. Upstream `performancecopilot/pcp` Issue Verification Notes

Source drafts: [`docs/UPSTREAM_PCP_ISSUES.md`](UPSTREAM_PCP_ISSUES.md)

### Issue 1: `pmproxy` truncates chunked `/metrics` responses when client sends `Connection: close`
- **Original Repro:** PCP 7.1.1 on Linux 6.6 (WSL2), 20 CPUs — `curl -H 'Connection: close'` returned partial body (`rc=18`) while `keep-alive` returned full response (`rc=0`).
- **2026-12-21 Local Windows MinGW `pcp` HEAD Check:** Tested `GET /metrics?names=kernel.percpu.cpu.user,kernel.percpu.cpu.sys,kernel.percpu.cpu.idle,kernel.percpu.cpu.dpc,kernel.percpu.cpu.intr,process.psinfo.pid` (`69,075` bytes, `Transfer-Encoding: chunked`) on `127.0.0.1:44322` — both `keep-alive` and `close` returned `69,075` bytes without truncation.
- **Pre-Submission Action:** Before filing on `performancecopilot/pcp`, re-verify the `curl` repro on Linux `pcp` `main` HEAD (or state explicitly that the repro is against distro PCP 7.1.1 on Linux).

```bash
# Ready-to-run command (DO NOT run until owner confirms on Linux pcp HEAD):
gh issue create --repo performancecopilot/pcp \
  --title "pmproxy: chunked /metrics response truncated when client sends Connection: close" \
  --body-file docs/UPSTREAM_PCP_ISSUES.md
```

### Issue 2: `vfs.files.max` is a 32-bit signed int and wraps to `-1` when `fs.file-max` is `LONG_MAX`
- **Original Repro:** Linux 6.6 (WSL2) with systemd 259 (`fs.file-max = 9223372036854775807`); `pminfo -d vfs.files.max` reports `Data Type: 32-bit int` and `value -1`.
- **Pre-Submission Action:** Confirmed as a Linux `pmdalinux` type-width defect (`PM_TYPE_32` vs `PM_TYPE_U64` / `PM_TYPE_64`). Safe to file directly once owner approves.

```bash
# Ready-to-run command (requires owner confirmation before filing publicly):
gh issue create --repo performancecopilot/pcp \
  --title "pmdalinux: vfs.files.max is 32-bit signed int and wraps to -1 when fs.file-max is LONG_MAX" \
  --body "On systemd hosts fs.file-max defaults to LONG_MAX (2^63 - 1). pmdalinux exports vfs.files.max as PM_TYPE_32, wrapping to -1. See pmhost/docs/UPSTREAM_PCP_ISSUES.md for full reproduction."
```
