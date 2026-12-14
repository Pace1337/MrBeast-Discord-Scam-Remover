# Changelog

All notable changes to this project are documented here.

## 2.0.0 - 2026-12-14

Reworked for people who are not analysts.

- Renamed to **MrBeast Discord Scam Remover** before the first public release. The repository, the launcher, the engine, the documentation and the release archive now use the campaign name; the detection logic is unchanged.
- `MrBeast-Discord-Scam-Remover.cmd`, a double-click launcher. It starts the engine, the engine scans, prints the findings with their paths, and asks before removing.
- Variant-tolerant detection. The loader is scored on obfuscation profile, runtime script construction, shellcode allocation, download and decryption calls, and filename pattern. Hashes are a fast path, not the only rule.
- New checks: VBS launchers, a redirected Startup folder, `Winlogon\Shell` and `Userinit`, `Image File Execution Options`, `SilentProcessExit`, Run dialog history.
- `-Restore` undoes a run from the manifest.
- Quarantined files are renamed to `.quarantine` so they cannot be started by accident.
- The empty fake Adobe ARM folder is removed after its files are quarantined.
- Deduplicated findings: a file reached by two checks is reported once and removed once.
- The JSON report is built explicitly, fixing a PowerShell 5.1 serialization error.
- The engine carries a marker so a copy of the tool is never flagged or quarantined.
- Desktop and Downloads are review-only unless the file hash is known.
- Release build script and a tag-driven release workflow.

## 1.0.0 - 2026-12-14

Initial release.

- Detection of the ClickFix loader in `%TEMP%` by known hash, filename and size profile.
- Detection of the AdobeARM payload, VBS launcher and Startup shortcut.
- Run/RunOnce, scheduled task, service, WMI, COM hijack and AppInit checks.
- Prefetch and BAM evidence reporting.
- `-Remediate` with quarantine, `.reg` and task XML backups, and a CSV manifest.
- `-BlockC2` / `-UnblockC2` firewall rules for the known command and control addresses.
- `-Deep` and `-ScanAllDrives` recursive sweeps.
- JSON report output via `-ReportPath`.
