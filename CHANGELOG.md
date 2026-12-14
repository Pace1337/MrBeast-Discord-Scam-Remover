# Changelog

All notable changes to this project are documented here.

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
