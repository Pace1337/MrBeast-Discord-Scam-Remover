# Changelog

All notable changes to this project are documented here. Maintained by [Pace1337](https://github.com/Pace1337).

## 2.4.0 - 2026-12-17

- Discord client check: the scan now reads the `discord_desktop_core\index.js` loader inside Discord, Discord PTB, Discord Canary and Discord Development. A stock install is the one-line `module.exports = require("./core.asar")` loader; anything else is reported.
- A modified loader with token, webhook, network or code-evaluation indicators is a High finding, because that is how Discord token stealers inject themselves. It is reported for manual review and never quarantined: the fix is reinstalling Discord from discord.com, then changing the password and revoking sessions.
- A known client mod (BetterDiscord, Vencord, Equicord, Powercord, GooseMod, Replugged) is reported as Info, not as malware. An unknown modification is Medium.
- Extra `.js` files in the same folder are reported too, at High when they carry the same indicators and Medium otherwise.
- The check runs on every scan and in the post-quarantine verification pass.

## 2.3.0 - 2026-12-16

- Cleanup verification: after the quarantine step the tool re-runs its removal checks and reports whether anything it can remove is still present.
- The result appears as a "Verifying the cleanup" section in the console, a "Cleanup verification" section in `report.html`, and a `verification` object in `report.json` with the checks that ran, the remaining items and any high-severity finding left for manual review.
- If an item could not be moved, the verification names it and the report says so instead of claiming a clean result. The deep sweep is repeated only when it had found something to quarantine, so the ordinary verification pass stays fast.

## 2.2.1 - 2026-12-16

- Restore now verifies every quarantined file against the SHA-256 recorded in `manifest.csv`. A file that changed since quarantine is refused instead of copied back.
- Restore also refuses a manifest entry whose backup path is outside the quarantine run folder.
- Every quarantined file is hashed after the move, so the manifest and HTML report show the hash of the bytes actually stored.

## 2.2.0 - 2026-12-15

- Every quarantine now writes `report.html` next to `report.json`: a readable browser report with the verdict, summary counts, what was moved or removed, every finding, hashes and backup file names.
- The HTML report is self-contained. It opens offline, runs no scripts, loads no remote resources, and escapes scanned paths and notes before displaying them.
- The quarantine `README.txt` now points to `report.html` and `report.json`.

## 2.1.2 - 2026-12-14

- Removed the README banner image and its social-card metadata. The repository no longer carries a PNG.
- The release archive now contains one top-level folder, so WinRAR or Explorer extracts everything into `MrBeast-Discord-Scam-Remover-2.1.2` instead of scattering four files on the desktop.

## 2.1.1 - 2026-12-14

- Fixed the engine trying to ask a question on a build runner with no console. CI now scans and exits, and never waits for input.

## 2.1.0 - 2026-12-14

- Removed every command-line switch. Double-click is the only interface.
- The deep sweep now runs on every scan.
- New flow: scan, quarantine, open the folder for review, then ask `y/n` before permanent deletion. The default is no.
- One quarantine folder per run, with `README.txt` and `manifest.csv`.
- If a quarantine exists, the next run offers to restore it before scanning.
- Execution traces are reported only. They are no longer deleted.
- The C2 firewall block is part of the quarantine confirmation instead of a separate command.
- README, docs and console text rewritten in a plainer voice. The banner is smaller.

## 2.0.0 - 2026-12-14

Reworked for people who are not analysts.

- Renamed to **MrBeast Discord Scam Remover** before the first public release. The repository, the launcher, the engine, the documentation and the release archive now use the campaign name; the detection logic is unchanged.
- `MrBeast-Discord-Scam-Remover.cmd`, a double-click launcher. It starts the engine, the engine scans, prints the findings with their paths, and asks before removing.
- Variant-tolerant detection. The loader is scored on obfuscation profile, runtime script construction, shellcode allocation, download and decryption calls, and filename pattern. Hashes are a fast path, not the only rule.
- New checks: VBS launchers, a redirected Startup folder, `Winlogon\Shell` and `Userinit`, `Image File Execution Options`, `SilentProcessExit`, Run dialog history.
- Quarantine with registry and task backups, and a CSV manifest. A keep-or-delete question handles the quarantine folder.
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
- Quarantine with `.reg` and task XML backups, and a CSV manifest.
- Local firewall rules for the known command and control addresses.
- Recursive sweep and JSON report.
