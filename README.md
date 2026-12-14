# ClickFixGuard

A single-file PowerShell tool that finds and removes the ClickFix loader and the fake "AdobeARM" implant described in [docs/ANALYSIS.md](docs/ANALYSIS.md).

![PowerShell 5.1](https://img.shields.io/badge/PowerShell-5.1%2B-blue)
![Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-lightgrey)
![License MIT](https://img.shields.io/badge/license-MIT-green)

```text
ClickFixGuard 1.0.0
Host: DESKTOP-EXAMPLE   User: user   Admin: False   2026-12-14T14:01:08

-- Startup folder --
  [HIGH] File: C:\Users\user\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\AdobeARM.lnk
        Target: C:\Windows\System32\wscript.exe C:\Users\user\AppData\Roaming\Adobe\ARM\AdobeARM.vbs

Summary
  1 finding(s): 1 high, 0 medium, 0 low, 0 info
  Read-only run. Re-run with -Remediate to apply the plan above.
```

---

## The problem this addresses

The ClickFix page asks you to open Run and paste a command. If you do, a PowerShell loader downloads AES-encrypted shellcode and runs it from memory, then drops a 5.9 MB unsigned executable disguised as Adobe ARM.

The part most cleanup guides miss: **the persistence is a shortcut in the Startup folder, not a registry Run key.** A machine can have zero suspicious Run entries and still be infected, because `wscript.exe` starts the VBS on every logon. The second execution is what turns a one-off infection into an incident.

This tool looks for the whole chain, not just the files:

| Stage | What it is | Where it lives |
|---|---|---|
| 1 | Obfuscated PowerShell loader, ~581 KB | `%TEMP%\*.ps1` |
| 1b | Launcher command written by the kit | `%TEMP%\curandle.txt` |
| 2 | Unsigned payload, 5,938,176 bytes | `%TEMP%\<random>.exe` |
| 2b | Copy used for persistence | `%APPDATA%\Adobe\ARM\AdobeARM.exe` |
| 3 | VBS launcher with C2 arguments | `%APPDATA%\Adobe\ARM\AdobeARM.vbs` |
| 4 | Startup shortcut | `...\Startup\AdobeARM.lnk` |
| 5 | In-memory shellcode from the C2 | Never written to disk |

---

## Quick start

Requires Windows PowerShell 5.1 or PowerShell 7. No modules, no installation, no network access.

1. Download the script and **read it**. It is one file, about 700 lines.
2. Open a normal PowerShell window and run the audit:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\src\ClickFixGuard.ps1
```

3. If it reports findings, apply the remediation:

```powershell
.\src\ClickFixGuard.ps1 -Remediate
```

4. Reboot, then run the audit again. It should be clean.

Elevation is only needed for scheduled tasks, WMI subscriptions and firewall rules. The file checks run fine as a standard user.

> There is no `irm ... | iex` one-liner on purpose. This tool exists because people paste commands from web pages. Download the file, open it, read it, then run it.

---

## Safety model

The defaults are deliberately boring.

- **Read-only unless you pass `-Remediate`.** The audit never writes, moves or deletes anything.
- **Quarantine, not delete.** Files are moved to `%USERPROFILE%\ClickFixGuard_Quarantine` with a manifest containing the original path and the SHA-256.
- **Backups before removal.** Registry keys are exported to `.reg` files, scheduled tasks to XML.
- **Only identified artefacts are touched.** File matching is by known hash, by the loader/payload size profile in `%TEMP%`, or by an exact path used by this family. Nothing else is removed.
- **BAM entries are never modified.** They are read-only evidence.
- **Services are reported, not removed.** Deleting a service automatically is how you break a machine. The tool tells you what to look at.
- **No telemetry, no network calls.** The only outbound action is optional and local: firewall rules via `-BlockC2`.

If something is reported that you believe is legitimate, do not run `-Remediate` until you have looked at it. The tool prints, for every finding, the exact path and the reason.

---

## What it checks

| Check | Severity | Remediation |
|---|---|---|
| Known stage-1 and stage-2 file names in `%TEMP%` | High | Quarantine |
| Any `.ps1` over 300 KB in `%TEMP%` | Medium | Manual |
| Files matching the payload size profile, hash-verified | High | Quarantine |
| `%APPDATA%\Adobe\ARM` contents | High / Medium | Quarantine if hash matches |
| Startup shortcuts that call `wscript`/`cscript` with a `.vbs` | High | Quarantine |
| Run/RunOnce values with `powershell -w hidden ... .ps1`, `wscript ... .vbs`, or `AdobeARM` | High | Remove value, key exported |
| Scheduled tasks calling a script host or a hidden PowerShell | High | Unregister, XML exported |
| Services with `ImagePath` under `AppData`, `Users\Public` or `Windows\Temp` | High | Manual |
| WMI `CommandLineEventConsumer` with a suspicious command line | High | Remove consumer |
| COM hijack: `HKCU\...\CLSID\*\InprocServer32` pointing into `AppData` or `Temp` | High | Remove key, exported |
| `AppInit_DLLs`, unknown `Winlogon\Notify` entries | Medium | Manual |
| Prefetch entries for the payload | Medium | Optional, `-CleanTraces` |
| Active connections to the C2 addresses | High | Investigate |
| Hosts file entries for the C2 addresses | Medium | Manual |
| Defender service state | Info | Report only |

`-Deep` adds a recursive sweep by exact file size and hash over the profile, `ProgramData`, `Windows\Temp` and `Public`. `-ScanAllDrives` runs the same sweep on every fixed drive. Both are slow and only worth running when you want certainty.

---

## Options

| Option | Description |
|---|---|
| `-Remediate` | Apply the remediation plan. Without it the run is read-only. |
| `-QuarantineDir <path>` | Where to store quarantined files and backups. Default `%USERPROFILE%\ClickFixGuard_Quarantine`. |
| `-Purge` | Delete the quarantine folder after remediation. |
| `-BlockC2` | Add outbound firewall rules for the three known C2 addresses. Requires elevation. |
| `-UnblockC2` | Remove the rules created by `-BlockC2`. |
| `-CleanTraces` | Delete Prefetch entries related to the payload. |
| `-Deep` | Recursive size and hash sweep of user-writable locations. |
| `-ScanAllDrives` | Recursive sweep on every fixed drive. |
| `-ReportPath <file>` | Write findings to JSON. |

Standard `-WhatIf` and `-Confirm` work as expected because the script uses `SupportsShouldProcess`.

---

## Reading the output

Every finding is printed when it is found:

```text
[HIGH] File: C:\Users\user\AppData\Roaming\Adobe\ARM\AdobeARM.vbs
       Known sample: AdobeARM.vbs launcher
```

- `High` means it matches this family directly. Act on it.
- `Medium` means it matches the profile but not a known hash. Look at it before deciding.
- `Low` and `Info` are context: empty malware folders, Defender state, execution traces.

The final plan lists only the items the tool can remove itself. Findings marked `Manual review` stay in the report for you to handle.

---

## Removing the firewall rules

```powershell
.\src\ClickFixGuard.ps1 -UnblockC2
```

Rules are named `ClickFixGuard - C2 block <ip>`, so you can also remove them from Windows Defender Firewall by hand.

---

## What this tool does not do

- It does not restore stolen credentials. If the implant ran, rotate everything from a clean device. See section 10 of the analysis.
- It does not remove a payload that is already running in memory. Reboot after remediation, or terminate `wscript`/`AdobeARM` first.
- It does not detect a recompiled payload with a new hash and a new size. If you have such a sample, open an issue with the hash and the file size, and it gets added.
- It does not clean other malware families. It is narrow on purpose: narrow tools have fewer false positives.

---

## Indicators used

Full list in [iocs/iocs.json](iocs/iocs.json).

```text
Hashes (SHA-256)
BF90FD5B423AF3520413B5D6683839D98445535D15045E9C8966C858B8060B12  stage 1 loader
732CB4ED71E84810C4EFFC9AD84734B67AF0D590E217EDE06C710E7B79200F46  stage 2 payload / AdobeARM.exe
17EE0D0015B14D44F2220E7C47F1198DF199F4A40C3CB62B9CE4803221505AB7  AdobeARM.vbs
98750C970207C7E1AB191DB617A13CEF6FE6685B94F241BDC20108F3B78280F6  Startup shortcut

Network
http://85.234.100.31/yrjrs/sjrhsd.bba
68.164.4.84:123
81.127.234.248:21101
```

Hashes are likely unique per campaign. The path and behaviour checks matter more than the hashes.

---

## FAQ

**Is this an antivirus?**
No. It is a targeted removal script for one family. It does not replace an antivirus, and it does not scan for anything else.

**Can it break my machine?**
It only touches items it identifies. Files are quarantined, registry keys are exported first, tasks are exported to XML. The destructive step is yours: `-Purge` deletes the backups.

**I ran it and it found nothing, but I pasted the command.**
Check the Prefetch and BAM output, and run `-Deep`. If the page ran the loader, the temp files may have been cleaned by the system already, but the execution traces remain.

**Why is Defender reported as off?**
Because on the reference host it was disabled on purpose months earlier, and that is worth knowing: no AV telemetry means no second opinion. The tool does not change Defender settings.

**Does it work on PowerShell 7?**
Yes. The script is written for 5.1 and tested on 7.

---

## Contributing

Samples, hashes, false-positive reports and new persistence locations are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Please do not attach live malware to an issue; share a hash or a link to a public sandbox report instead.

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

This tool is provided as-is, without warranty. It automates the removal steps documented in the analysis, on the assumption that you have reviewed the findings first. Use it on a machine you own or are authorised to administer.
