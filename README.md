# ClickFixGuard

A single-file Windows tool that finds the ClickFix loader and the fake "AdobeARM" implant, shows you where they are, and asks before removing anything.

It is built for the infection behind the "MrBeast $2,500 giveaway" and "free crypto casino credits" messages on Discord: a fake Cloudflare page, a pasted PowerShell command, a 5.9 MB unsigned payload, and persistence through the Startup folder.

```text
  +--------------------------------------------------------------------+
  |  ClickFixGuard 2.0.0                                               |
  |  ClickFix loader and AdobeARM implant: find, show, remove          |
  +--------------------------------------------------------------------+

  Scanning. Read-only until you answer the question at the end.

  Loader scripts in user-writable folders ............... 1 finding
       [HIGH] ClickFix loader script
              %TEMP%\S836.ps1
              568 KB - loader filename pattern; word-list obfuscation, 98% letters
  Startup folders ....................................... 1 finding
       [HIGH] Startup shortcut
              %APPDATA%\...\Startup\AdobeARM.lnk
              references AdobeARM; targets a script host -> wscript.exe "...\AdobeARM.vbs"
  Run and RunOnce keys .................................. clean
  ...
  Result
    6 finding(s): 5 high, 1 low, 0 medium, 0 info

  Removal plan
   1. ClickFix loader script        %TEMP%\S836.ps1            move to quarantine
   2. VBS launcher                  %APPDATA%\Adobe\ARM\...     move to quarantine
   ...

  Do you want to start the removal procedure? [Y/n]
```

---

## Why this exists

This started with a real infection on a real machine. A Discord message about a MrBeast giveaway, a page that asked to "verify you are human", a PowerShell command pasted into the Run dialog. The cleanup took an evening of reading Prefetch files and registry keys, and the guides online either skipped the persistence or told people to run another one-liner from a stranger.

So this repository is the tool I wished I had at the start, plus the analysis it was based on. It is deliberately boring: one PowerShell file you can read, a launcher you can double-click, and a quarantine folder you can undo.

---

## Download and run

You need Windows 10 or 11. PowerShell 5.1 is already installed on both.

1. Open the [Releases](../../releases) page and download `ClickFixGuard-2.0.0.zip`.
2. Extract the zip anywhere. Desktop is fine.
3. Double-click **`ClickFixGuard.cmd`**.
4. Answer the question at the end.

Windows will ask for administrator rights. Accept: scheduled tasks, services and WMI cannot be read without them. If you refuse, the tool still runs and simply reports those sections as unavailable.

If SmartScreen blocks the file because it came from the internet, click **More info** then **Run anyway**. If you prefer to clear the mark first, right-click the zip, **Properties**, tick **Unblock**, then extract.

There is no `irm ... | iex` one-liner in this project, on purpose. This tool exists because people paste commands from web pages.

---

## What it removes

| Artifact | Where | Why it matters |
|---|---|---|
| ClickFix loader | `%TEMP%\*.ps1`, `%WINDIR%\Temp`, `%APPDATA%` | Downloads and decrypts the in-memory stage |
| Launch command | `%TEMP%\curandle.txt` | Shows exactly what the page asked you to run |
| Stage 2 payload | `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%ProgramData%`, Desktop, Downloads | 5.9 MB unsigned executable, fakes Adobe ARM |
| VBS launcher | `%APPDATA%\Adobe\ARM\AdobeARM.vbs` and renamed copies | Starts the payload with C2 arguments |
| Startup shortcut | User and common Startup folder | The persistence. No Run key is used. |
| Autorun values | `Run`, `RunOnce`, `Policies\Explorer\Run` | Older variants of the same kit |
| Scheduled tasks | Task Scheduler | Variants that survive without the Startup folder |
| WMI consumers | `root\subscription` | Rare, but a classic ClickFix add-on |
| COM hijacks | `HKCU\Software\Classes\CLSID` | Points a trusted COM object at a file in `%TEMP%` |
| Execution traces | Prefetch, BAM, RunMRU | Evidence, reported and optionally deleted |

It also checks `AppInit_DLLs`, `Winlogon` shell and userinit, `Image File Execution Options`, `SilentProcessExit`, a redirected Startup folder, the hosts file and live connections to the known C2 addresses. Those are reported for review, not removed automatically.

A full audit takes about 10 seconds. `-Deep` adds a size and hash sweep of the profile, `ProgramData`, `Windows\Temp` and `Public`; `-ScanAllDrives` does the same on every fixed disk.

---

## The part most guides miss

The persistence in this infection is a shortcut in the Startup folder:

```text
Startup\AdobeARM.lnk -> wscript.exe -> AdobeARM.vbs -> AdobeARM.exe <C2 arguments>
```

There is no Run key, no RunOnce entry, no scheduled task and no service. A machine can have a completely clean autoruns list and still be infected, because the second stage starts at every logon through `wscript.exe`.

A check that needs no tools: legitimate Adobe ARM lives under `Program Files`. A copy at `%APPDATA%\Adobe\ARM\AdobeARM.exe` is not Adobe, regardless of what the version tab says.

The payload is also written to disk for a reason. It ran twice on the reference machine, ten hours apart, the second time at logon with full user rights. Removing files is not the same as ending that.

---

## Variants

Campaigns rebuild the payload per victim. New filename, new size, new C2, new AES key. Matching only on a hash list would catch almost nobody.

The tool scores behaviour instead: how the script is built, how it decodes, what it allocates, which folder it lives in, and what launches it. See [docs/VARIANTS.md](docs/VARIANTS.md) for the full matrix and for what it does not catch.

---

## Safety model

- **Audit first.** Without `-Remediate` the tool reads and prints. It writes nothing.
- **Quarantine, not delete.** Files move to `%USERPROFILE%\ClickFixGuard_Quarantine` with a `.quarantine` extension, so they cannot be started by accident.
- **Backups before removal.** Registry keys are exported to `.reg`, scheduled tasks to XML, WMI consumers to text.
- **Manifest.** Every run writes `manifest-<timestamp>.csv` with the original path, the hash and the result.
- **Undo.** `ClickFixGuard.cmd -Restore` puts back the files and registry keys from the newest manifest.
- **Narrow.** It removes only items it identifies. Your own tools, games and diagnostic scripts are not touched.
- **No network.** The tool makes no outbound connection. `-BlockC2` creates local firewall rules and nothing else.
- **Never executes a sample.** Files are only read, hashed and moved.

`-Purge` is the only destructive option and it is opt-in: it deletes the quarantine folder, which also removes your ability to restore.

---

## Options

| Command | What it does |
|---|---|
| `ClickFixGuard.cmd` | Guided audit, then asks before removing |
| `ClickFixGuard.cmd -Remediate` | Removes after the plan is shown, still asks |
| `ClickFixGuard.cmd -Remediate -Yes` | No questions, for scripts |
| `ClickFixGuard.cmd -WhatIf` | Shows the plan, changes nothing |
| `ClickFixGuard.cmd -Deep` | Adds the recursive sweep |
| `ClickFixGuard.cmd -ScanAllDrives` | Sweeps every fixed disk |
| `ClickFixGuard.cmd -CleanTraces` | Deletes Prefetch entries for the payload |
| `ClickFixGuard.cmd -BlockC2` | Adds outbound firewall rules for the C2 IPs |
| `ClickFixGuard.cmd -UnblockC2` | Removes those rules |
| `ClickFixGuard.cmd -Restore` | Undoes the newest run |
| `ClickFixGuard.cmd -ReportPath report.json` | Saves the findings as JSON |
| `ClickFixGuard.cmd -QuarantineDir D:\q` | Uses a different quarantine folder |

Running the engine directly works too:

```powershell
powershell -ExecutionPolicy Bypass -File .\src\ClickFixGuard.ps1 -WhatIf
```

---

## After the removal

Removing the file does not log the attacker out.

1. Reboot, then run the tool again. High findings must be zero.
2. Change passwords from a different device. Email first, because it is the reset path for everything else.
3. Discord: password, then 2FA, then Settings, Devices, Remove all. Check sent messages and warn your contacts.
4. Steam, banking, exchanges, VPN: password and session revocation.
5. If a wallet extension was open, treat the seed phrase as compromised. New wallet on a clean device, move the funds, revoke approvals.

A password change does not end an open session. Revoking the sessions is the step that matters, and it is the one most people skip.

---

## Limits

- It does not clean other malware families. It is narrow on purpose.
- It does not detect a fully recompiled payload with a new size and no matching markers. The persistence checks still catch the launcher in that case.
- It does not restore stolen credentials.
- It cannot remove a file that is running. Reboot and run it again.
- Services are reported, never removed automatically. Deleting a service is how you break a machine.
- If the infection used a mechanism that is not in the list above, the tool will say clean. The analysis in [docs/ANALYSIS.md](docs/ANALYSIS.md) explains how to check by hand.

The `-Remediate` path was tested end to end on a synthetic infection with a loader script, a payload, a VBS launcher, a Startup shortcut, a Run value and a scheduled task. All eight items were quarantined, backed up and then restored from the manifest without errors.

---

## FAQ

**Is this an antivirus?**
No. It targets one family and the persistence shapes around it. Keep a real antivirus.

**Do I have to run it as administrator?**
For the full scan, yes. Scheduled tasks, services and WMI need it. File checks work as a normal user.

**Can it break my machine?**
It moves files and removes the specific registry values and tasks it identified. Everything is backed up first. Nothing else is touched. Restore is one command.

**I pasted the command but the tool finds nothing.**
The loader may have been cleaned by Windows already. Run `-Deep`, and look at the Prefetch, BAM and RunMRU sections: they show what executed. If Defender is off on your machine, there is no AV telemetry either.

**Why does it report Defender as off?**
Because on some machines it is off. That is worth knowing before you trust a clean scan. The tool does not change Defender settings.

**Does it work on PowerShell 7?**
Yes. It is written for 5.1 and tested on 7.

**Why PowerShell and not C#?**
Because it runs on a fresh Windows install without a compiler, and you can read every line before executing it. A binary would ask for more trust than this project has earned.

---

## Repository layout

```text
ClickFixGuard.cmd          double-click launcher
src/ClickFixGuard.ps1      the engine, one file
docs/ANALYSIS.md           full chain analysis with hashes and timeline
docs/VARIANTS.md           what is detected and what is not
docs/QUICKSTART.md         five-minute guide
iocs/iocs.json             machine-readable indicators
tests/                     Pester tests
tools/Build-Release.ps1    builds the release archive
```

## Contributing

Samples, hashes, false positives and new persistence locations are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Do not attach live malware to an issue.

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

This tool is provided as is. It automates the removal steps documented in the analysis, on the assumption that you read the findings before answering yes. Use it on a machine you own or are authorised to administer.
