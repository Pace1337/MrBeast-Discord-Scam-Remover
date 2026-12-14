# MrBeast Discord Scam: Malware and Hack Removal (Windows)

![MrBeast Discord Scam Remover - malware and hack removal for Windows](docs/og.png)

Someone sent you a MrBeast giveaway on Discord. You clicked, a page asked you to "verify you are human", and you pasted a command. This tool checks whether that command installed the **MrBeast Discord scam malware**, shows you every file, shortcut and registry entry it can find, and asks before removing anything.

It is one PowerShell file and one `.cmd` you can double-click. No installer, no account, no network connection. Files are quarantined, never deleted, and one command undoes the whole run.

Project page: <https://pace1337.github.io/MrBeast-Discord-Scam-Remover/>

```text
  +--------------------------------------------------------------------+
  |  MrBeast Discord Scam Remover 2.0.0                                |
  |  MrBeast scam malware and AdobeARM implant: find and remove        |
  +--------------------------------------------------------------------+

  Scanning. Read-only until you answer the question at the end.

  Loader scripts in user-writable folders ............... 1 finding
       [HIGH] MrBeast scam loader script
              %TEMP%\S836.ps1
              568 KB - loader filename pattern; word-list obfuscation, 98% letters
  Startup folders ....................................... 1 finding
       [HIGH] Startup shortcut
              %APPDATA%\...\Startup\AdobeARM.lnk
              references AdobeARM; targets a script host -> wscript.exe "...\AdobeARM.vbs"
  Run and RunOnce keys .................................. clean
  ...

  Removal plan
   1. MrBeast scam loader script     %TEMP%\S836.ps1        move to quarantine
   2. VBS launcher                   %APPDATA%\Adobe\ARM\... move to quarantine
   ...

  Do you want to start the removal procedure? [Y/n]
```

---

## Am I infected?

Four checks you can do without downloading anything:

1. Did you paste a PowerShell command from a page that wanted to prove you were human? That is the infection step, not a verification step.
2. Does `%APPDATA%\Adobe\ARM\AdobeARM.exe` exist? Adobe ARM lives in `Program Files`. A copy in your roaming profile is not Adobe, whatever its version tab says.
3. Does your Startup folder contain `AdobeARM.lnk`, or any shortcut that starts `wscript.exe` with a `.vbs` file? Press `Win+R`, type `shell:startup`, look.
4. Are your Run keys empty? That proves nothing. This family does not use them.

If the first answer is yes, run the tool. It takes about ten seconds.

## What the MrBeast Discord scam is

The message promises a share of a $2,500 MrBeast giveaway, or free credits on a crypto casino. It links to a page styled like Cloudflare that asks you to complete a "human check". The check is a keyboard shortcut and a command to paste into the Run dialog:

```text
powershell.exe -w h -nop -ep bypass -File S836.ps1
```

That command downloads a 5.9 MB executable disguised as Adobe ARM, starts it from memory, and installs persistence through the Startup folder. The payload talks to three command and control addresses and is built to survive a reboot. The full chain, with hashes and timestamps, is in [docs/MRBEAST-DISCORD-SCAM-ANALYSIS.md](docs/MRBEAST-DISCORD-SCAM-ANALYSIS.md).

The scam impersonates MrBeast. MrBeast, YouTube and Discord are not involved, and this project is not affiliated with any of them.

---

## Why this exists

This started with a real infection on a real machine. A Discord message about a MrBeast giveaway, a page that asked to "verify you are human", a PowerShell command pasted into the Run dialog. The cleanup took an evening of reading Prefetch files and registry keys, and the guides online either skipped the persistence or told people to run another one-liner from a stranger.

So this repository is the tool I wished I had at the start, plus the analysis it was based on. It is deliberately boring: one PowerShell file you can read, a launcher you can double-click, and a quarantine folder you can undo.

---

## Download and run

You need Windows 10 or 11. PowerShell 5.1 is already installed on both.

1. Open the [Releases](../../releases) page and download `MrBeast-Discord-Scam-Remover-2.0.0.zip`.
2. Extract the zip anywhere. Desktop is fine.
3. Double-click **`MrBeast-Discord-Scam-Remover.cmd`**.
4. Answer the question at the end.

Windows will ask for administrator rights. Accept: scheduled tasks, services and WMI cannot be read without them. If you refuse, the tool still runs and simply reports those sections as unavailable.

If SmartScreen blocks the file because it came from the internet, click **More info** then **Run anyway**. If you prefer to clear the mark first, right-click the zip, **Properties**, tick **Unblock**, then extract.

There is no `irm ... | iex` one-liner in this project, on purpose. This tool exists because people paste commands from web pages.

---

## What it removes

| Artifact | Where | Why it matters |
|---|---|---|
| MrBeast scam loader | `%TEMP%\*.ps1`, `%WINDIR%\Temp`, `%APPDATA%` | Downloads and decrypts the in-memory stage |
| Launch command | `%TEMP%\curandle.txt` | Shows exactly what the page asked you to run |
| Stage 2 payload | `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%ProgramData%`, Desktop, Downloads | 5.9 MB unsigned executable, fakes Adobe ARM |
| VBS launcher | `%APPDATA%\Adobe\ARM\AdobeARM.vbs` and renamed copies | Starts the payload with C2 arguments |
| Startup shortcut | User and common Startup folder | The persistence. No Run key is used. |
| Autorun values | `Run`, `RunOnce`, `Policies\Explorer\Run` | Older variants of the same kit |
| Scheduled tasks | Task Scheduler | Variants that survive without the Startup folder |
| WMI consumers | `root\subscription` | Rare, but a classic add-on for this kit |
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

The tool scores behaviour instead: how the script is built, how it decodes, what it allocates, which folder it lives in, and what launches it. See [docs/MRBEAST-DISCORD-SCAM-VARIANTS.md](docs/MRBEAST-DISCORD-SCAM-VARIANTS.md) for the full matrix and for what it does not catch.

The same loader also appears under the technical name **ClickFix** or **Operation CloudFix** in vendor reports. The detection is the same; only the lure changes.

---

## Safety model

- **Audit first.** Without `-Remediate` the tool reads and prints. It writes nothing.
- **Quarantine, not delete.** Files move to `%USERPROFILE%\MrBeastScam_Quarantine` with a `.quarantine` extension, so they cannot be started by accident.
- **Backups before removal.** Registry keys are exported to `.reg`, scheduled tasks to XML, WMI consumers to text.
- **Manifest.** Every run writes `manifest-<timestamp>.csv` with the original path, the hash and the result.
- **Undo.** `MrBeast-Discord-Scam-Remover.cmd -Restore` puts back the files and registry keys from the newest manifest.
- **Narrow.** It removes only items it identifies. Your own tools, games and diagnostic scripts are not touched.
- **No network.** The tool makes no outbound connection. `-BlockC2` creates local firewall rules and nothing else.
- **Never executes a sample.** Files are only read, hashed and moved.

`-Purge` is the only destructive option and it is opt-in: it deletes the quarantine folder, which also removes your ability to restore.

---

## Options

| Command | What it does |
|---|---|
| `MrBeast-Discord-Scam-Remover.cmd` | Guided audit, then asks before removing |
| `... -Remediate` | Removes after the plan is shown, still asks |
| `... -Remediate -Yes` | No questions, for scripts |
| `... -WhatIf` | Shows the plan, changes nothing |
| `... -Deep` | Adds the recursive sweep |
| `... -ScanAllDrives` | Sweeps every fixed disk |
| `... -CleanTraces` | Deletes Prefetch entries for the payload |
| `... -BlockC2` | Adds outbound firewall rules for the C2 IPs |
| `... -UnblockC2` | Removes those rules |
| `... -Restore` | Undoes the newest run |
| `... -ReportPath report.json` | Saves the findings as JSON |
| `... -QuarantineDir D:\q` | Uses a different quarantine folder |

Running the engine directly works too:

```powershell
powershell -ExecutionPolicy Bypass -File .\src\MrBeast-Discord-Scam-Remover.ps1 -WhatIf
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
- If the infection used a mechanism that is not in the list above, the tool will say clean. The analysis in [docs/MRBEAST-DISCORD-SCAM-ANALYSIS.md](docs/MRBEAST-DISCORD-SCAM-ANALYSIS.md) explains how to check by hand.

The `-Remediate` path was tested end to end on a synthetic infection with a loader script, a payload, a VBS launcher, a Startup shortcut, a Run value and a scheduled task. All eight items were quarantined, backed up and then restored from the manifest without errors.

---

## FAQ

**Is the MrBeast Discord giveaway real?**
No. MrBeast does not run giveaways through random Discord users or "human check" pages. The message uses his name and face to make a malware download look like a prize. Treat any MrBeast giveaway that asks you to paste a command as a scam.

**What is the MrBeast Discord malware?**
A PowerShell loader disguised as a Cloudflare human check. It downloads an unsigned executable disguised as Adobe ARM, runs it from memory, and keeps it alive through a shortcut in your Startup folder. The technical name for the lure is ClickFix; the payload in this campaign is a remote access implant.

**Can it steal my Discord account?**
Yes. The payload is built to run commands, take screenshots, log keystrokes and read browser data. If it ran with your user rights, assume any session open at that moment is compromised. Changing the password is not enough: revoke the sessions in Discord Settings, Devices.

**I pasted the command. Am I hacked?**
If the command started with `powershell -w h -nop -ep bypass`, yes, treat the machine as compromised until this tool or a manual cleanup says otherwise. If Windows blocked it or you closed the window before the download finished, you may be fine, but check the four signs above.

**Is this tool safe?**
It is plain PowerShell, readable line by line, with no obfuscation and no network code. It changes nothing unless you answer yes to the removal prompt. Every removal is backed up and reversible with `-Restore`.

**My antivirus says the machine is clean. Can I trust it?**
Not on its own. On the reference machine, Defender had been turned off months earlier and the payload still ran. The scan here checks persistence locations that a file-only antivirus scan does not read, and it reports Defender's state in the result.

**Is the MrBeast Discord file a virus?**
It is malware, and calling it a virus is close enough. The loader is a PowerShell script, the payload is a Windows executable, and neither is signed by the company it pretends to come from. Do not open it to "see what it is".

**Does it work on Windows 10 and 11?**
Yes. Windows PowerShell 5.1 is enough; PowerShell 7 also works. No Python, no .NET SDK, no installation.

**Will it remove my own tools or game files?**
It removes only what matches the loader, payload, launcher and persistence rules. It skips signed binaries, per-user installs under `%LOCALAPPDATA%\Programs`, and anything on your Desktop or Downloads unless the hash is a known sample.

**Why do some articles call this ClickFix?**
ClickFix is the name the industry gave the "paste this command to prove you are human" trick. The MrBeast Discord scam is one campaign that uses it. Same technique, different bait.

---

## Not affiliated with MrBeast

This project is not affiliated with, endorsed by, or connected to MrBeast, YouTube, Discord, Adobe or Microsoft. MrBeast is being impersonated by the scammers. Adobe and Adobe ARM are trademarks of Adobe Inc. The tool is defensive: it removes the fake files, it does not attack anyone.

---

## Repository layout

```text
MrBeast-Discord-Scam-Remover.cmd   double-click launcher
src/MrBeast-Discord-Scam-Remover.ps1   the engine, one file
docs/MRBEAST-DISCORD-SCAM-ANALYSIS.md  full chain analysis with hashes and timeline
docs/MRBEAST-DISCORD-SCAM-VARIANTS.md  what is detected and what is not
docs/MRBEAST-DISCORD-SCAM-REMOVAL.md   five-minute guide
iocs/mrbeast-discord-scam-iocs.json    machine-readable indicators
tests/                                  Pester tests
tools/Build-Release.ps1                 builds the release archive
```

## Contributing

Samples, hashes, false positives and new persistence locations are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Do not attach live malware to an issue.

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

This tool is provided as is. It automates the removal steps documented in the analysis, on the assumption that you read the findings before answering yes. Use it on a machine you own or are authorised to administer.
