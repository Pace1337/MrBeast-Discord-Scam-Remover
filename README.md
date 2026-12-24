# MrBeast Discord Scam: Malware and Hack Removal (Windows)

[![CI](https://github.com/Pace1337/MrBeast-Discord-Scam-Remover/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Pace1337/MrBeast-Discord-Scam-Remover/actions/workflows/ci.yml)

Someone sent you a MrBeast giveaway on Discord. You clicked, the page asked you to "verify you are human", and you pasted a command. This tool checks whether that command installed the **MrBeast Discord scam malware**. It shows you every file, shortcut and registry entry it can find, then removes or repairs them after you say yes. Everything gets a backup in a quarantine folder first, the tool re-checks the machine, and only then asks whether to delete that folder.

It is one PowerShell file and one `.cmd` you double-click. No installer, no account, no network connection, and no switches to remember. Built by [Pace1337](https://github.com/Pace1337).

[Project page](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/) · [Changelog](CHANGELOG.md) · [Releases](../../releases)

```text
  +--------------------------------------------------------------------+
  |  MrBeast Discord Scam Remover 3.1.0                                |
  |  MrBeast scam malware and AdobeARM implant: find and remove        |
  +--------------------------------------------------------------------+

  Scanning. Nothing changes until you answer the questions at the end.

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

  What I will remove and repair
  -----------------------------
   1. MrBeast scam loader script     %TEMP%\S836.ps1        move to quarantine
   2. VBS launcher                   %APPDATA%\Adobe\ARM\... move to quarantine
   ...

  Remove and repair these now? I will block the known C2 addresses
  and domains too if Windows lets me. [Y/n]
  ...
  Verifying the cleanup
  ---------------------
   Re-ran 29 removal checks: nothing from this family remains.
  Quarantine folder: C:\Users\you\MrBeastScam_Quarantine\20261214-153000
  Report: C:\Users\you\MrBeastScam_Quarantine\20261214-153000\report.html
  Delete this quarantine folder for good? [y/N]
```

---

## Am I infected?

Four checks you can do without downloading anything:

1. Did you paste a PowerShell command from a page that wanted to prove you were human? That was the infection step, not a verification step.
2. Open `%APPDATA%\Adobe\ARM`. Real Adobe ARM lives in `Program Files`. A copy in your roaming profile is not Adobe, whatever the version tab says.
3. Press `Win+R`, type `shell:startup`. Look for `AdobeARM.lnk`, or any shortcut that starts `wscript.exe` with a `.vbs` file.
4. Empty Run keys prove nothing. This family does not use them.

If the first answer is yes, run the tool. It takes a minute or two because the deep sweep is always on.

## What the MrBeast Discord scam is

The message promises a share of a $2,500 MrBeast giveaway, or free credits on a crypto casino. The link opens a page styled like Cloudflare with a "human check". The check is a keyboard shortcut and a command to paste into the Run dialog:

```text
powershell.exe -w h -nop -ep bypass -File S836.ps1
```

That command downloads a 5.9 MB executable disguised as Adobe ARM, starts it from memory, and adds a shortcut to your Startup folder so it comes back after a reboot. The reference sample talks to three command and control addresses; the wider family uses a list of 27 domains and five addresses, and the tool checks for all of them and blocks them locally during the cleanup. The full chain, with hashes and timestamps, is in [docs/MRBEAST-DISCORD-SCAM-ANALYSIS.md](docs/MRBEAST-DISCORD-SCAM-ANALYSIS.md).

The scam impersonates MrBeast. MrBeast, YouTube and Discord are not involved, and this project is not affiliated with any of them.

---

## Why this exists

This started with a real infection on a real machine. A Discord message about a MrBeast giveaway, a page that asked to "verify you are human", a PowerShell command pasted into the Run dialog. Cleaning it took an evening of reading Prefetch files and registry keys. The guides I found either skipped the persistence or told me to paste another one-liner from a stranger.

So this is the tool I wanted at the start, plus the notes I took along the way. It is small on purpose: one PowerShell file you can read, one launcher you can double-click, and a quarantine folder you can undo.

---

## Download and run

You need Windows 10 or 11. PowerShell 5.1 is already installed on both.

1. Open the [Releases](../../releases) page and download the latest `MrBeast-Discord-Scam-Remover-3.1.0.zip`.
2. Extract the zip anywhere. Desktop is fine. The archive has one top-level folder, so WinRAR and Explorer both unpack everything inside `MrBeast-Discord-Scam-Remover-3.1.0`.
3. Double-click **`MrBeast-Discord-Scam-Remover.cmd`**.
4. Let Windows ask for administrator rights. Scheduled tasks, services and WMI cannot be read without them. If you refuse, the tool still runs and skips those checks.
5. Read the findings, then answer the questions. Confirmed infection items get one question. Items that could be yours are asked about one by one, and the default is no. The tool removes and repairs what you agreed to, re-checks its removal rules and records whether anything is left. Then it opens the folder with `report.html`, a readable summary you can open in a browser, plus `README.txt` and `manifest.csv`. The last question is whether to delete that folder. The default is no.

Windows will mark the zip as coming from the internet. If SmartScreen blocks it, click **More info**, then **Run anyway**. Or right-click the zip, **Properties**, tick **Unblock**, then extract.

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
| Clipboard lure | Windows clipboard | A ClickFix-style command left on the clipboard. After you say yes, a copy is saved in quarantine and the clipboard is cleared. Restore never puts the text back |
| Fake AI editor extension | VS Code, VS Code Insiders, Antigravity, Cursor, Windsurf and Positron extension folders | The Geaix/Alpme family. The extension folder moves to quarantine. Then change passwords and revoke sessions |
| Fake Java runtime DLL | `%TEMP%` update-style staging folders | Rogue `jli.dll` loaded by a signed `javaw.exe`. The launcher is stopped and the DLL quarantined; the other files are asked about |
| Browser hijack guard | Browser profiles, extension policy keys, running browsers, Start Menu and taskbar shortcuts | Family extensions are quarantined, policies that force a non-store extension are removed, and bad launch flags are taken off the shortcut. Unpacked add-ons and store policies are asked about |
| AI agent abuse guard | `%LOCALAPPDATA%\PDFViewer*`, `%TEMP%\PDFViewer*`, browser extension folders, scheduled tasks, processes, OpenCode config | The 2026 ClickFix campaign's fake PDF Viewer extension, `PDFViewerMaintenance` task, `run-ai.ps1` runner and `wln.ink` config. Stopped, unregistered and quarantined |
| TerminalFix guard | `ProgramData` backup-vendor folders, hidden three-digit profile folders, `Public\python`, Run values, scheduled tasks, processes | The December 2026 TerminalFix intrusion: hidden backup-vendor-themed folders with `bin.exe`, `Public\python\client.py`, Run, task and process references and live ClickFix-style command lines. Stopped, unregistered and quarantined |
| ClickFix DLL sideload staging | `%TEMP%`, Windows Temp, Public, ProgramData, Downloads, profile folders and LocalAppData staging folders | A signed executable beside an unsigned DLL, known abused hosts, known malicious DLL hashes and matching Run values or scheduled tasks. Confirmed pairs are quarantined; Medium pairs are asked about |
| KongTuke and CrashFix | Windows Themes folder, Public, hidden browser profile, AppData Python folders, extension folders, personal scripts, Run values, tasks, processes | SUOMIRAT backdoor files, the NexShield extension and ModeloRAT are removed. Scripts changed by the worm are repaired and kept |
| Fake game cheats and GTA 6 installers | `ProgramData\Windows\Microsoft`, loader folders, `.local\bin`, Downloads, hidden tasks, registry storage, processes | Mops Stealer, REVSTEALER and the infostealer from fake GitHub cheat pages. Stopped, unregistered and quarantined |
| Weakened security settings | Defender exclusions and cloud protection, SmartScreen, blocked Task Manager, Registry Editor or Command Prompt | Exclusions added by malware are removed. Settings that could be yours are asked about, and every change can be restored |
| Hidden logon hooks | `UserInitMprLogonScript`, Command Processor `AutoRun`, legacy `Load`/`Run`, screen saver, local Group Policy scripts | Programs that start at logon without appearing in the Startup folder. Removed when they match a known pattern, otherwise asked about |
| Autorun values | `Run`, `RunOnce`, `Policies\Explorer\Run` | Older variants of the same kit |
| Scheduled tasks | Task Scheduler | Variants that survive without the Startup folder |
| WMI consumers | `root\subscription` | Rare, but a classic add-on for this kit |
| COM hijacks | `HKCU\Software\Classes\CLSID` | Points a trusted COM object at a file in `%TEMP%` |
| Leftover traces | Run dialog history, PowerShell history, DNS cache | The pasted command and the looked-up C2 domains. Cleaned after one yes, with a copy of the history saved first |
| Evidence | Prefetch, BAM, PowerShell script-block log | Proof that something ran. Reported and left alone |
| Family indicators | `%TEMP%`, profile folders, `ProgramData` | Known payload names (`Berok.exe`, `Retev.exe`), `PokerFace` and `Luckyware` markers and C2 domains. Files in Desktop, Downloads and Public, generic markers and signed files are asked about one by one |

It also checks `AppInit_DLLs`, `Winlogon` shell and userinit, `Image File Execution Options`, `SilentProcessExit`, a redirected Startup folder, the hosts file for C2 addresses and domains, the DNS cache, and live connections to the five known C2 addresses and two addresses used by the fake cheat campaigns. A changed `Winlogon` value goes back to the Windows default, a `SilentProcessExit` monitor and C2 lines in the hosts file are removed, and a program connected to a C2 address is stopped. The others can be set by real software, so the tool asks first.

It also checks the Discord client itself. Token stealers often replace the `discord_desktop_core\index.js` loader inside Discord. A stock install is one line; a modified file with token, webhook, network or code-evaluation indicators is a High finding, and so is `profapi.dll` inside a Discord `app-*` folder, since that system DLL does not belong there. After one yes the tool closes Discord if you allow it, saves a copy of the modified loader, puts the original line back and quarantines the DLL. An unknown change is asked about first. Known client mods such as BetterDiscord and Vencord are reported as Info and left alone. If Discord does not start afterwards, reinstall it from discord.com. Either way, change the password and revoke sessions.

The wider family is covered too. Running `Berok.exe` or `Retev.exe` processes are stopped. `domain_actions.dll` and `well_known_domains.dll` in the Edge profile `Domain Actions` and `Well Known Domains` folders are quarantined when they are confirmed. A malicious Visual Studio `PreBuildEvent` is emptied and the project file is kept. Scheduled tasks that run from a user-writable folder, and an infected Windows SDK `windows.h` or `imgui_impl_win32.cpp`, are asked about; for those source files you then restore a clean copy. Very recent writes to browser saved-password files and the Discord token store are only reported, because the files are yours.

**ClickFix 2026 guard.** The clipboard is checked for ClickFix-style lures: download-and-run one-liners that also use hidden or encoded PowerShell, remote `mshta` or `msiexec`, `regsvr32` or `rundll32` remote scriptlets, the browser-cache batch trick (`for /r` with `copy` into a `.bat` or `.cmd`) and fake verification ZIP names. Version 2.9.0 also catches obfuscated `&('i'+'e'+'x')` Invoke-Expression calls, custom request headers, JSON-escaped `http:\/\/` URLs, headless `conhost --headless ... powershell`, fake Cloudflare terminal banners and the 2026 TerminalFix delivery domains `cloudredirect.online` and `forest-pet.com` (plus `qurl.sh` when another signal is present). A plain `irm ... | iex` install one-liner is ignored unless another signal is present, so ordinary developer instructions do not trigger it. A clipboard lure is a Medium finding. When you say yes, the tool saves the text as `clipboard_lure.txt` in the quarantine folder and clears the clipboard. Restore never puts clipboard text back and keeps the folder with the copy. The same patterns in Run dialog history and in the last 5,000 lines of PowerShell history (`ConsoleHost_history.txt`) are Low traces that the tool can clean after one yes; a copy is saved first. PowerShell history is also scanned in 12-line windows for multi-line TerminalFix pastes, and single-part interactive blocks in the PowerShell Operational script-block log (event ID 4104, last 30 days, up to 1,500 newest events) are checked for the same lures. Lures that reference the 2026 AI agent campaign domain `wln.ink` or its `run-ai.ps1` or `prompt-default.json` runner are scored as ClickFix lures too. If the clipboard is the only finding, the hosts file and firewall are not touched.

**Fake AI coding extensions.** The scan looks in the VS Code, VS Code Insiders, Antigravity, Cursor, Windsurf and Positron extension folders for the 2026 Geaix/Alpme family: trojanized AI coding extensions distributed from fake AI sites. An extension folder with a family brand name, or a bundle whose first or last 256 KB contains a family endpoint or marker, is reported as High. After one yes the extension folder moves to quarantine. Then change passwords and revoke sessions from a clean device.

**Fake Java runtime sideload.** The next stage of that family drops a signed `javaw.exe` and a rogue `jli.dll` in a `%TEMP%` folder with an update-style name such as `wuauclt-b38806a7` or `runtime_d43f300e`. The tool checks those staging folders for `jli.dll`. The known fake hash or an unsigned `jli.dll` is a High finding and is quarantined after one yes. A signed `jli.dll` and the other files in the folder (`javaw.exe`, `vcruntime140.dll`, scripts) are asked about. A `javaw.exe` or `java.exe` running from one of those folders is stopped. The fake AI delivery domains are also reported as Low DNS-cache traces; they are not added to the 27-domain hosts block or the firewall rules.

**Browser hijack guard.** Version 2.7.0 checks browser profiles, extension policies, running browsers and shortcuts for hijacks:

- **Forced extension policies.** `ExtensionInstallForcelist` and `ExtensionSettings` keys for Edge, Chrome, Brave, Chromium and Vivaldi in HKLM and HKCU, plus Firefox `distribution\policies.json`. A non-store update URL is High; an official store URL is Medium.
- **Unpacked or temporary add-ons.** Chromium `Preferences` entries marked unpacked (location 4) or loaded from the command line (location 8), or installed from a Temp or Downloads path outside the profile, and active Firefox add-ons from `app-temporary` or a Temp or Downloads path outside the profile, are Medium findings.
- **Family-matching extensions.** Installed browser extension folders whose name, `manifest.json` or JavaScript files contain a family marker, C2 domain or Geaix/Alpme brand or endpoint are High findings.
- **Launch flags.** Running browsers and Start Menu or taskbar shortcuts with `--load-extension`, `--disable-extensions-except` or `--remote-debugging-port` / `--remote-debugging-pipe` are findings: High when an extension path is in Temp or Downloads, Medium otherwise.

Since version 3.0.0 confirmed hijacks are fixed after one yes: the family extension moves to quarantine, the policy that forces a non-store extension is removed with a backup, and the flag is taken off the shortcut while the shortcut stays. A store policy, an unpacked extension or a debugging flag could be yours, so each one is asked about and the default is no. The browser has to close for some of these, and the tool asks before it closes it. Then change passwords and revoke sessions from a clean device.

**AI agent abuse guard.** Version 2.8.0 checks the December 2026 ClickFix campaign that abuses AI coding agents such as OpenCode as a task runner (Microsoft Security Blog, 2026-12-08):

- **Fake PDF Viewer staging folders.** `%LOCALAPPDATA%\PDFViewer` and `PDFViewerExt`, plus folders with those names under `%TEMP%`, are checked for the campaign runner files `run-ai.ps1`, `prompt.md` and `prompt-default.json`. Runner files present is High; the folder alone is a Medium review note.
- **Fake PDF Viewer browser extension.** Chromium profile extension folders with the known campaign ID `kklpcoclpjjfiboodbmcpogicnanoopp` or a `manifest.json` that references `wln.ink`, and the known-ID `Local Extension Settings` folder, are High.
- **Hourly task and running processes.** The `PDFViewerMaintenance` scheduled task, or a task that references `wln.ink`, `run-ai.ps1`, `prompt-default.json` or `PDFViewer`, is High. Processes whose command line or path references the domain, runner or PDFViewer folders are High.
- **OpenCode configuration.** An `OPENCODE_CONFIG` override pointing at the campaign files, and OpenCode config files that reference `wln.ink` or the runner, are High; a PDFViewer-only mention is Medium.

Since version 3.0.0 these are removed after one yes: the process is stopped, the task and the `OPENCODE_CONFIG` override are removed with a backup, and the staging folder, the extension and an infected OpenCode config file move to quarantine. A folder or config with only a PDFViewer name could be yours, so it is asked about. Then change passwords and revoke sessions from a clean device. `wln.ink` is not added to the 27-domain hosts block or the firewall rules.

**TerminalFix and paste forensics guard.** Version 2.9.0 adds a guard for the December 2026 TerminalFix ClickFix variant (Huntress, 2026-12-15). The fake Cloudflare page tells you to paste a verification script into Windows Terminal instead of the Run dialog; the chain runs `wt.exe -> WindowsTerminal.exe -> powershell.exe`, and the full payload can remain in PowerShell history:

- **Staging and persistence (High).** Hidden backup-vendor-themed folders under `ProgramData` (`ArcserveUDP`, `VeritasAltaRecoveryVault`, `CommvaultCompleteBackup`, `AzureRecoveryServices`) that are hidden or contain `bin.exe`; a hidden three-digit folder in the profile root containing `bin.exe`; a `client.py` client under `C:\Users\Public\python`; Run values pointing at those paths (including the `snowflake` value); scheduled tasks whose action runs from them (including the hourly `ArcserveUDP` task); and processes running from those paths or carrying a live ClickFix-style command line. Rules `TERMINALFIX-STAGING`, `TERMINALFIX-PYTHON`, `TERMINALFIX-RUN`, `TERMINALFIX-TASK` and `TERMINALFIX-PROCESS`.
- **Paste forensics (Low).** PowerShell history is checked in 12-line windows for multi-line TerminalFix pastes, and single-part interactive blocks in the PowerShell Operational script-block log (event ID 4104, last 30 days, up to 1,500 newest events) are checked for ClickFix-style commands. File-backed script blocks and the tool's own marker are skipped. The history lines can be cleaned after one yes; the event log is left in place.
- **Expanded lure scoring.** The ClickFix verdict now recognises `&('i'+'e'+'x')`-style obfuscated Invoke-Expression, custom request headers, JSON-escaped `http:\/\/` URLs, headless `conhost --headless ... powershell`, fake Cloudflare terminal banners, `cloudredirect.online`, `forest-pet.com`, `qurl.sh`, `get_verify?i=`, `debug_info?i=`, `&runned=`, and a download combined with `attrib +h +s` and a `CurrentVersion\Run` value. A plain `irm ... | iex` install one-liner is still ignored.

Since version 3.0.0 these are removed after one yes: matching processes are stopped, the Run value and the task are removed with a backup, and the folders move to quarantine. Then change passwords and revoke sessions from a clean device. `cloudredirect.online`, `forest-pet.com` and `qurl.sh` are not added to the 27-domain hosts block or the firewall rules.

**ClickFix DLL sideload staging guard.** Version 2.10.0 adds a guard for the 2026 ClickFix DLL-sideloading chains: a signed executable copied into a user-writable folder next to a rogue DLL that it loads instead of the real one (Huntress, 2026-11-10; Elastic Security Labs, 2026-08-28; Deception.Pro, 2026-12-15). Staging folders, Run values and scheduled tasks are checked:

- **Known hosts and hashes (High).** `CertEnrollCtrl.exe` (original name `EnrollComServer.exe`) or `LockScreenContentServer.exe` in a user-writable staging folder, even without a DLL; a renamed signed third-party host (`topoedit.exe` renamed to `OptMatrix.exe`, `HearthstoneDeckTracker.exe` renamed to `SignExplorer32.exe`, `vb7to8.exe`); and the known malicious hashes of `dui70.dll` (`ed37c12fc4beea98722f6f308cec45e6440c3089e1a002c837bed147fbeb0c52`) and `tedutil.dll` (`041111392197f7d3b868b2cc03da05ef2900d419e5684aa49b7e24a173d77956`) are High findings (`SIDELOAD-STAGING`).
- **Sideload pair heuristic.** A signed executable beside an unsigned DLL is High when the DLL copies a Windows system DLL name, or when the executable was renamed, and the folder has a random staging name such as a 16-character hexadecimal folder under `ProgramData`, a 13-digit folder in `%TEMP%`, `DutekBot` or a random alphanumeric Temp folder. In an ordinary-named folder, or with a Windows-named DLL alone, it is a Medium review note (`SIDELOAD-REVIEW`). `Update.exe`, common bundled runtime DLLs, Electron/Chromium-style app bundles and folders with more than eight DLLs are left out of the pair heuristic so portable apps are not flagged.
- **Persistence (High).** Run values and scheduled tasks named `CertEnrollCtrl_Y0db6oZq9` or `LockScreenContentServer_qQrRrJiHX`, or pointing at the known staging paths (`ProgramData` hex folders, `DutekBot`, 13-digit Temp folders, `%TEMP%\<random>\vb7to8.exe`), are High findings (`SIDELOAD-RUN`, `SIDELOAD-TASK`).

The guard reads `%TEMP%`, Windows Temp, `C:\Users\Public`, `ProgramData`, Downloads, non-standard profile folders and the `%LOCALAPPDATA%` root. The staging names and hashes are not added to the 27-domain hosts block or the firewall rules. Since version 3.0.0 a confirmed pair moves to quarantine after one yes, and the matching Run value or task is removed with a backup. A Medium pair could be a program you installed, so it is asked about and the default is no. Do not run anything from the folder. Then change passwords and revoke sessions from a clean device.

**KongTuke worm and CrashFix guard.** Version 2.11.0 adds a guard for two campaigns that reach victims through KongTuke, a network of hacked websites showing fake "verify you are human" pages: the SUOMIRAT backdoor, which carries a worm that can spread to shared folders (Elastic Security Labs, 2026-12-18), and CrashFix, which starts with a fake ad blocker (Huntress, January 2026; Microsoft, 2026-02-05). Since version 3.0.0 confirmed items are removed or repaired after one yes, with a backup.

- **SUOMIRAT files (High).** `vclreg.exe`, `vclx370.dat`, `vclx370.bpl` and related files in `%APPDATA%\Microsoft\Windows\Themes`, or copied to `C:\Users\Public` by the worm. Any other program or script in the Themes folder is a Medium review note. Some of these names are also real Delphi packages, so a name outside those folders is ignored.
- **Scripts changed by the worm (High).** The worm inserts a launch block into `.bat`, `.cmd`, `.ps1`, `.vbs` and `.js` files it can write to, between two marker comments. Startup, Desktop, Documents and Public are checked for that block, up to four levels deep. The tool cuts the block out and keeps your script; a copy of the changed file goes to quarantine.
- **Hidden browser profile (High).** The folder `%LOCALAPPDATA%\Microsoft\Windows\Explorer\b0`, where the backdoor stores captured browser activity.
- **CrashFix (High).** The NexShield extension (`cpcdkmjddocikjdkbbeiaafnpdbdafmi`), ModeloRAT scripts such as `modes.py` in a `WPy64-*` folder in AppData, and `finger.exe` renamed to `ct.exe` in `%TEMP%`.
- **Persistence and processes.** The `ThemeCache` and `MonitoringService` Run values, matching scheduled tasks, and running processes.

**Fake game cheats and GTA 6 installers.** Version 3.1.0 adds a guard for the December 2026 wave that targets players: fake cheats, Roblox script executors, cracked programs and "GTA 6 for PC" installers. It covers Mops Stealer (Socket, 2026-12-07; Huntress, 2026-12-10), fake GitHub release pages that make you paste a command (SafeDep, 2026-12-09; JFrog, 2026-12-01), REVSTEALER (Huntress) and the hidden task from fake install pages for AI coding tools (Push Security, 2026-12-18). Confirmed items are removed after one yes:

- **Fake Windows process.** `RuntimeBroker.exe` in `C:\ProgramData\Windows\Microsoft`. The real one is only in System32. The loader folders `pkgcache_*`, `appdata_*`, `localapp_*` and `pkg_*` with `Application.exe`, dropped `dat-<8 hex>.exe` files and the script that weakens Defender are quarantined too.
- **Installed infostealers.** Product folders in `%USERPROFILE%\.local\bin` with `pkg.cache` or a program posing as the Windows color calibration tool, `%LOCALAPPDATA%\EcoPower Innovations`, and `%LOCALAPPDATA%\runtime-8.5.4611-win-x64`. Real tools in `.local\bin`, such as uv, are left alone.
- **Downloads you have not opened.** Files in Downloads, on the Desktop and in Temp with a name used by the campaigns are compared with 126 known hashes, including 104 fake cheat archives. A name alone is never enough.
- **Tasks hidden among the Windows ones.** Four task names below `\Microsoft\`, the `SolarCraft` and `Hospital` tasks of the AutoIt loader, and a task that starts PowerShell every minute through `conhost --headless`, together with the script it runs.
- **Registry storage.** Modules kept in `HKCU\Software\WinRAR\Libs` and the server address saved in `HKCU\Software\Microsoft\EventSystem`. Only the malicious entries are removed, with a backup.
- **FileFix and hidden commands.** The File Explorer address bar history is checked like the Run dialog. The tool also sees through `%PUBLIC:~-1%url` spelling and long runs of spaces that push the command out of view.

**Weakened security settings.** Infostealers turn protections off first and leave them off. The tool now checks these settings and repairs them:

- **Defender exclusions.** Exclusions that Mops Stealer adds are removed after one yes, together with the broad ones next to them. A whole drive, Downloads, Temp, all `.exe` files or `powershell.exe` on the list is asked about, because you may have added it. An exclusion for a single game or project folder is ignored.
- **Defender cloud protection.** If cloud reporting and sample submission are both off, the tool offers to turn them back on.
- **SmartScreen and blocked tools.** SmartScreen switched off, and Task Manager, Registry Editor or Command Prompt blocked by a policy. The tool asks first, since a school or a company can set this.
- **Undo.** The old value is saved in quarantine, and a restore puts it back.

**Hidden logon hooks and policy scripts.** Version 2.11.0 also reads the places that start a program at logon without showing up in the Startup folder or in Task Manager. SUOMIRAT looks through these same places when it installs itself. A confirmed hook is removed after one yes; any other is asked about first:

- **Logon hooks.** `UserInitMprLogonScript`, the Command Processor `AutoRun` value, the legacy Windows `Load` and `Run` values, and a screen saver stored outside the Windows and Program Files folders.
- **Group Policy scripts.** Startup, shutdown, logon and logoff scripts in the local `scripts.ini` and `psscripts.ini` files.
- **Batch and PowerShell files in Startup.** Earlier versions skipped `.bat`, `.cmd` and `.ps1` files there. One that contains a known pattern is High; your own batch file is a Low note.
- **How they are rated.** A hook is High only when its command, or the script it starts, matches a known pattern. Anything else is Medium, and the tool asks before it removes it. Common shell add-ons such as Clink and Conda are skipped.

Every scan includes the deep sweep: the user profile, `ProgramData`, `Windows\Temp`, `Public`, and a shallow look at the other fixed drives. There is no flag to turn it on.

---

## What happens to each finding

Since version 3.0.0 the tool resolves what it finds instead of only listing it. Every finding falls into one of these groups:

- **Confirmed infection, one question.** Files and folders move to quarantine. Running malware is stopped. Run values, scheduled tasks, WMI consumers, logon hooks and forced extensions are removed. Changed Windows settings such as `Winlogon\Shell` go back to their default.
- **Repaired, not deleted.** A modified Discord loader gets its original line back. The worm block is cut out of your scripts. A malicious `PreBuildEvent` is emptied and the project stays. A bad launch flag is taken off a browser shortcut. C2 lines are removed from the hosts file. These are part of the same question.
- **Could be yours, asked one by one.** Unsigned programs, unknown tasks, a service in a user folder, unpacked extensions, debugger entries, your own logon script, broad Defender exclusions, SmartScreen or Windows Defender turned off, or a blocked Task Manager. The default is no.
- **Leftover traces, one question.** The pasted command in the Run dialog, File Explorer address bar and PowerShell history, and bad domains in the DNS cache.
- **Evidence, left alone.** Prefetch, BAM, the PowerShell event log, recent writes to saved-password files, the Discord token store and known Discord mods. They are proof or your own choice, and there is nothing to remove.

Files, folders, registry values, tasks and repaired files are backed up first and can be put back on the next run. A stopped process, the DNS cache and Windows Defender have nothing to put back, a clipboard copy is never put back, and a WMI consumer is saved as text and has to be re-created by hand.

---

## The part most guides miss

The persistence in this infection is a shortcut in the Startup folder:

```text
Startup\AdobeARM.lnk -> wscript.exe -> AdobeARM.vbs -> AdobeARM.exe <C2 arguments>
```

There is no Run key, no RunOnce entry, no scheduled task and no service. A machine can have a completely clean autoruns list and still be infected, because the second stage starts at every logon through `wscript.exe`.

A check that needs no tools: legitimate Adobe ARM lives under `Program Files`. A copy at `%APPDATA%\Adobe\ARM\AdobeARM.exe` is not Adobe, regardless of what the version tab says.

The payload is written to disk for a reason. It ran twice on the reference machine, ten hours apart, the second time at logon with full user rights. Removing files is not the same as ending that.

---

## Variants

Campaigns rebuild the payload per victim. New filename, new size, new C2, new AES key. Matching only on a hash list would catch almost nobody.

The tool scores behaviour instead: how the script is built, how it decodes, what it allocates, which folder it lives in, and what launches it. See [docs/MRBEAST-DISCORD-SCAM-VARIANTS.md](docs/MRBEAST-DISCORD-SCAM-VARIANTS.md) for the full matrix and for what it does not catch.

The same loader also appears under the technical name **ClickFix** or **Operation CloudFix** in vendor reports. The detection is the same; only the lure changes.

---

## No switches

There is nothing to type after the `.cmd`, and no flags to learn. I removed them on purpose.

- The deep sweep runs every time.
- The quarantine folder is `%USERPROFILE%\MrBeastScam_Quarantine`, one subfolder per run.
- The only choices are `y/n` questions: fix what is confirmed, decide on each item that could be yours, clean the leftover traces, then delete the quarantine folder or keep it. A question only appears when there is something to ask.
- If you keep the folder, the next run offers to put the files back before scanning. That is the restore path. No command needed, and it checks each file against the manifest first. A cleared clipboard copy stays in the folder and is never put back.
- A clipboard lure is saved in the quarantine folder and then cleared; the tool only does that after you answer yes. If the clipboard is the only finding, no hosts or firewall changes are made.

If you want to know what the tool will do before it does it, read the findings. The scan is already read-only. There is no dry-run switch because the first half of the run is the dry run.

---

## Safety model

- **Scan first.** The scan reads files, registry keys and scheduled tasks. It does not write, delete or block anything.
- **Quarantine, not delete.** Files move to `%USERPROFILE%\MrBeastScam_Quarantine\<run>` with a `.quarantine` extension. They cannot run from there.
- **Backups before removal.** Registry keys are exported to `.reg`, single registry values to JSON, scheduled tasks to XML, WMI consumers to text, a repaired file is copied as it was, and a ClickFix clipboard lure to `clipboard_lure.txt` before the clipboard is cleared. That copy is never restored automatically; the folder is kept while it holds one.
- **Manifest.** Every run writes `manifest.csv` with the original path, hash and result.
- **Readable report.** Every quarantine also writes `report.html`, a self-contained page you can open offline: summary, actions, findings, hashes and backups. It runs no scripts and makes no network requests. `report.json` carries the same data for scripts.
- **Verified cleanup.** After moving files and removing persistence entries, the tool re-runs its removal checks and records the result in the report. If something removable is still there, it names the item instead of claiming a clean result. The deep sweep is repeated only when it had found something, so the verification pass adds a few seconds.
- **Verified restore.** Every quarantined file is hashed after it moves. Restore checks that hash, and refuses a backup that changed or lives outside the run folder. A repaired file is only put back if you have not edited it since.
- **You decide.** Items that could be yours are never bundled with the infection: each one has its own question, and the default is no. After the cleanup, the tool opens the folder and asks whether to delete it. The default answer is no. If you keep it, the next run offers to restore it.
- **Narrow.** It removes only what it identifies. Your own tools, games and diagnostic scripts are left alone unless you say yes to that exact item. Whole system folders and profile folders can never be moved, whatever a rule says.
- **Repairs keep your files.** A changed script, project, shortcut, policy file, hosts file or Discord loader is repaired in place: only the malicious part goes, and a copy of the file as it was is saved first.
- **Your programs are closed only if you agree.** If a browser, Discord or an editor holds a file open, the tool asks before it closes it. An editor is asked to close but never forced, because it may hold unsaved work.
- **Windows processes are off limits.** Core Windows processes are never stopped, and a process is only stopped if it is still the same one the scan saw.
- **Evidence stays.** The tool never clears an event log, Prefetch or BAM. PowerShell history loses only the matching lines, after you agree and after a copy is saved.
- **Services are disabled, not deleted.** A service that runs from a user folder is asked about, then stopped and disabled, so it can be turned back on.
- **Cloud files stay in the cloud.** Online-only files are skipped, so the scan never downloads anything.
- **No network.** The tool makes no outbound connection. When you confirm a cleanup in an elevated window it adds local firewall rules for the five known C2 addresses, named `MrBeastScamRemover - C2 block <ip>`, and a marked `MrBeastScamRemover C2 block` section to the hosts file mapping the 27 known C2 domains to `0.0.0.0`. Existing hosts lines are kept. Remove the firewall rules or the marked hosts section if you want to undo the block.
- **Never runs a sample.** Files are read, hashed and moved. Nothing else.

---

## After the cleanup

Removing the file does not log the attacker out.

1. Reboot, then run the tool again. The high findings must be zero. If the first run already verified the cleanup, the second run is your confirmation that nothing came back at logon.
2. Change passwords from a different device. Email first, because it is the reset path for everything else.
3. Discord: password, then 2FA, then Settings, Devices, Remove all. Check authorized apps and the Ignored accounts list too. Check sent messages and warn your contacts.
4. Steam, banking, exchanges, VPN: password and session revocation. Revoke exchange API keys and review recent withdrawals.
5. Look through your extensions in VS Code, Cursor, Windsurf and similar editors, and on your browser's Extensions page. The tool removes the ones it recognises; a new or renamed one is for you to spot.
6. If you answered no to an item you were not sure about, look it up and run the tool again. It will ask you again.
7. If the tool found SUOMIRAT files or a script changed by the worm, keep the PC off the network until it is clean. Then run the tool on every PC that shares folders with it.
8. If a wallet extension was open, treat the seed phrase as compromised. New wallet on a clean device, move the funds, revoke approvals.

A password change does not end an open session. Revoking the sessions is the step that matters, and it is the one most people skip.

---

## Limits

- It does not clean other malware families. It is narrow on purpose.
- It does not detect a fully recompiled payload with a new size and no matching markers. The persistence checks still catch the launcher in that case.
- It does not restore stolen credentials.
- A file that Windows or another program keeps open may not move on the first run. The result names it: reboot and run the tool again.
- A service is stopped and disabled, never deleted, and only after you say yes to it. Deleting a service is how you break a machine.
- The Discord repair covers the loader and a planted `profapi.dll`. If other client files were changed, or Discord does not start, reinstall it from discord.com.
- Turning Windows Defender back on can fail when Tamper Protection or a company policy controls it. The tool says so, and you turn it on in Windows Security.
- An infected `windows.h` or `imgui_impl_win32.cpp` can be quarantined, but the clean file has to come from the SDK or the library.
- The hosts-file block, firewall rules and DNS-cache lookup only cover the known C2 list. A variant with new infrastructure is not blocked, and the hosts block is written only when the window is elevated. The fake AI editor domains, the ClickFix AI agent domain, the TerminalFix domains (`cloudredirect.online`, `forest-pet.com`, `qurl.sh`) and the ClickFix DLL-sideload staging paths and hashes are not added to the hosts block or firewall.
- The ClickFix clipboard, history and script-block checks are pattern heuristics. A plain download-and-run install one-liner without hidden or encoded PowerShell, a remote script host or the browser-cache trick is ignored on purpose. PowerShell history is checked in the last 5,000 lines, with multi-line windows only for strong TerminalFix markers. Script-block logging is checked for single-part interactive blocks (event ID 4104) from the last 30 days, up to 1,500 newest events; file-backed blocks are skipped, and a host with script-block logging disabled leaves no 4104 events to read.
- Editor extension findings match family brand names or known endpoint strings. A repacked extension with new names and endpoints can be missed, and a same-named extension would be flagged too. It is backed up like everything else, so you can restore it.
- Browser hijack findings are heuristics. The guard reads policy keys for five Chromium browsers and Firefox `policies.json`, unpacked or temporary add-ons in Chromium and Firefox profiles, family names or markers in installed extension files, and launch flags on the listed browser processes and Start Menu or taskbar shortcuts. A clean repacked extension with new names and markers is missed, and an official store-installed extension is asked about unless it matches the family. The tool does not reset your other browser settings.
- AI agent abuse guard findings are heuristics. The guard matches the known campaign folder names, runner filenames, extension ID, `PDFViewerMaintenance` task name, `wln.ink` and `OPENCODE_CONFIG`. A renamed staging folder, a new extension ID without `wln.ink` in its manifest, or a campaign that abandons those names is missed. A single folder or PDFViewer mention is Medium, and the tool asks about it.
- TerminalFix guard findings are heuristics. The guard matches the four known backup-vendor staging folder names, hidden three-digit profile folders with `bin.exe`, `Public\python\client.py`, Run values and task actions pointing at those paths, and processes from those paths or with ClickFix-style command lines. A renamed staging folder, a different Run value that points elsewhere, a moved client with no matching path or domain, or a task whose action does not touch those paths is missed. Script-block traces are missed when logging is disabled or the block is split across multiple 4104 events.
- ClickFix DLL sideload guard findings are heuristics. The guard matches known abused hosts and hashes, signed executables beside unsigned DLLs in user-writable staging folders, and known staging paths in Run values and scheduled tasks. Electron/Chromium-style app bundles, folders with more than eight DLLs, common bundled runtime DLL names and `Update.exe` are skipped by the pair heuristic. A new host name, a new DLL name in an ordinary-named folder, or a sideloaded DLL that is validly signed can be missed.
- KongTuke guard findings match known file names, hashes, markers and the NexShield extension ID. SUOMIRAT changes its domains by algorithm, so only a few fixed names are looked up in the DNS cache. A renamed file or a new marker is missed, and changed scripts on other PCs or network drives are not checked: run the tool on each PC.
- Fake cheat findings match the folders, task names, registry entries and hashes reported in December 2026. The programs are rebuilt for every download, so a new archive in Downloads can be missed until it runs. Defender exclusions can only be read in an administrator window and while Defender is on.
- The logon hook check reads the current user and the local policy files. Scripts pushed by a company domain are not listed, and a hook you or your administrator set is Medium: the tool asks, and the default is no.
- The fake Java sideload check only looks for `jli.dll` in `%TEMP%` folders whose names match the update-style staging pattern. A staged folder with another name is missed.
- The Edge profile, browser credential-store, DNS-cache and source-code checks are heuristics. A recent write or a single marker can be harmless; read the path before you say yes.
- The post-cleanup verification re-runs the same removal checks; it is not a second antivirus.
- If the infection used a mechanism that is not in the list above, the tool will say clean. The analysis in [docs/MRBEAST-DISCORD-SCAM-ANALYSIS.md](docs/MRBEAST-DISCORD-SCAM-ANALYSIS.md) explains how to check by hand.

The quarantine, verification and restore path was tested end to end on a synthetic infection with a loader-shaped script, a fake payload, a VBS launcher and a Startup shortcut. All four were quarantined, verified as clean, listed in the manifest and restored without errors. A second run tested the permanent-delete answer, a third confirmed that a changed backup is refused, and a fourth checked that an item left behind is shown as still present in the report. The clipboard clear is covered by tests with a mocked clipboard, including a restore that keeps the saved lure and never puts it back. For version 3.0.0, removing and restoring a scheduled task was also run on a real Windows 11 machine; the new repairs are covered by tests on sample files and registry keys. Disabling a service, restoring machine-wide settings and turning Defender back on were tested only that way, not on an infected machine.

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

**What does the tool fix by itself, and what does it ask about?**
Confirmed infection items are removed or repaired together after one yes. Items that could be yours, such as an unsigned program, a service in a user folder or an unpacked extension, are asked about one by one and the default is no. Leftover traces, such as the pasted command in your history, get one more question. Prefetch, BAM and the event log stay, because they are evidence and do nothing.

**I copied the fake "verify you are human" command but did not paste it. What now?**
Do not paste it into Run or PowerShell. If the tool finds it on the clipboard, answer yes and it saves a copy in the quarantine folder, clears the clipboard, and makes no hosts or firewall changes when the clipboard is the only finding. Restore never puts that text back.

**What is the Geaix or Alpme extension?**
A trojanized extension for VS Code, Cursor, Windsurf and similar editors, distributed from fake AI coding sites. It runs a Java launcher from a `%TEMP%` staging folder and steals saved sessions. After one yes, the tool moves the extension folder to quarantine. Then change passwords and revoke sessions from a clean device.

**What is the fake jli.dll?**
A rogue Java runtime DLL dropped in a `%TEMP%` update-style folder next to a signed `javaw.exe`, so the Java launcher loads it instead of the real `jli.dll`. The tool stops a Java launcher running from that folder, quarantines the known fake hash or an unsigned copy, and asks you about the other files.

**What is the fake PDF Viewer extension and PDFViewerMaintenance?**
They are part of the December 2026 ClickFix campaign that abuses AI coding agents such as OpenCode as a task runner. The page drops a fake "PDF Viewer" extension (ID `kklpcoclpjjfiboodbmcpogicnanoopp`) into the browser and a staging folder `%LOCALAPPDATA%\PDFViewer` with `run-ai.ps1`, `prompt.md` and `prompt-default.json`; a `PDFViewerMaintenance` task refreshes it hourly and communicates with `wln.ink`. After one yes, the tool stops the process, removes the task and the `OPENCODE_CONFIG` override, and moves the staging folder and the extension to quarantine. Then change passwords and revoke sessions from a clean device.

**What is TerminalFix and the fake Cloudflare terminal check?**
TerminalFix is a December 2026 ClickFix variant that tells you to paste a fake Cloudflare verification script into Windows Terminal instead of the Run dialog. The pasted script hides a three-digit folder with `bin.exe`, adds a Run value, registers an hourly backup-vendor scheduled task and stages a Python client in `C:\Users\Public\python`. After one yes, the tool stops the matching processes, removes the Run value and the task, and moves the folders to quarantine. It also offers to clean the pasted command from PowerShell history. Then change passwords and revoke sessions from a clean device.

**What is a ClickFix DLL sideload staging folder?**
A user-writable folder such as `%TEMP%` or `ProgramData` that holds a signed Windows or third-party executable next to an unsigned DLL it loads, for example `CertEnrollCtrl.exe` with a fake `CertEnroll.dll`, or `OptMatrix.exe` with `tedutil.dll`. After one yes, the tool moves a confirmed pair to quarantine and removes the matching Run value or task. A pair that is only suspicious is asked about, and the default is no. If you did not install the program, say yes and do not run anything from the folder.

**Can a ClickFix infection spread to other PCs on my network?**
Some can. SUOMIRAT, reported by Elastic Security Labs in December 2026, has a worm that its operators can start by hand. It copies the backdoor to shared folders and inserts a launch block into scripts it can write to. The tool removes those files and cuts the block out of your scripts, but only on the PC where it runs. If it finds any, disconnect that PC from the network and run the tool on every PC that shares folders with it.

**Can a fake game cheat or a GTA 6 download infect my PC?**
Yes. There is no official PC version of GTA 6, and in December 2026 fake installers, cheats and Roblox executors were used to spread infostealers. They copy browser passwords and open Steam, Roblox and Discord sessions. Since version 3.1.0 the tool finds the known ones, stops them, removes their tasks and files after one yes, and repairs the Defender settings they changed. Then change passwords and revoke sessions from a clean device.

**What is CrashFix and the NexShield extension?**
CrashFix starts with NexShield, a fake ad blocker for Chrome. It crashes the browser on purpose, then shows a repair message that asks you to paste a command. The tool moves the extension, the `ModeloRAT` Python folder and the renamed `ct.exe` it leaves behind to quarantine after one yes. Then change passwords from a clean device.

**What is a forced or unpacked browser extension?**
A forced extension is installed by a browser policy you did not set; an unpacked extension is loaded from a folder in developer mode or from a temporary or download path. A policy that forces an extension from outside the official stores is removed after one yes. A store policy or an unpacked extension could be your own, so the tool asks about each one and the default is no.

**How do I know the removal worked?**
After the cleanup, the tool re-runs its removal checks and shows a "Verifying the cleanup" result. When nothing it can remove is left, the window and `report.html` say so. If a file was in use, the item is listed as still present: reboot and run the tool again. The final confirmation is your own second run after the reboot, with zero high findings.

**Is this tool safe?**
It is plain PowerShell, readable line by line, with no obfuscation and no network code. It scans first and changes nothing until you answer. Files are moved to a quarantine folder, and registry values, tasks and repaired files are backed up there first. That folder is only deleted if you answer yes to a separate question, and the default is no. If you keep it, the next run offers to put everything back.

**My antivirus says the machine is clean. Can I trust it?**
Not on its own. On the reference machine, Defender had been turned off months earlier and the payload still ran. The scan here checks persistence locations that a file-only antivirus scan does not read, and it reports Defender's state in the result.

**Is the MrBeast Discord file a virus?**
It is malware, and calling it a virus is close enough. The loader is a PowerShell script, the payload is a Windows executable, and neither is signed by the company it pretends to come from. Do not open it to "see what it is".

**Does it work on Windows 10 and 11?**
Yes. Windows PowerShell 5.1 is enough; PowerShell 7 also works. No Python, no .NET SDK, no installation.

**Will it remove my own tools or game files?**
Not without asking you about that exact item. Confirmed items match a known hash, file name, marker or persistence entry of these campaigns. Anything that only looks suspicious, such as an unsigned program in Startup, a file on your Desktop or in Downloads, or a generic marker, is listed under "Worth checking" and asked about one by one. The default is no, and what you do remove can be restored.

**Does it change my hosts file?**
Only after you say yes to a confirmed infection, and only in an administrator window. The tool removes lines that point at the known C2 addresses or domains and keeps every other line. Then it adds a marked `MrBeastScamRemover C2 block` section that maps 27 known C2 domains to `0.0.0.0`. Running it again replaces only that section. Delete the marked section to undo the block. The 2026 fake AI domain names, the ClickFix AI agent domain, the TerminalFix, KongTuke and fake cheat domains and the ClickFix DLL-sideload staging paths and hashes are not added to the hosts file.

**Why do some articles call this ClickFix?**
ClickFix is the name the industry gave the "paste this command to prove you are human" trick. The MrBeast Discord scam is one campaign that uses it. Same technique, different bait.

**Why are there no command-line options?**
Because the person who needs this tool is already having a bad day. Double-click is the interface. The deep scan, the quarantine and the restore prompt all happen without flags.

**Who made this?**
[Pace1337](https://github.com/Pace1337). The GitHub handle is the only author identity on the project.

---

## Not affiliated with MrBeast

This project is not affiliated with, endorsed by, or connected to MrBeast, YouTube, Discord, Adobe or Microsoft. MrBeast is being impersonated by the scammers. Adobe and Adobe ARM are trademarks of Adobe Inc. The tool is defensive: it removes the fake files, it does not attack anyone.

---

## Repository layout

```text
CHANGELOG.md                           release notes by version
MrBeast-Discord-Scam-Remover.cmd   double-click launcher
src/MrBeast-Discord-Scam-Remover.ps1   the engine, one file
docs/MRBEAST-DISCORD-SCAM-ANALYSIS.md  full chain analysis with hashes and timeline
docs/MRBEAST-DISCORD-SCAM-VARIANTS.md  what is detected and what is not
docs/MRBEAST-DISCORD-SCAM-REMOVAL.md   five-minute guide
docs/index.html                        project page
docs/remove-mrbeast-discord-scam.html  removal guide for search engines
docs/fake-gta-6-game-cheat-malware.html  fake GTA 6 downloads and game cheats
docs/adobearm-s836-removal.html        AdobeARM, S836.ps1, curandle.txt explained
docs/mrbeast-discord-scam-analysis.html  full chain analysis for search engines
docs/mrbeast-discord-scam-variants.html  variants and detection limits for search engines
docs/llms.txt                          short summary for AI crawlers
iocs/mrbeast-discord-scam-iocs.json    machine-readable indicators
tests/                                  Pester tests
tools/Build-Release.ps1                 builds the release archive
```

Maintained by [Pace1337](https://github.com/Pace1337).

## Contributing

Samples, hashes, false positives and new persistence locations are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Do not attach live malware to an issue.

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

This tool is provided as is. It automates the removal steps documented in the analysis, on the assumption that you read the findings before you answer. Use it on a machine you own or are authorised to administer.
