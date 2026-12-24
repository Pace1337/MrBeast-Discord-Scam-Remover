# MrBeast Discord Scam Removal: Five-Minute Guide

The short version: scan for the fake giveaway malware, say yes to remove and repair it, read the cleanup verification result, look at what was moved, then decide whether to delete the quarantine folder. Reboot. Change passwords.

## 1. Get the tool

Download the latest `MrBeast-Discord-Scam-Remover-3.1.0.zip` from the Releases page and extract it. Inside the folder you get four files; two of them are the tool.

## 2. Unblock it, if Windows asks

Windows marks files that came from the internet. If double-clicking gives you a SmartScreen warning:

- Click **More info**, then **Run anyway**.

Or clear the mark before running: right-click the zip, **Properties**, tick **Unblock**, **OK**, then extract.

## 3. Run it

Double-click **`MrBeast-Discord-Scam-Remover.cmd`**. Accept the administrator prompt.

The tool prints what it is checking. A line that ends with `clean` means nothing was found in that section. `1 finding` means something was found, and the details are printed underneath with the full path.

Since version 3.0.0 the tool resolves what it finds instead of only listing it. Every finding falls into one of these groups:

- **Confirmed infection, one question.** Files and folders move to quarantine. Running malware is stopped. Run values, scheduled tasks, WMI consumers, logon hooks and forced extensions are removed. Changed Windows settings such as `Winlogon\Shell` go back to their default.
- **Repaired, not deleted.** A modified Discord loader gets its original line back. The worm block is cut out of your scripts. A malicious `PreBuildEvent` is emptied and the project stays. A bad launch flag is taken off a browser shortcut. C2 lines are removed from the hosts file. These are part of the same question.
- **Could be yours, asked one by one.** Unsigned programs, unknown tasks, a service in a user folder, unpacked extensions, debugger entries, your own logon script, broad Defender exclusions, SmartScreen or Windows Defender turned off, or a blocked Task Manager. The default is no.
- **Leftover traces, one question.** The pasted command in the Run dialog, File Explorer address bar and PowerShell history, and bad domains in the DNS cache.
- **Evidence, left alone.** Prefetch, BAM, the PowerShell event log, recent writes to saved-password files, the Discord token store and known Discord mods. They are proof or your own choice, and there is nothing to remove.

Read the findings. `HIGH` is this infection: the loader, the implant, its persistence, a Discord loader that looks like a token stealer, or one of the 2026 campaigns above. `MEDIUM` is suspicious but could be yours, so check the path. `LOW` and `INFO` are traces and context.

The scan also reads the Discord client loader, `discord_desktop_core\index.js`, in Discord, Discord PTB, Canary and Development. A stock file is one line. A modified loader with token, webhook, network or code-evaluation indicators is reported as `HIGH`; known client mods such as BetterDiscord and Vencord are `INFO`, and an unknown change is `MEDIUM`. A `profapi.dll` inside a Discord `app-*` folder is `HIGH` too: that system DLL does not belong there. The tool saves a copy and puts the original one-line loader back after your yes, and moves the DLL to quarantine. Then change the password and revoke sessions. If Discord does not start afterwards, reinstall it from discord.com.

It also looks for indicators from the wider family. Strong markers and C2 domains in temp and profile folders are `HIGH` and are quarantined after one yes; copies in Desktop, Downloads and Public, generic markers and signed files are `MEDIUM` and asked about. Running `Berok.exe` or `Retev.exe` processes are stopped, C2 lines leave the hosts file, confirmed Edge profile DLLs (`domain_actions.dll`, `well_known_domains.dll`) are quarantined, and a malicious Visual Studio `PreBuildEvent` is emptied. Tasks from user-writable folders and an infected `windows.h` or `imgui_impl_win32.cpp` are asked about. Recent writes to browser saved-password files or the Discord token store are only reported.

Version 2.6.0 also checks three things from the 2026 wave:

- **Clipboard lure.** A ClickFix-style command on the clipboard (hidden or encoded PowerShell download-and-run, remote `mshta` or `msiexec`, remote `regsvr32`/`rundll32`, the browser-cache batch trick or fake verification ZIP names) is a `MEDIUM` finding with a clear action. A plain `irm ... | iex` install one-liner is ignored unless another signal is present. Lures that reference the 2026 AI agent campaign domain `wln.ink` or its `run-ai.ps1` / `prompt-default.json` runner are scored as ClickFix lures too. The same patterns in Run dialog history and the last 5,000 lines of PowerShell history (`ConsoleHost_history.txt`) are `LOW` traces and can be cleaned after one yes, with a copy saved first.
- **Fake AI editor extension.** The Geaix/Alpme family spreads as trojanized extensions in VS Code, VS Code Insiders, Antigravity, Cursor, Windsurf and Positron. Brand folders or family endpoint markers in `extension.js` are a `HIGH` finding. After one yes the extension folder moves to quarantine. Then change passwords and revoke sessions from a clean device.
- **Fake Java runtime sideload.** A rogue `jli.dll` dropped in a `%TEMP%` update-style folder such as `wuauclt-b38806a7` or `runtime_d43f300e` next to a signed `javaw.exe`. The known fake hash or an unsigned `jli.dll` is `HIGH` and is quarantined after one yes; a signed DLL and the other files in the folder are asked about. A `javaw.exe` or `java.exe` running from that folder is stopped. Fake AI domains in the DNS cache are `LOW` traces only and are not added to hosts or firewall rules.

Version 2.7.0 adds a browser hijack guard:

- **Forced extension policies.** `ExtensionInstallForcelist` and `ExtensionSettings` keys for Edge, Chrome, Brave, Chromium and Vivaldi (HKLM and HKCU), plus Firefox `distribution\policies.json`. A non-store update URL is `HIGH`; an official store URL is `MEDIUM`.
- **Unpacked or temporary add-ons.** Chromium `Preferences` entries marked unpacked (location 4) or loaded from the command line (location 8), or installed from a Temp or Downloads path outside the profile, and active Firefox add-ons from `app-temporary` or a Temp or Downloads path outside the profile, are `MEDIUM`.
- **Family-matching extensions.** Installed browser extension folders whose name, `manifest.json` or JavaScript files match a family marker, C2 domain or Geaix/Alpme brand or endpoint are `HIGH`.
- **Launch flags.** Running browsers and Start Menu or taskbar shortcuts with `--load-extension`, `--disable-extensions-except` or `--remote-debugging-port` / `--remote-debugging-pipe` are reported: `HIGH` when an extension path is in Temp or Downloads, `MEDIUM` otherwise.

Since version 3.0.0 confirmed hijacks are fixed after one yes: the family extension moves to quarantine, the policy that forces a non-store extension is removed with a backup, and the flag is taken off the shortcut while the shortcut stays. A store policy, an unpacked extension or a debugging flag could be yours, so each one is asked about and the default is no. The browser has to close for some of these, and the tool asks before it closes it. Then change passwords and revoke sessions from a clean device.

Version 2.8.0 adds an AI agent abuse guard for the December 2026 ClickFix campaign that abuses AI coding agents such as OpenCode as a task runner (Microsoft Security Blog, 2026-12-08):

- **Fake PDF Viewer staging folders.** `%LOCALAPPDATA%\PDFViewer`, `%LOCALAPPDATA%\PDFViewerExt` and folders with those names under `%TEMP%` are checked for `run-ai.ps1`, `prompt.md` and `prompt-default.json`. Runner files present is `HIGH`; the folder alone is a `MEDIUM` review note.
- **Fake PDF Viewer extension.** Chromium extension folders with the known campaign ID `kklpcoclpjjfiboodbmcpogicnanoopp` or a `manifest.json` that references `wln.ink`, and the known-ID `Local Extension Settings` folder, are `HIGH`.
- **Hourly task and processes.** The `PDFViewerMaintenance` scheduled task, or a task that references the campaign files, is `HIGH`. Processes whose command line or path references `wln.ink`, `run-ai.ps1`, `prompt-default.json` or the PDFViewer folders are `HIGH`.
- **OpenCode configuration.** An `OPENCODE_CONFIG` override pointing at the campaign files, and OpenCode config files that reference `wln.ink` or the runner, are `HIGH`; a PDFViewer-only mention is `MEDIUM`.

Since version 3.0.0 these are removed after one yes: the process is stopped, the task and the `OPENCODE_CONFIG` override are removed with a backup, and the staging folder, the extension and an infected OpenCode config file move to quarantine. A folder or config with only a PDFViewer name could be yours, so it is asked about. Then change passwords and revoke sessions from a clean device. `wln.ink` is not added to the hosts block or firewall rules.

Version 2.9.0 adds a TerminalFix guard for the December 2026 ClickFix variant that tells you to paste a fake Cloudflare verification script into Windows Terminal instead of the Run dialog (Huntress, 2026-12-15). The chain runs `wt.exe -> WindowsTerminal.exe -> powershell.exe`, and the full payload can remain in PowerShell history.

- **Staging folders.** Hidden backup-vendor-themed folders under `ProgramData` (`ArcserveUDP`, `VeritasAltaRecoveryVault`, `CommvaultCompleteBackup`, `AzureRecoveryServices`) that are hidden or contain `bin.exe`, a hidden three-digit folder in the profile root with `bin.exe`, and `C:\Users\Public\python\client.py` are `HIGH` findings.
- **Run values, tasks and processes.** Run values pointing at those paths (including `snowflake`), scheduled tasks whose action runs from them (including the hourly `ArcserveUDP` task), and processes running from those paths are `HIGH` findings. A running process with a live ClickFix-style command line is also `HIGH`.
- **Expanded ClickFix scoring.** The lure verdict now recognises `&('i'+'e'+'x')`-style obfuscated Invoke-Expression, custom request headers, JSON-escaped `http:\/\/` URLs, headless `conhost --headless ... powershell`, fake Cloudflare terminal banners, `cloudredirect.online`, `forest-pet.com`, `qurl.sh`, `get_verify?i=`, `debug_info?i=`, `&runned=`, and a download with `attrib +h +s` and a `CurrentVersion\Run` value. A plain `irm ... | iex` install one-liner is still ignored.
- **Paste forensics.** PowerShell history is scanned in 12-line windows for multi-line TerminalFix pastes. Single-part interactive blocks in the PowerShell Operational script-block log (event ID 4104, last 30 days, up to 1,500 newest events) are checked for ClickFix-style commands. File-backed blocks and the engine marker are skipped. These traces are `LOW` findings. The history line can be cleaned with a copy saved first; the event log is left in place.

Since version 3.0.0 these are removed after one yes: matching processes are stopped, the Run value and the task are removed with a backup, and the folders move to quarantine. Then change passwords and revoke sessions from a clean device. The three TerminalFix domains are not added to the hosts block or firewall rules.

Version 2.10.0 adds a ClickFix DLL-sideload staging guard for the 2026 chains that copy a signed executable into a user-writable folder beside a rogue DLL (Huntress, 2026-11-10; Elastic Security Labs, 2026-08-28; Deception.Pro, 2026-12-15):

- **Known hosts and hashes.** `CertEnrollCtrl.exe` (original name `EnrollComServer.exe`) or `LockScreenContentServer.exe` in a user-writable staging folder, even without a DLL; a renamed signed third-party host such as `topoedit.exe` as `OptMatrix.exe`, `HearthstoneDeckTracker.exe` as `SignExplorer32.exe` or `vb7to8.exe`; and the known malicious `dui70.dll` (`ed37c12fc4beea98722f6f308cec45e6440c3089e1a002c837bed147fbeb0c52`) or `tedutil.dll` (`041111392197f7d3b868b2cc03da05ef2900d419e5684aa49b7e24a173d77956`) hashes are `HIGH` findings (`SIDELOAD-STAGING`).
- **Sideload pairs.** A signed executable beside an unsigned DLL is `HIGH` when the DLL copies a Windows system DLL name or the executable was renamed and the folder has a random staging name (16-character hex folder under `ProgramData`, `DutekBot`, 13-digit or random alphanumeric Temp folder). An ordinary-named folder, or an unsigned Windows-named DLL alone, is a `MEDIUM` review note (`SIDELOAD-REVIEW`). `Update.exe`, common bundled runtime DLLs, Electron/Chromium-style app bundles and folders with more than eight DLLs are skipped by the pair heuristic.
- **Persistence.** Run values and scheduled tasks named `CertEnrollCtrl_Y0db6oZq9` or `LockScreenContentServer_qQrRrJiHX`, or pointing at the known staging paths (`ProgramData` hex folders, `DutekBot`, 13-digit Temp folders, `%TEMP%\<random>\vb7to8.exe`), are `HIGH` findings (`SIDELOAD-RUN`, `SIDELOAD-TASK`).

The guard reads `%TEMP%`, Windows Temp, `C:\Users\Public`, `ProgramData`, Downloads, non-standard profile folders and the `%LOCALAPPDATA%` root. Since version 3.0.0 a confirmed pair moves to quarantine after one yes, and the matching Run value or task is removed with a backup. A Medium pair could be a program you installed, so it is asked about and the default is no. Do not run anything from the folder. Then change passwords and revoke sessions from a clean device. The staging names and hashes are not added to the hosts block or firewall rules.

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

## 4. Remove and repair

At the end it prints what it will remove and repair, and asks:

```text
Remove and repair these now? I will block the known C2 addresses and domains too if Windows lets me. [Y/n]
```

Press Enter to accept, or type `n` to skip. Then it lists the items that could be yours and offers to go through them one by one. Say yes only to what you do not recognise; the default is no. A last question offers to clean leftover traces. If a browser, Discord or an editor holds a file open, the tool asks before it closes it.

Files, and backups of everything else it changes, go to:

```text
%USERPROFILE%\MrBeastScam_Quarantine\<date-time>
```

After the cleanup, the tool re-runs its removal checks and prints `Verifying the cleanup`: `clean` means nothing it can remove is left, while `STILL PRESENT` names an item that survived. If the clipboard holds a ClickFix lure, it is saved as `clipboard_lure.txt` in the quarantine folder and then cleared; the report shows it as `cleared`. In an elevated window, when you removed a confirmed item, it also adds local firewall rules for the five known C2 addresses and a marked `MrBeastScamRemover C2 block` section to the hosts file mapping the 27 known C2 domains to `0.0.0.0`; existing hosts lines are kept. If the clipboard is the only finding, the hosts file and firewall are not touched. Then the folder opens. Open `report.html` in a browser for the readable summary: what was found, what was moved or cleared, the verification result, and the backup name for each item. `README.txt` and `manifest.csv` are there too. The files keep a `.quarantine` extension, so Windows will not run them even if you double-click. Registry entries, scheduled tasks and the original of every repaired file are saved next to them.

No file has been deleted yet.

## 5. Delete or keep

When you come back to the window, it asks:

```text
Delete this quarantine folder for good? [y/N]
```

The default is no. If you are sure this is the MrBeast scam, type `y`. If you are not sure, press Enter. The folder stays, and the next run offers to put everything back after checking each backup against the SHA-256 in `manifest.csv`. A clipboard copy is the exception: it is never put back, and its backup keeps the folder in place during a restore.

If you delete it, there is no undo.

## 6. Reboot

```powershell
Restart-Computer
```

Then run the tool again. The high findings must be zero. If you answered no to something, it is listed again and the tool asks again. If a file could not be moved because it was in use, the verification result says `STILL PRESENT`: reboot and run the tool again, and it will move the file on the second pass.

## 7. Change your passwords

From a different device, in this order:

1. Email.
2. Discord: password, 2FA, Settings, Devices, Remove all.
3. Steam, banking, exchanges, VPN.
4. Crypto wallets. If an extension was open, the seed is compromised.

Removing the file does not close the session the attacker already has. Revoking the sessions does.

## If something looks wrong

- To undo a quarantine you kept, run the tool again and answer `y` to "Put everything back before scanning?" It checks each file against the manifest first and refuses anything that changed. A saved clipboard lure is kept in the folder and is never put back on the clipboard.
- If the clipboard holds a ClickFix command, do not paste it. Answer yes when the tool asks to clear it: the copy is saved first, then the clipboard is emptied.
- The scan itself never changes anything. You can close the window before answering the first question.
- The fake AI domains from 2.6.0, the ClickFix AI agent domain `wln.ink`, the TerminalFix, KongTuke and fake cheat domains and the ClickFix DLL-sideload staging names and hashes are not added to the hosts-file block; it still lists the 27 known C2 domains and the firewall rules cover the five known C2 addresses.
- Files, folders, registry values, tasks and repaired files are backed up first and can be put back on the next run. A stopped process, the DNS cache and Windows Defender have nothing to put back, a clipboard copy is never put back, and a WMI consumer is saved as text and has to be re-created by hand.
- If the tool removed something you want to keep, restore the run as above. A repaired file is only put back if you have not edited it since.
- Fake cheat findings match the folders, task names, registry entries and hashes reported in December 2026. The programs are rebuilt for every download, so a new archive in Downloads can be missed until it runs. Defender exclusions can only be read in an administrator window and while Defender is on.
- KongTuke guard findings match known file names, hashes, markers and the NexShield extension ID. SUOMIRAT changes its domains by algorithm, so only a few fixed names are looked up in the DNS cache. A renamed file or a new marker is missed, and changed scripts on other PCs or network drives are not checked: run the tool on each PC.
- The logon hook check reads the current user and the local policy files. Scripts pushed by a company domain are not listed, and a hook you or your administrator set is Medium: the tool asks, and the default is no.
- The readable report is `report.html` inside the quarantine folder. It opens offline and runs no scripts. `report.json` carries the same data for scripts.
- The firewall rules are named `MrBeastScamRemover - C2 block <ip>`. Remove them in Windows Firewall if you want. The hosts block sits between the lines `# MrBeastScamRemover C2 block start` and `# MrBeastScamRemover C2 block end`; delete those lines and the domain lines between them to undo it.
- If Discord does not start after the repair, reinstall it from discord.com.
- If Windows Defender does not turn on, reboot and turn it on in Windows Security. Tamper Protection or a company policy can block the tool from doing it.
- To inspect a `.quarantine` file, right-click it, choose **Open with**, then **Notepad**. Do not rename it back and run it.

## What not to do

- Do not run a second "cleaner" at the same time.
- Do not delete the quarantine folder before you have rebooted and checked the machine, unless you are sure.
- Do not assume the machine is clean because the Run keys are empty. This family does not use them.

---

Maintained by [Pace1337](https://github.com/Pace1337).
