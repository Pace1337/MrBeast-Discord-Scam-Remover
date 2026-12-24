# MrBeast Discord Scam Removal: Five-Minute Guide

The short version: check for the fake giveaway malware, quarantine it, read the cleanup verification result, look at what was moved, then decide whether to delete the quarantine folder. Reboot. Change passwords.

## 1. Get the tool

Download the latest `MrBeast-Discord-Scam-Remover-2.11.0.zip` from the Releases page and extract it. Inside the folder you get four files; two of them are the tool.

## 2. Unblock it, if Windows asks

Windows marks files that came from the internet. If double-clicking gives you a SmartScreen warning:

- Click **More info**, then **Run anyway**.

Or clear the mark before running: right-click the zip, **Properties**, tick **Unblock**, **OK**, then extract.

## 3. Run it

Double-click **`MrBeast-Discord-Scam-Remover.cmd`**. Accept the administrator prompt.

The tool prints what it is checking. A line that ends with `clean` means nothing was found in that section. `1 finding` means something was found, and the details are printed underneath with the full path.

Read the findings. `HIGH` is this family, a fake AI editor extension, a browser hijack-guard finding, an AI agent abuse-guard finding, a TerminalFix guard finding, a ClickFix DLL-sideload guard finding, a KongTuke guard finding (all report-only) or a Discord client loader that looks like a token stealer. `MEDIUM` matches the profile, an unknown client change, a browser policy, unpacked or temporary add-on, launch flag, clipboard lure, AI agent review note or sideload review note: look at the path before agreeing. `LOW` and `INFO` are traces and context.

The scan also reads the Discord client loader, `discord_desktop_core\index.js`, in Discord, Discord PTB, Canary and Development. A stock file is one line. A modified loader with token, webhook, network or code-evaluation indicators is reported as `HIGH`; known client mods such as BetterDiscord and Vencord are `INFO`, and an unknown change is `MEDIUM`. A `profapi.dll` inside a Discord `app-*` folder is `HIGH` too: that system DLL does not belong there. The tool never changes those files. If the finding is a stealer indicator, reinstall Discord from discord.com, then change the password and revoke sessions.

It also looks for indicators from the wider family. Strong markers and C2 domains in temp and profile folders are `HIGH` and can be quarantined; copies in Desktop, Downloads and Public, generic markers and signed files are `MEDIUM` review notes only. Running `Berok.exe` or `Retev.exe` processes, scheduled tasks from user-writable folders or with a long encoded argument, Edge profile DLLs (`domain_actions.dll`, `well_known_domains.dll`), recent writes to browser saved-password files or the Discord token store, known C2 domains in the hosts file or DNS cache, and an infected Windows SDK `windows.h`, Visual Studio `PreBuildEvent` or `imgui_impl_win32.cpp` are reported for review and never quarantined automatically.

Version 2.6.0 also checks three things from the 2026 wave:

- **Clipboard lure.** A ClickFix-style command on the clipboard (hidden or encoded PowerShell download-and-run, remote `mshta` or `msiexec`, remote `regsvr32`/`rundll32`, the browser-cache batch trick or fake verification ZIP names) is a `MEDIUM` finding with a clear action. A plain `irm ... | iex` install one-liner is ignored unless another signal is present. Lures that reference the 2026 AI agent campaign domain `wln.ink` or its `run-ai.ps1` / `prompt-default.json` runner are scored as ClickFix lures too. The same patterns in Run dialog history and the last 5,000 lines of PowerShell history (`ConsoleHost_history.txt`) are `LOW` traces and are left in place.
- **Fake AI editor extension.** The Geaix/Alpme family spreads as trojanized extensions in VS Code, VS Code Insiders, Antigravity, Cursor, Windsurf and Positron. Brand folders or family endpoint markers in `extension.js` are a `HIGH` finding, report-only. Uninstall the extension in the editor or delete its folder, then change passwords and revoke sessions from a clean device.
- **Fake Java runtime sideload.** A rogue `jli.dll` dropped in a `%TEMP%` update-style folder such as `wuauclt-b38806a7` or `runtime_d43f300e` next to a signed `javaw.exe`. The known fake hash or an unsigned `jli.dll` is `HIGH` and can be quarantined; a signed DLL and the other files in the folder are review notes only. A `javaw.exe` or `java.exe` running from that folder is a `HIGH` trace. Fake AI domains in the DNS cache are `LOW` traces only and are not added to hosts or firewall rules.

Version 2.7.0 adds a report-only browser hijack guard:

- **Forced extension policies.** `ExtensionInstallForcelist` and `ExtensionSettings` keys for Edge, Chrome, Brave, Chromium and Vivaldi (HKLM and HKCU), plus Firefox `distribution\policies.json`. A non-store update URL is `HIGH`; an official store URL is `MEDIUM`.
- **Unpacked or temporary add-ons.** Chromium `Preferences` entries marked unpacked (location 4) or loaded from the command line (location 8), or installed from a Temp or Downloads path outside the profile, and active Firefox add-ons from `app-temporary` or a Temp or Downloads path outside the profile, are `MEDIUM`.
- **Family-matching extensions.** Installed browser extension folders whose name, `manifest.json` or JavaScript files match a family marker, C2 domain or Geaix/Alpme brand or endpoint are `HIGH`.
- **Launch flags.** Running browsers and Start Menu or taskbar shortcuts with `--load-extension`, `--disable-extensions-except` or `--remote-debugging-port` / `--remote-debugging-pipe` are reported: `HIGH` when an extension path is in Temp or Downloads, `MEDIUM` otherwise.

Nothing in a browser profile, policy key, running browser or shortcut is removed, edited or reset. If a finding is not yours, remove the extension on the browser Extensions page, remove the matching policy, reset browser settings, check the shortcut command line, then change passwords and revoke sessions from a clean device.

Version 2.8.0 adds a report-only AI agent abuse guard for the December 2026 ClickFix campaign that abuses AI coding agents such as OpenCode as a task runner (Microsoft Security Blog, 2026-12-08):

- **Fake PDF Viewer staging folders.** `%LOCALAPPDATA%\PDFViewer`, `%LOCALAPPDATA%\PDFViewerExt` and folders with those names under `%TEMP%` are checked for `run-ai.ps1`, `prompt.md` and `prompt-default.json`. Runner files present is `HIGH`; the folder alone is a `MEDIUM` review note.
- **Fake PDF Viewer extension.** Chromium extension folders with the known campaign ID `kklpcoclpjjfiboodbmcpogicnanoopp` or a `manifest.json` that references `wln.ink`, and the known-ID `Local Extension Settings` folder, are `HIGH`.
- **Hourly task and processes.** The `PDFViewerMaintenance` scheduled task, or a task that references the campaign files, is `HIGH`. Processes whose command line or path references `wln.ink`, `run-ai.ps1`, `prompt-default.json` or the PDFViewer folders are `HIGH`.
- **OpenCode configuration.** An `OPENCODE_CONFIG` override pointing at the campaign files, and OpenCode config files that reference `wln.ink` or the runner, are `HIGH`; a PDFViewer-only mention is `MEDIUM`.

The guard never removes, uninstalls, stops or edits anything for these findings, and `wln.ink` is not added to the hosts block or firewall rules. Remove the extension, task, folder and variable yourself, then change passwords and revoke sessions from a clean device.

Version 2.9.0 adds a report-only TerminalFix guard for the December 2026 ClickFix variant that tells you to paste a fake Cloudflare verification script into Windows Terminal instead of the Run dialog (Huntress, 2026-12-15). The chain runs `wt.exe -> WindowsTerminal.exe -> powershell.exe`, and the full payload can remain in PowerShell history.

- **Staging folders.** Hidden backup-vendor-themed folders under `ProgramData` (`ArcserveUDP`, `VeritasAltaRecoveryVault`, `CommvaultCompleteBackup`, `AzureRecoveryServices`) that are hidden or contain `bin.exe`, a hidden three-digit folder in the profile root with `bin.exe`, and `C:\Users\Public\python\client.py` are `HIGH` report-only findings.
- **Run values, tasks and processes.** Run values pointing at those paths (including `snowflake`), scheduled tasks whose action runs from them (including the hourly `ArcserveUDP` task), and processes running from those paths are `HIGH` report-only findings. A running process with a live ClickFix-style command line is also `HIGH` and report-only.
- **Expanded ClickFix scoring.** The lure verdict now recognises `&('i'+'e'+'x')`-style obfuscated Invoke-Expression, custom request headers, JSON-escaped `http:\/\/` URLs, headless `conhost --headless ... powershell`, fake Cloudflare terminal banners, `cloudredirect.online`, `forest-pet.com`, `qurl.sh`, `get_verify?i=`, `debug_info?i=`, `&runned=`, and a download with `attrib +h +s` and a `CurrentVersion\Run` value. A plain `irm ... | iex` install one-liner is still ignored.
- **Paste forensics.** PowerShell history is scanned in 12-line windows for multi-line TerminalFix pastes. Single-part interactive blocks in the PowerShell Operational script-block log (event ID 4104, last 30 days, up to 1,500 newest events) are checked for ClickFix-style commands. File-backed blocks and the engine marker are skipped. These traces are `LOW` findings and the history and log are left in place.

The guard never removes, stops, edits or blocks anything for TerminalFix findings, and the three TerminalFix domains are not added to the hosts block or firewall rules. Stop the matching process in Task Manager, remove the Run value in Registry Editor, delete the task in Task Scheduler and delete the staging folders yourself, then change passwords and revoke sessions from a clean device.

Version 2.10.0 adds a report-only ClickFix DLL-sideload staging guard for the 2026 chains that copy a signed executable into a user-writable folder beside a rogue DLL (Huntress, 2026-11-10; Elastic Security Labs, 2026-08-28; Deception.Pro, 2026-12-15):

- **Known hosts and hashes.** `CertEnrollCtrl.exe` (original name `EnrollComServer.exe`) or `LockScreenContentServer.exe` in a user-writable staging folder, even without a DLL; a renamed signed third-party host such as `topoedit.exe` as `OptMatrix.exe`, `HearthstoneDeckTracker.exe` as `SignExplorer32.exe` or `vb7to8.exe`; and the known malicious `dui70.dll` (`ed37c12fc4beea98722f6f308cec45e6440c3089e1a002c837bed147fbeb0c52`) or `tedutil.dll` (`041111392197f7d3b868b2cc03da05ef2900d419e5684aa49b7e24a173d77956`) hashes are `HIGH` report-only findings (`SIDELOAD-STAGING`).
- **Sideload pairs.** A signed executable beside an unsigned DLL is `HIGH` when the DLL copies a Windows system DLL name or the executable was renamed and the folder has a random staging name (16-character hex folder under `ProgramData`, `DutekBot`, 13-digit or random alphanumeric Temp folder). An ordinary-named folder, or an unsigned Windows-named DLL alone, is a `MEDIUM` review note (`SIDELOAD-REVIEW`). `Update.exe`, common bundled runtime DLLs, Electron/Chromium-style app bundles and folders with more than eight DLLs are skipped by the pair heuristic.
- **Persistence.** Run values and scheduled tasks named `CertEnrollCtrl_Y0db6oZq9` or `LockScreenContentServer_qQrRrJiHX`, or pointing at the known staging paths (`ProgramData` hex folders, `DutekBot`, 13-digit Temp folders, `%TEMP%\<random>\vb7to8.exe`), are `HIGH` report-only findings (`SIDELOAD-RUN`, `SIDELOAD-TASK`).

The guard reads `%TEMP%`, Windows Temp, `C:\Users\Public`, `ProgramData`, Downloads, non-standard profile folders and the `%LOCALAPPDATA%` root. It never quarantines, stops, deletes, edits or blocks anything, and the staging names and hashes are not added to the hosts block or firewall rules. If a finding is not a program you installed, do not run anything from the folder: inspect the path, delete the staging folder and remove the Run value or task yourself, then change passwords and revoke sessions from a clean device.

**KongTuke worm and CrashFix guard.** Version 2.11.0 adds a report-only guard for two campaigns that reach victims through KongTuke, a network of hacked websites showing fake "verify you are human" pages: the SUOMIRAT backdoor, which carries a worm that can spread to shared folders (Elastic Security Labs, 2026-12-18), and CrashFix, which starts with a fake ad blocker (Huntress, January 2026; Microsoft, 2026-02-05). Nothing found by this guard is moved, stopped, edited or blocked.

- **SUOMIRAT files (High).** `vclreg.exe`, `vclx370.dat`, `vclx370.bpl` and related files in `%APPDATA%\Microsoft\Windows\Themes`, or copied to `C:\Users\Public` by the worm. Any other program or script in the Themes folder is a Medium review note. Some of these names are also real Delphi packages, so a name outside those folders is ignored.
- **Scripts changed by the worm (High).** The worm inserts a launch block into `.bat`, `.cmd`, `.ps1`, `.vbs` and `.js` files it can write to, between two marker comments. Startup, Desktop, Documents and Public are checked for that block, up to four levels deep. Your script is left as it is, so you can restore a copy or delete the block.
- **Hidden browser profile (High).** The folder `%LOCALAPPDATA%\Microsoft\Windows\Explorer\b0`, where the backdoor stores captured browser activity.
- **CrashFix (High).** The NexShield extension (`cpcdkmjddocikjdkbbeiaafnpdbdafmi`), ModeloRAT scripts such as `modes.py` in a `WPy64-*` folder in AppData, and `finger.exe` renamed to `ct.exe` in `%TEMP%`.
- **Persistence and processes.** The `ThemeCache` and `MonitoringService` Run values, matching scheduled tasks, and running processes.

**Hidden logon hooks and policy scripts.** Version 2.11.0 also reads the places that start a program at logon without showing up in the Startup folder or in Task Manager. SUOMIRAT looks through these same places when it installs itself. All of them are report-only:

- **Logon hooks.** `UserInitMprLogonScript`, the Command Processor `AutoRun` value, the legacy Windows `Load` and `Run` values, and a screen saver stored outside the Windows and Program Files folders.
- **Group Policy scripts.** Startup, shutdown, logon and logoff scripts in the local `scripts.ini` and `psscripts.ini` files.
- **Batch and PowerShell files in Startup.** Earlier versions skipped `.bat`, `.cmd` and `.ps1` files there. One that contains a known pattern is High; your own batch file is a Low note.
- **How they are rated.** A hook is High only when its command, or the script it starts, matches a known pattern. Anything else is a Medium note for you to recognise. Common shell add-ons such as Clink and Conda are skipped.

## 4. Quarantine

At the end it prints the list of files it can quarantine and asks:

```text
Move these to quarantine now? [Y/n]
```

Press Enter to accept, or type `n` to stop. If you accept, the files move to:

```text
%USERPROFILE%\MrBeastScam_Quarantine\<date-time>
```

After moving the files, the tool re-runs its removal checks and prints `Verifying the cleanup`: `clean` means nothing it can remove is left, while `STILL PRESENT` names an item that survived. If the clipboard holds a ClickFix lure, it is saved as `clipboard_lure.txt` in the quarantine folder and then cleared; the report shows it as `cleared`. In an elevated window with at least one file finding it also adds local firewall rules for the five known C2 addresses and a marked `MrBeastScamRemover C2 block` section to the hosts file mapping the 27 known C2 domains to `0.0.0.0`; existing hosts lines are kept. If the clipboard is the only finding, the hosts file and firewall are not touched. Then the folder opens. Open `report.html` in a browser for the readable summary: what was found, what was moved or cleared, the verification result, and the backup name for each item. `README.txt` and `manifest.csv` are there too. The files keep a `.quarantine` extension, so Windows will not run them even if you double-click. Registry keys and scheduled tasks are exported next to them.

Nothing has been deleted yet.

## 5. Delete or keep

When you come back to the window, it asks:

```text
Delete this quarantine folder for good? [y/N]
```

The default is no. If you are sure this is the MrBeast scam, type `y`. If you are not sure, press Enter. The folder stays, and the next run offers to put the file backups back after checking each one against the SHA-256 in `manifest.csv`. A clipboard copy is the exception: it is never put back, and its backup keeps the folder in place during a restore.

If you delete it, there is no undo.

## 6. Reboot

```powershell
Restart-Computer
```

Then run the tool again. The high findings must be zero. Report-only High findings (editor extension, browser guard, AI agent guard, TerminalFix guard, ClickFix DLL-sideload guard, KongTuke guard) need manual removal first. If a file could not be moved because it was in use, the verification result says `STILL PRESENT`: reboot and run the tool again, and it will move the file on the second pass.

## 7. Change your passwords

From a different device, in this order:

1. Email.
2. Discord: password, 2FA, Settings, Devices, Remove all.
3. Steam, banking, exchanges, VPN.
4. Crypto wallets. If an extension was open, the seed is compromised.

Removing the file does not close the session the attacker already has. Revoking the sessions does.

## If something looks wrong

- To undo a quarantine you kept, run the tool again and answer `y` to "Put those files back before scanning?" It checks each file against the manifest first and refuses anything that changed. A saved clipboard lure is kept in the folder and is never put back on the clipboard.
- If the clipboard holds a ClickFix command, do not paste it. Answer yes when the tool asks to clear it: the copy is saved first, then the clipboard is emptied.
- The scan itself never changes anything. You can close the window before answering the first question.
- The fake AI domains from 2.6.0, the ClickFix AI agent domain `wln.ink`, the TerminalFix and KongTuke domains and the ClickFix DLL-sideload staging names and hashes are not added to the hosts-file block; it still lists the 27 known C2 domains and the firewall rules cover the five known C2 addresses.
- Browser hijack-guard findings (forced extension policies, unpacked or temporary add-ons, family-matching extensions and launch flags) are report-only. The tool never removes extensions, edits profiles or policy keys, resets browser settings or changes shortcuts.
- AI agent abuse-guard findings (fake PDF Viewer staging folders and extension, `PDFViewerMaintenance` task, `run-ai.ps1` processes and `OPENCODE_CONFIG` overrides) are report-only. The tool never deletes a folder, uninstalls an extension, removes a task or variable, stops a process or edits a config file.
- TerminalFix guard findings (backup-vendor staging folders under `ProgramData`, a hidden three-digit profile folder with `bin.exe`, `C:\Users\Public\python\client.py`, matching Run values, tasks and processes) and the PowerShell history or script-block traces are report-only. The tool never deletes a folder, removes a Run value or task, stops a process, edits history or clears an event log.
- ClickFix DLL-sideload guard findings (signed hosts beside rogue DLLs in staging folders, known `dui70.dll` or `tedutil.dll` hashes, matching Run values and tasks) are report-only. The tool never deletes a folder or file, stops a process, removes a Run value or task or blocks the path.
- KongTuke guard findings match known file names, hashes, markers and the NexShield extension ID. SUOMIRAT changes its domains by algorithm, so only a few fixed names are looked up in the DNS cache. A renamed file or a new marker is missed, and changed scripts on other PCs or network drives are not checked: run the tool on each PC.
- The logon hook check reads the current user and the local policy files. Scripts pushed by a company domain are not listed, and a hook you or your administrator set shows up as a Medium note.
- The readable report is `report.html` inside the quarantine folder. It opens offline and runs no scripts. `report.json` carries the same data for scripts.
- The firewall rules are named `MrBeastScamRemover - C2 block <ip>`. Remove them in Windows Firewall if you want. The hosts block sits between the lines `# MrBeastScamRemover C2 block start` and `# MrBeastScamRemover C2 block end`; delete those lines and the domain lines between them to undo it.
- A modified Discord client is reported, not repaired. Reinstall Discord from discord.com to replace its files.
- To inspect a `.quarantine` file, right-click it, choose **Open with**, then **Notepad**. Do not rename it back and run it.

## What not to do

- Do not run a second "cleaner" at the same time.
- Do not delete the quarantine folder before you have rebooted and checked the machine, unless you are sure.
- Do not assume the machine is clean because the Run keys are empty. This family does not use them.

---

Maintained by [Pace1337](https://github.com/Pace1337).
