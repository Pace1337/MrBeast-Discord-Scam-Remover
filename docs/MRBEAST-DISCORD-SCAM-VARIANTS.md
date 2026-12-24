# MrBeast Discord Scam: Variants and Detection

The MrBeast Discord scam kit was rebuilt and recompiled per victim. The next person gets a different filename, a different payload size, a different AES key and different addresses. A removal tool that only checks four hashes would help four people.

This page explains what is matched, why, and where the limits are.

## What changes between variants

| Element | Reference sample | What a variant does |
|---|---|---|
| Loader name | `S836.ps1` | `Z696.ps1`, `K441.ps1`, any `[A-Z]\d{3}.ps1` |
| Loader size | 581,335 bytes | Anything from 200 KB to 1 MB |
| Loader encoding | 20-word dictionary | Different dictionary, base64, gzip, char codes |
| Payload name | `PP3mLuDaPc1Twq0meZs0FZ7RTP.exe` | Random |
| Payload size | 5,938,176 bytes | Recompiled, different size |
| Persistence folder | `%APPDATA%\Adobe\ARM` | Any folder in the user profile |
| Launcher name | `AdobeARM.vbs` | Random or themed |
| C2 | `85.234.100.31`, `68.164.4.84`, `81.127.234.248` | New addresses; the wider family list has five addresses and 27 domains |
| Execution policy bypass | `-w h -nop -ep bypass` | Same flags, different order |

What does not change is the shape: a script that builds a second stage at runtime, a script host that launches a script, and an executable sitting in a user-writable folder.

## Detection layers

The scanner does not depend on any single layer.

| Layer | What it looks for | Weight |
|---|---|---|
| Known hash | The four samples from the analysis | Absolute |
| Exact size | 5,938,176 bytes, 581,335 bytes | High |
| Filename | `[A-Z]\d{3}\.ps1` in a temp folder | Strong |
| Script content | `ScriptBlock::Create`, `VirtualAlloc` + `CreateThread`, `DownloadData`, `AesManaged` + `FromBase64String`, `GetConsoleWindow` + `ShowWindow`, `TR1991` | Strong |
| Obfuscation profile | A `.ps1` over 200 KB where more than 90% of the first 64 KB is letters and spaces | Strong |
| Forged metadata | `CompanyName: Google LLC` with `OriginalFilename: cleanmgr.exe` on an unsigned file | High |
| Location | `AdobeARM.*` outside `Program Files` | High |
| Persistence shape | A Startup shortcut or Run value that starts a script host, or a `VBS` that starts an executable from its own folder | High |
| Command line | Hidden PowerShell, encoded commands, `-enc`, a long encoded argument, `mshta` with a URL, `rundll32 javascript:`, `regsvr32 /i:http` | Scored |
| Family indicators | `Berok.exe`, `Retev.exe`, `PokerFace` and `Luckyware` markers and the 27 C2 domains in temp and profile files | High in payload folders; review only in Desktop, Downloads and Public, for generic markers and signed files |
| ClickFix 2026 lure | Hidden or encoded PowerShell download-and-run, remote `mshta` or `msiexec`, remote `regsvr32` or `rundll32`, browser-cache batch trick, fake verification ZIP names, or `wln.ink` / `run-ai.ps1` / `prompt-default.json` references. A plain `irm ... \| iex` without another signal is ignored | Clipboard: Medium, saved to quarantine then cleared. Run dialog and PowerShell history: Low trace |
| Geaix/Alpme editor extension | Brand folder names or family endpoints and markers in the first or last 256 KB of `extension.js`, in VS Code, VS Code Insiders, Antigravity, Cursor, Windsurf and Positron extension folders | High, report-only |
| Fake Java runtime sideload | `jli.dll` in `%TEMP%` folders named `<prefix>_<hex>` or `<prefix>-<hex>`: known fake hash or unsigned | Known hash or unsigned: High, DLL can be quarantined. Signed DLL and sibling files: review note. `javaw` or `java` running from that folder: High trace |
| Fake AI domains | Geaix/Alpme delivery and C2 domains in the DNS cache | Low trace; not added to hosts or firewall |
| Known processes | Running `Berok.exe` or `Retev.exe` | Reported |
| Scheduled tasks | Commands from user-writable folders or with a long encoded argument | Review note; hidden or encoded command lines are scored High |
| Network | Live connections to the five C2 addresses, hosts file entries, the 27 C2 domains in the hosts file or DNS cache | Reported; domains and addresses blocked on quarantine |
| Browser artifacts | Edge profile `domain_actions.dll` and `well_known_domains.dll`; recent browser saved-password or Discord token-store writes | Reported only |
| Browser hijack guard | Forced extension policies in five Chromium browsers and Firefox, unpacked or temporary add-ons, family markers or brands in installed extension files, and browser launch flags on processes and shortcuts | Report-only: Medium for policies, unpacked add-ons and launch flags; High for a non-store policy URL, a family match or an extension path in Temp or Downloads. Nothing in a browser profile, policy or shortcut is changed |
| AI agent abuse guard | Fake PDF Viewer staging folders and runner files (`run-ai.ps1`, `prompt.md`, `prompt-default.json`), the known `kklpcoclpjjfiboodbmcpogicnanoopp` extension or a `wln.ink` extension manifest, the `PDFViewerMaintenance` task, processes referencing `wln.ink`/`run-ai.ps1` or PDFViewer, `OPENCODE_CONFIG` overrides and OpenCode config markers | Report-only: High for runner files, known extension ID or `wln.ink` manifest, known task, process and `wln.ink`/runner config; Medium for a staging folder alone or a PDFViewer-only config mention. Nothing is removed or edited, and `wln.ink` is not added to hosts or firewall |
| ClickFix DLL sideload guard | Known abused windows hosts (`CertEnrollCtrl.exe`/`EnrollComServer.exe`, `LockScreenContentServer.exe`) beside unsigned DLLs, renamed third-party hosts (`topoedit.exe` as `OptMatrix.exe`, `HearthstoneDeckTracker.exe` as `SignExplorer32.exe`, `vb7to8.exe`), known `dui70.dll` and `tedutil.dll` hashes, signed EXE plus unsigned DLL pairs in user-writable staging folders, and matching Run values or scheduled tasks | Report-only: High for known hosts and hashes and for pairs in random staging folders, a renamed host or a Windows system-DLL name collision; Medium for pairs or Windows-named DLLs in ordinary folders. Electron/Chromium app bundles, folders with more than eight DLLs, `Update.exe` and common bundled runtime DLLs are skipped by the pair heuristic. Nothing is removed or blocked |
| KongTuke and CrashFix guard | SUOMIRAT files in `%APPDATA%\Microsoft\Windows\Themes` or Public, worm markers in scripts, the hidden `Explorer\b0` browser profile, the NexShield extension ID, ModeloRAT in `WPy64-*`, renamed `finger.exe`, matching Run values, tasks and processes | Reported only |
| Hidden logon hooks | `UserInitMprLogonScript`, Command Processor `AutoRun`, legacy `Load` and `Run`, screen saver path, local Group Policy scripts, batch files in Startup | Reported only: High with a known pattern, otherwise a review note |
| Source-code infection | SDK `windows.h`, `.vcxproj` `PreBuildEvent` or `imgui_impl_win32.cpp` with known markers or a hidden download | Reported only |

Scores are added. A script needs at least one strong indicator and a total of 6 in a temp folder, or 9 in a profile folder, before it is treated as malicious. Desktop and Downloads never auto-remove anything that is not a known hash: those are the folders where people keep their own tools.

## Persistence forms covered

- Startup folder, per user and per machine
- `Run`, `RunOnce`, 32-bit and 64-bit views, `Policies\Explorer\Run`
- Scheduled tasks, including disabled ones
- WMI `CommandLineEventConsumer` and `ActiveScriptEventConsumer`
- COM hijack in `HKCU\Software\Classes\CLSID`, `InprocServer32` and `LocalServer32`
- `AppInit_DLLs`
- `Winlogon\Shell`, `Winlogon\Userinit`
- `Image File Execution Options\*\Debugger`
- `SilentProcessExit\*\MonitorProcess`
- A redirected Startup folder in `User Shell Folders`
- `UserInitMprLogonScript`, Command Processor `AutoRun`, legacy Windows `Load` and `Run`
- Screen saver outside the Windows and Program Files folders
- Local Group Policy startup, shutdown, logon and logoff scripts
- Services, reported for manual review

## 2026 additions: ClickFix lures, fake AI extensions and Java sideloads

The "verify you are human" trick kept evolving. Version 2.6.0 covers three shapes:

- **Clipboard lure.** A fake verification page often leaves a command on the clipboard. The tool scores it with the same ClickFix rules: hidden or encoded PowerShell, a download-and-run cradle combined with another strong signal, remote `mshta` or `msiexec`, remote `regsvr32` or `rundll32`, the browser-cache batch trick and fake verification ZIP names. A bare `irm ... | iex` install command stays below the threshold on purpose. When you confirm quarantine, the text is saved as `clipboard_lure.txt` and the clipboard is cleared. Restore never puts clipboard text back and keeps the folder while it holds the copy. PowerShell history (last 5,000 lines) and Run dialog history report the same patterns as Low traces and leave them in place.
- **Fake AI editor extension.** The Geaix/Alpme family spreads as trojanized AI coding extensions for VS Code, VS Code Insiders, Antigravity, Cursor, Windsurf and Positron. The scan checks extension folder names for the family brands and scans the first and last 256 KB of `extension.js` for family endpoints and markers. It is report-only: uninstall the extension or delete its folder, then change passwords and revoke sessions from a clean device.
- **Fake Java runtime sideload.** A signed `javaw.exe` runs next to a rogue `jli.dll` inside a `%TEMP%` folder with an update-style name such as `wuauclt-b38806a7` or `runtime_d43f300e`. The known fake hash or an unsigned `jli.dll` in such a folder is high and can be quarantined; a signed DLL and the other files in the folder are review notes. A Java launcher running from such a folder is a high trace. Fake AI domains in the DNS cache are low traces only. The hosts-file block and firewall rules are unchanged: 27 domains and five addresses.

## Browser hijack guard

Version 2.7.0 checks the browser side of the same family. Everything in this section is report-only: the tool never uninstalls an extension, edits a browser profile or policy key, resets browser settings, stops a browser or changes a shortcut.

- **Forced extension policies.** `ExtensionInstallForcelist` and `ExtensionSettings` policy keys for Edge, Chrome, Brave, Chromium and Vivaldi in `HKLM` and `HKCU`, plus Firefox `distribution\policies.json` (`Extensions.Install` and `ExtensionSettings` with `force_installed`). A policy that points at a non-store update URL is High; an official store URL is Medium. The known store hosts are `clients2.google.com`, `chrome.google.com`, `chromewebstore.google.com`, `edge.microsoft.com`, `microsoftedge.microsoft.com` and `addons.mozilla.org`.
- **Unpacked or temporary add-ons.** Chromium `Preferences` and `Secure Preferences` entries with location 4 (unpacked or developer mode) or location 8 (loaded from the command line), or with a path in a Temp or Downloads folder outside the browser profile, are Medium. Active Firefox add-ons in `extensions.json` with location `app-temporary` or a Temp or Downloads path outside the profile are Medium too.
- **Family-matching extensions.** Installed Chromium extension folders and Firefox add-ons whose name, manifest or JavaScript files (up to 40 `.js` files, first and last 128 KB) contain a strong family marker, a known C2 domain or a Geaix/Alpme brand, domain or endpoint are High. Generic marker names are left out to avoid flagging ordinary helper extensions.
- **Launch flags.** Running `msedge.exe`, `chrome.exe`, `brave.exe`, `vivaldi.exe`, `chromium.exe`, `firefox.exe` or `opera.exe` processes, and Start Menu or taskbar shortcuts, with `--load-extension`, `--disable-extensions-except` or `--remote-debugging-port` / `--remote-debugging-pipe` are reported. An extension path in Temp or Downloads is High; other load or debugging flags are Medium.

## AI agent abuse guard

Version 2.8.0 checks the December 2026 ClickFix campaign that abuses AI coding agents such as OpenCode as a task runner (Microsoft Security Blog, 2026-12-08). Everything in this section is report-only: the tool never removes a folder, uninstalls an extension, deletes a task, removes an environment variable, stops a process or edits a config file, and `wln.ink` is not added to the hosts block or firewall rules.

- **Fake PDF Viewer staging folders.** `%LOCALAPPDATA%\PDFViewer`, `%LOCALAPPDATA%\PDFViewerExt` and folders with those names under `%TEMP%` are checked for the runner files `run-ai.ps1`, `prompt.md` and `prompt-default.json`. Runner files present is High; the folder alone is a Medium review note.
- **Fake PDF Viewer browser extension.** Chromium profile extension folders with the known campaign ID `kklpcoclpjjfiboodbmcpogicnanoopp` or a `manifest.json` that references `wln.ink`, and the known-ID `Local Extension Settings` folder, are High.
- **Hourly task and processes.** The `PDFViewerMaintenance` scheduled task, or a task whose action references `wln.ink`, `run-ai.ps1`, `prompt-default.json` or `PDFViewer`, is High. Processes whose command line or path references the domain, runner or PDFViewer folders are High.
- **OpenCode configuration.** An `OPENCODE_CONFIG` override pointing at the campaign files, and OpenCode config files under the user profile, AppData, ProgramData or custom paths that reference `wln.ink` or the runner, are High; a PDFViewer-only mention is Medium.

The ClickFix lure scoring also recognises `wln.ink` and the `run-ai.ps1` / `prompt-default.json` runner in clipboard, Run dialog and PowerShell history text.

## TerminalFix guard and paste forensics

Version 2.9.0 checks the December 2026 TerminalFix ClickFix variant (Huntress, 2026-12-15). The fake Cloudflare page tells you to paste a verification script into Windows Terminal; the chain runs `wt.exe -> WindowsTerminal.exe -> powershell.exe`, and the full payload can remain in PowerShell history. Everything in this section is report-only: the tool never deletes a folder, removes a Run value or task, stops a process, edits history or clears an event log. The three TerminalFix domains are not added to the hosts block or firewall rules.

- **Staging folders.** Hidden backup-vendor-themed folders under `ProgramData` (`ArcserveUDP`, `VeritasAltaRecoveryVault`, `CommvaultCompleteBackup`, `AzureRecoveryServices`) that are hidden or contain `bin.exe`, a hidden three-digit folder in the profile root containing `bin.exe`, and `C:\Users\Public\python\client.py` are High report-only findings (`TERMINALFIX-STAGING`, `TERMINALFIX-PYTHON`).
- **Persistence and processes.** Run values pointing at those paths (including `snowflake`), scheduled tasks whose action runs from them (including the hourly `ArcserveUDP` task), and processes running from those paths are High report-only findings (`TERMINALFIX-RUN`, `TERMINALFIX-TASK`, `TERMINALFIX-PROCESS`). A running process with a live ClickFix-style command line is also High and report-only.
- **Expanded ClickFix scoring.** The lure verdict now recognises `&('i'+'e'+'x')`-style obfuscated Invoke-Expression, custom request headers, JSON-escaped `http:\/\/` URLs, headless `conhost --headless ... powershell`, fake Cloudflare terminal banners, `cloudredirect.online`, `forest-pet.com`, `qurl.sh`, `get_verify?i=`, `debug_info?i=`, `&runned=`, and a download with `attrib +h +s` and a `CurrentVersion\Run` value. A plain `irm ... | iex` install one-liner stays below the threshold.
- **Paste forensics.** PowerShell history is scanned in 12-line windows for multi-line TerminalFix pastes. Single-part interactive blocks in the PowerShell Operational script-block log (event ID 4104, last 30 days, up to 1,500 newest events) are checked for the same lures. File-backed blocks and the engine marker are skipped, and the traces are Low findings left in place (`PSHISTORY`, `PSSCRIPTBLOCK`).

## ClickFix DLL sideload staging guard

Version 2.10.0 checks the 2026 ClickFix DLL-sideloading chains that copy a signed executable into a user-writable folder beside a rogue DLL (Huntress, 2026-11-10; Elastic Security Labs, 2026-08-28; Deception.Pro, 2026-12-15). Everything in this section is report-only: the tool never deletes a folder or file, stops a process, removes a Run value or scheduled task, edits anything or blocks the path. The staging names and hashes are not added to the hosts block or firewall rules, which stay at 27 domains and five addresses.

- **Known hosts and hashes.** `CertEnrollCtrl.exe` (original name `EnrollComServer.exe`) or `LockScreenContentServer.exe` in a user-writable staging folder, even without a DLL; a renamed signed third-party host such as `topoedit.exe` as `OptMatrix.exe`, `HearthstoneDeckTracker.exe` as `SignExplorer32.exe` or `vb7to8.exe`; and the known malicious `dui70.dll` (`ed37c12fc4beea98722f6f308cec45e6440c3089e1a002c837bed147fbeb0c52`) or `tedutil.dll` (`041111392197f7d3b868b2cc03da05ef2900d419e5684aa49b7e24a173d77956`) hashes are High report-only findings (`SIDELOAD-STAGING`).
- **Sideload pairs.** A signed executable beside an unsigned DLL is High when the DLL copies a Windows system DLL name or the executable was renamed and the folder has a random staging name: a 16-character hex folder under `ProgramData`, `DutekBot`, a 13-digit folder in `%TEMP%` or a random alphanumeric Temp folder. An ordinary-named folder, or an unsigned Windows-named DLL alone, is a Medium review note (`SIDELOAD-REVIEW`). `Update.exe`, common bundled runtime DLLs (`d3dcompiler_47.dll`, `vcruntime140.dll`, `msvcp140*.dll`, `ucrtbase.dll` and similar), Electron/Chromium-style app bundles and folders with more than eight DLLs are skipped by the pair heuristic.
- **Persistence.** Run values and scheduled tasks named `CertEnrollCtrl_Y0db6oZq9` or `LockScreenContentServer_qQrRrJiHX`, or pointing at the known staging paths (`ProgramData` hex folders, `DutekBot`, 13-digit Temp folders, `%TEMP%\<random>\vb7to8.exe`), are High report-only findings (`SIDELOAD-RUN`, `SIDELOAD-TASK`).

## KongTuke worm and CrashFix guard

Version 2.11.0 adds a report-only guard for two campaigns that reach victims through KongTuke, a network of hacked websites showing fake "verify you are human" pages: the SUOMIRAT backdoor, which carries a worm that can spread to shared folders (Elastic Security Labs, 2026-12-18), and CrashFix, which starts with a fake ad blocker (Huntress, January 2026; Microsoft, 2026-02-05). Nothing found by this guard is moved, stopped, edited or blocked.

- **SUOMIRAT files (High).** `vclreg.exe`, `vclx370.dat`, `vclx370.bpl` and related files in `%APPDATA%\Microsoft\Windows\Themes`, or copied to `C:\Users\Public` by the worm. Any other program or script in the Themes folder is a Medium review note. Some of these names are also real Delphi packages, so a name outside those folders is ignored.
- **Scripts changed by the worm (High).** The worm inserts a launch block into `.bat`, `.cmd`, `.ps1`, `.vbs` and `.js` files it can write to, between two marker comments. Startup, Desktop, Documents and Public are checked for that block, up to four levels deep. Your script is left as it is, so you can restore a copy or delete the block.
- **Hidden browser profile (High).** The folder `%LOCALAPPDATA%\Microsoft\Windows\Explorer\b0`, where the backdoor stores captured browser activity.
- **CrashFix (High).** The NexShield extension (`cpcdkmjddocikjdkbbeiaafnpdbdafmi`), ModeloRAT scripts such as `modes.py` in a `WPy64-*` folder in AppData, and `finger.exe` renamed to `ct.exe` in `%TEMP%`.
- **Persistence and processes.** The `ThemeCache` and `MonitoringService` Run values, matching scheduled tasks, and running processes.

## Hidden logon hooks and policy scripts

Version 2.11.0 also reads the places that start a program at logon without showing up in the Startup folder or in Task Manager. SUOMIRAT looks through these same places when it installs itself. All of them are report-only:

- **Logon hooks.** `UserInitMprLogonScript`, the Command Processor `AutoRun` value, the legacy Windows `Load` and `Run` values, and a screen saver stored outside the Windows and Program Files folders.
- **Group Policy scripts.** Startup, shutdown, logon and logoff scripts in the local `scripts.ini` and `psscripts.ini` files.
- **Batch and PowerShell files in Startup.** Earlier versions skipped `.bat`, `.cmd` and `.ps1` files there. One that contains a known pattern is High; your own batch file is a Low note.
- **How they are rated.** A hook is High only when its command, or the script it starts, matches a known pattern. Anything else is a Medium note for you to recognise. Common shell add-ons such as Clink and Conda are skipped.

## The obfuscation heuristic

The reference loader stores the real script as pairs of English words. The file looks like prose:

```text
alpha beta gamma delta alpha omega ...
```

Normal PowerShell is full of braces, brackets, semicolons, dollar signs and digits. A file where almost every character is a letter or a space, and which is several hundred kilobytes long, is not a normal script.

The check is deliberately simple: it measures the ratio of letters and spaces in the first 64 KB. Above 0.90, with a file over 200 KB, the file is flagged. It does not need to know the dictionary.

## What is not detected

- **A new persistence mechanism** that is not in the list above.
- **A signed binary** planted in a user folder. The signature check would pass; the location check only fires for `AdobeARM` and for the Startup folder.
- **A payload recompiled with a new size**, no forged metadata and no known hash. The persistence and loader checks still apply, but the executable alone would not be flagged.
- **A service** installed by the variant. It is reported, not removed.
- **Fileless stages.** The `.bba` shellcode never touches the disk. There is no file to find. It lives in the memory of the PowerShell process and disappears when that process ends.
- **Data theft.** The tool can tell you what ran. It cannot tell you what was sent.
- **New C2 infrastructure.** The hosts-file block and firewall rules cover the known addresses and domains only, and the hosts block is written only in an elevated window when you confirm quarantine.
- **Automatic repair of other software.** Edge profile DLLs, browser and Discord credential-store writes, editor extensions and SDK or project source infections are reported for review. The tool never edits the browser, Discord client, editor extensions, SDK or project files.
- **An ordinary install one-liner.** A plain `irm ... | iex` command without hidden or encoded PowerShell, a remote script host or the browser-cache trick is not treated as a ClickFix lure. PowerShell history is checked only in the last 5,000 lines, with multi-line windows only for strong TerminalFix markers. Script-block traces are missed when logging is disabled or the block is split across multiple 4104 events.
- **A repacked editor extension.** New brand names, new endpoint strings or markers outside the first and last 256 KB of `extension.js` are not matched. Brand folder matches are name-based, and the check is report-only.
- **A sideload outside the staging pattern.** A fake Java folder whose name does not match the update-style pattern, or a rogue DLL with another filename, is not quarantined. A digitally signed DLL is a review note, not an automatic removal.
- **A fake AI domain that left the DNS cache.** Those domains are reported from the DNS cache only and are never added to the hosts block or firewall rules.
- **A clean repacked browser extension.** Family matching uses names, manifest metadata and the first and last 128 KB of up to 40 JavaScript files per installed extension. New brands, new endpoints or markers outside those edges are not matched. The policy check covers the listed browser keys and Firefox `policies.json`, not every Chromium fork, and an official store-installed extension is only a review note unless it matches the family. Browser findings are never removed or repaired automatically.
- **A renamed AI agent campaign.** The AI agent abuse guard matches known folder names (`PDFViewer`, `PDFViewerExt`), runner filenames, the `kklpcoclpjjfiboodbmcpogicnanoopp` extension ID, a manifest that references `wln.ink`, the `PDFViewerMaintenance` task name, process command lines and `OPENCODE_CONFIG` values or config markers. A new folder name, extension ID without `wln.ink` in its manifest, task name or domain is missed. Nothing is removed, and a single staging folder or PDFViewer config mention is only a Medium review note.
- **A renamed TerminalFix campaign.** The TerminalFix guard matches the four known backup-vendor staging folder names, hidden three-digit profile folders with `bin.exe`, `Public\python\client.py`, Run values and task actions pointing at those paths, and processes from those paths or with ClickFix-style command lines. A renamed staging folder, a moved client with no matching path or domain, or a different Run value that points elsewhere is missed. Nothing is removed or stopped for this guard.
- **A sideload outside the known staging shapes.** The ClickFix DLL-sideload guard matches known hosts and hashes, signed-EXE plus unsigned-DLL pairs in user-writable staging folders, and known staging paths in Run values and scheduled tasks. Electron/Chromium-style app bundles, folders with more than eight DLLs, common bundled runtime DLLs and `Update.exe` are skipped by the pair heuristic, so a new host or DLL name in an ordinary-named folder or a validly signed rogue DLL can be missed. Nothing is removed or blocked for this guard.
- **A renamed KongTuke campaign.** KongTuke guard findings match known file names, hashes, markers and the NexShield extension ID. SUOMIRAT changes its domains by algorithm, so only a few fixed names are looked up in the DNS cache. A renamed file or a new marker is missed, and changed scripts on other PCs or network drives are not checked: run the tool on each PC.
- **Domain-managed logon scripts.** The logon hook check reads the current user and the local policy files. Scripts pushed by a company domain are not listed, and a hook you or your administrator set shows up as a Medium note.

## Adding a variant

If you have a sample that is not detected:

1. Run the tool normally. The deep sweep is part of every scan now. The readable report is `report.html` in the quarantine folder, and the JSON report is written next to it as `report.json`.
2. Open an issue with the SHA-256, the size, the path and the JSON report.
3. Do not attach the executable.

A new hash is added to `$script:KnownHashes` in `src/MrBeast-Discord-Scam-Remover.ps1`. A new persistence location gets its own check function and a test.

## Reporting a false positive

More useful than a new detection. Open an issue with the path, the tool output and why you believe the file is legitimate. The thresholds are tuned to avoid touching development tools, per-user installs under `%LOCALAPPDATA%\Programs` and signed software, but no heuristic is perfect.

---

Maintained by [Pace1337](https://github.com/Pace1337).
