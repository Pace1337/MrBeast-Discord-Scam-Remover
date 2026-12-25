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
| Known hash | The four samples from the analysis, and six of VVS Stealer, NyxStealer and Cipher | Absolute |
| Exact size | 5,938,176 bytes, 581,335 bytes | High |
| Filename | `[A-Z]\d{3}\.ps1` in a temp folder | Strong |
| Script content | `ScriptBlock::Create`, `VirtualAlloc` + `CreateThread`, `DownloadData`, `AesManaged` + `FromBase64String`, `GetConsoleWindow` + `ShowWindow`, `TR1991` | Strong |
| Obfuscation profile | A `.ps1` over 200 KB where more than 90% of the first 64 KB is letters and spaces | Strong |
| Forged metadata | `CompanyName: Google LLC` with `OriginalFilename: cleanmgr.exe` on an unsigned file | High |
| Location | `AdobeARM.*` outside `Program Files` | High |
| Persistence shape | A Startup shortcut or Run value that starts a script host, or a `VBS` that starts an executable from its own folder | High |
| Command line | Hidden PowerShell, encoded commands, `-enc`, a long encoded argument, `mshta` with a URL, `rundll32 javascript:`, `regsvr32 /i:http` | Scored |
| Family indicators | `Berok.exe`, `Retev.exe`, `PokerFace` and `Luckyware` markers and the 27 C2 domains in temp and profile files | High in payload folders; asked about in Desktop, Downloads and Public, for generic markers and signed files |
| ClickFix 2026 lure | Hidden or encoded PowerShell download-and-run, remote `mshta` or `msiexec`, remote `regsvr32` or `rundll32`, browser-cache batch trick or fake verification ZIP names. A plain `irm ... \| iex` without another signal is ignored | Clipboard: Medium, saved to quarantine then cleared. Run dialog and PowerShell history: Low trace, cleaned after one yes |
| Geaix/Alpme editor extension | Brand folder names or family endpoints and markers in the first or last 256 KB of `extension.js`, in VS Code, VS Code Insiders, Antigravity, Cursor, Windsurf and Positron extension folders | High, quarantined |
| Fake Java runtime sideload | `jli.dll` in `%TEMP%` folders named `<prefix>_<hex>` or `<prefix>-<hex>`: known fake hash or unsigned | Known hash or unsigned: High, DLL quarantined. Signed DLL and sibling files: asked about. `javaw` or `java` running from that folder: High, stopped |
| Fake AI domains | Geaix/Alpme delivery and C2 domains in the DNS cache | Low trace; not added to hosts or firewall |
| Discord client | Start file, modules, `app.asar` and `core.asar` with their own checksums, `resources\app`, unsigned programs, system DLL names, update address | Stealer code or a system DLL name: High. Any other change: asked about. Known mods: Info |
| Stolen data | `<user>_vault.zip`, work folders of NyxStealer, Cipher and SILENT, folders and zips sorted into passwords, cookies, tokens, autofill, cards and history | Known name or four kinds of data: High. Three kinds: asked about |
| Startup copy | Unsigned program in the Startup folder: known hash, or a packed Python program | Known hash, or packed Python on a PC with a changed Discord: High. Otherwise asked about |
| Redirected Windows programs | `ms-settings`, `mscfile` and `exefile` commands and a `windir` value for the current user | High, removed |
| Known processes | Running `Berok.exe` or `Retev.exe` | High, stopped |
| Scheduled tasks | Commands from user-writable folders or with a long encoded argument | Asked about; hidden or encoded command lines are scored High and removed |
| Network | Live connections to the five C2 addresses, hosts file entries, the 27 C2 domains in the hosts file or DNS cache | A connected program is stopped, C2 lines leave the hosts file and the DNS cache can be cleared; domains and addresses are blocked during the cleanup |
| Browser artifacts | Edge profile `domain_actions.dll` and `well_known_domains.dll`; recent browser saved-password or Discord token-store writes | Confirmed DLLs are quarantined. Credential-store writes are only reported |
| Browser hijack guard | Forced extension policies in five Chromium browsers and Firefox, unpacked or temporary add-ons, family markers or brands in installed extension files, and browser launch flags on processes and shortcuts | High for a non-store policy URL, a family match or an extension path in Temp or Downloads: removed or repaired. Medium for store policies, unpacked add-ons and other launch flags: asked about |
| Weakened security settings | Defender exclusions, cloud protection, SmartScreen, blocked Windows tools | Known malware exclusions are removed; everything else is asked about |
| Hidden logon hooks | `UserInitMprLogonScript`, Command Processor `AutoRun`, legacy `Load` and `Run`, screen saver path, local Group Policy scripts, batch files in Startup | High with a known pattern: removed. Otherwise asked about |
| Source-code infection | SDK `windows.h`, `.vcxproj` `PreBuildEvent` or `imgui_impl_win32.cpp` with known markers or a hidden download | A malicious `PreBuildEvent` is emptied. SDK and ImGui files are asked about; restore a clean copy |

Scores are added. A script needs at least one strong indicator and a total of 6 in a temp folder, or 9 in a profile folder, before it is treated as malicious. Nothing in Desktop or Downloads that is not a known hash is removed without its own question: those are the folders where people keep their own tools.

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
- Services that run from a user folder, stopped and disabled if you agree

## What happens to each finding

Since version 3.0.0 the tool resolves what it finds instead of only listing it. Every finding falls into one of these groups:

- **Confirmed infection, one question.** Files and folders move to quarantine. Running malware is stopped. Run values, scheduled tasks, WMI consumers, logon hooks and forced extensions are removed. Changed Windows settings such as `Winlogon\Shell` go back to their default.
- **Repaired, not deleted.** A modified Discord loader gets its original line back. A malicious `PreBuildEvent` is emptied and the project stays. A bad launch flag is taken off a browser shortcut. C2 lines are removed from the hosts file. These are part of the same question.
- **Could be yours, asked one by one.** Unsigned programs, unknown tasks, a service in a user folder, unpacked extensions, debugger entries, your own logon script, broad Defender exclusions, SmartScreen or Windows Defender turned off, or a blocked Task Manager. The default is no.
- **Leftover traces, one question.** The pasted command in the Run dialog, File Explorer address bar and PowerShell history, and bad domains in the DNS cache.
- **Evidence, left alone.** Prefetch, BAM, the PowerShell event log, recent writes to saved-password files, the Discord token store and known Discord mods. They are proof or your own choice, and there is nothing to remove.

Files, folders, registry values, tasks and repaired files are backed up first and can be put back on the next run. A stopped process, the DNS cache and Windows Defender have nothing to put back, a clipboard copy is never put back, and a WMI consumer is saved as text and has to be re-created by hand.

## 2026 additions: ClickFix lures, fake AI extensions and Java sideloads

The "verify you are human" trick kept evolving. Version 2.6.0 covers three shapes:

- **Clipboard lure.** A fake verification page often leaves a command on the clipboard. The tool scores it with the same ClickFix rules: hidden or encoded PowerShell, a download-and-run cradle combined with another strong signal, remote `mshta` or `msiexec`, remote `regsvr32` or `rundll32`, the browser-cache batch trick and fake verification ZIP names. A bare `irm ... | iex` install command stays below the threshold on purpose. When you confirm quarantine, the text is saved as `clipboard_lure.txt` and the clipboard is cleared. Restore never puts clipboard text back and keeps the folder while it holds the copy. PowerShell history (last 5,000 lines) and Run dialog history report the same patterns as Low traces, cleaned after one yes with a copy saved first.
- **Fake AI editor extension.** The Geaix/Alpme family spreads as trojanized AI coding extensions for VS Code, VS Code Insiders, Antigravity, Cursor, Windsurf and Positron. The scan checks extension folder names for the family brands and scans the first and last 256 KB of `extension.js` for family endpoints and markers. After one yes the extension folder moves to quarantine. Then change passwords and revoke sessions from a clean device.
- **Fake Java runtime sideload.** A signed `javaw.exe` runs next to a rogue `jli.dll` inside a `%TEMP%` folder with an update-style name such as `wuauclt-b38806a7` or `runtime_d43f300e`. The known fake hash or an unsigned `jli.dll` in such a folder is high and is quarantined; a signed DLL and the other files in the folder are asked about. A Java launcher running from such a folder is stopped. Fake AI domains in the DNS cache are low traces only. The hosts-file block and firewall rules are unchanged: 27 domains and five addresses.

## Browser hijack guard

Version 2.7.0 checks the browser side of the same family. Since version 3.0.0 confirmed hijacks are fixed after one yes: the family extension moves to quarantine, the policy that forces a non-store extension is removed with a backup, and the flag is taken off the shortcut while the shortcut stays. A store policy, an unpacked extension or a debugging flag could be yours, so each one is asked about and the default is no. The browser has to close for some of these, and the tool asks before it closes it. Then change passwords and revoke sessions from a clean device.

- **Forced extension policies.** `ExtensionInstallForcelist` and `ExtensionSettings` policy keys for Edge, Chrome, Brave, Chromium and Vivaldi in `HKLM` and `HKCU`, plus Firefox `distribution\policies.json` (`Extensions.Install` and `ExtensionSettings` with `force_installed`). A policy that points at a non-store update URL is High; an official store URL is Medium. The known store hosts are `clients2.google.com`, `chrome.google.com`, `chromewebstore.google.com`, `edge.microsoft.com`, `microsoftedge.microsoft.com` and `addons.mozilla.org`.
- **Unpacked or temporary add-ons.** Chromium `Preferences` and `Secure Preferences` entries with location 4 (unpacked or developer mode) or location 8 (loaded from the command line), or with a path in a Temp or Downloads folder outside the browser profile, are Medium. Active Firefox add-ons in `extensions.json` with location `app-temporary` or a Temp or Downloads path outside the profile are Medium too.
- **Family-matching extensions.** Installed Chromium extension folders and Firefox add-ons whose name, manifest or JavaScript files (up to 40 `.js` files, first and last 128 KB) contain a strong family marker, a known C2 domain or a Geaix/Alpme brand, domain or endpoint are High. Generic marker names are left out to avoid flagging ordinary helper extensions.
- **Launch flags.** Running `msedge.exe`, `chrome.exe`, `brave.exe`, `vivaldi.exe`, `chromium.exe`, `firefox.exe` or `opera.exe` processes, and Start Menu or taskbar shortcuts, with `--load-extension`, `--disable-extensions-except` or `--remote-debugging-port` / `--remote-debugging-pipe` are reported. An extension path in Temp or Downloads is High; other load or debugging flags are Medium.

## Weakened security settings

Infostealers turn protections off first and leave them off. The tool now checks these settings and repairs them:

- **Defender exclusions.** Exclusions for the scam's own files, such as `%APPDATA%\Adobe\ARM` or the fake Java folder, are removed after one yes, together with the broad ones next to them. A whole drive, Downloads, Temp, all `.exe` files or `powershell.exe` on the list is asked about, because you may have added it. An exclusion for a single game or project folder is ignored.
- **Defender cloud protection.** If cloud reporting and sample submission are both off, the tool offers to turn them back on.
- **SmartScreen and blocked tools.** SmartScreen switched off, and Task Manager, Registry Editor or Command Prompt blocked by a policy. The tool asks first, since a school or a company can set this.
- **Undo.** The old value is saved in quarantine, and a restore puts it back.

## Hidden logon hooks and policy scripts

Version 2.11.0 also reads the places that start a program at logon without showing up in the Startup folder or in Task Manager. A confirmed hook is removed after one yes; any other is asked about first:

- **Logon hooks.** `UserInitMprLogonScript`, the Command Processor `AutoRun` value, the legacy Windows `Load` and `Run` values, and a screen saver stored outside the Windows and Program Files folders.
- **Group Policy scripts.** Startup, shutdown, logon and logoff scripts in the local `scripts.ini` and `psscripts.ini` files.
- **Batch and PowerShell files in Startup.** Earlier versions skipped `.bat`, `.cmd` and `.ps1` files there. One that contains a known pattern is High; your own batch file is a Low note.
- **How they are rated.** A hook is High only when its command, or the script it starts, matches a known pattern. Anything else is Medium, and the tool asks before it removes it. Common shell add-ons such as Clink and Conda are skipped.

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
- **A service** installed by the variant in a system folder. A service that runs from a user folder is found, and stopped and disabled if you agree.
- **Fileless stages.** The `.bba` shellcode never touches the disk. There is no file to find. It lives in the memory of the PowerShell process and disappears when that process ends.
- **Data theft.** The tool can tell you what ran. It cannot tell you what was sent.
- **New C2 infrastructure.** The hosts-file block and firewall rules cover the known addresses and domains only, and the hosts block is written only in an elevated window when you confirm the cleanup.
- **Automatic repair of other software.** The tool repairs the Discord start file, project build events, browser shortcuts and the hosts file. It cannot rebuild a Discord archive, an SDK header or a library file: it can move the infected file away, and you restore a clean copy. Browser and Discord credential-store writes are only reported.
- **An ordinary install one-liner.** A plain `irm ... | iex` command without hidden or encoded PowerShell, a remote script host or the browser-cache trick is not treated as a ClickFix lure. PowerShell history is checked only in the last 5,000 lines, with multi-line windows only for strong fake verification markers. Script-block traces are missed when logging is disabled or the block is split across multiple 4104 events.
- **A repacked editor extension.** New brand names, new endpoint strings or markers outside the first and last 256 KB of `extension.js` are not matched. Brand folder matches are name-based.
- **A fake AI domain that left the DNS cache.** Those domains are reported from the DNS cache only and are never added to the hosts block or firewall rules.
- **A clean repacked browser extension.** Family matching uses names, manifest metadata and the first and last 128 KB of up to 40 JavaScript files per installed extension. New brands, new endpoints or markers outside those edges are not matched. The policy check covers the listed browser keys and Firefox `policies.json`, not every Chromium fork, and an official store-installed extension is only asked about unless it matches the family.
- **A Discord archive that was packed again.** The checksums are part of the archive, so a careful attacker can renew them. The search for stealer code still applies, unless that code is hidden as well.
- **Hidden exclusions.** Defender exclusions can only be read in an administrator window and while Defender is on.
- **Domain-managed logon scripts.** The logon hook check reads the current user and the local policy files. Scripts pushed by a company domain are not listed, and a hook you or your administrator set is Medium: the tool asks, and the default is no.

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
