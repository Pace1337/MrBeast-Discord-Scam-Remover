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
| Known processes | Running `Berok.exe` or `Retev.exe` | Reported |
| Scheduled tasks | Commands from user-writable folders or with a long encoded argument | Review note; hidden or encoded command lines are scored High |
| Network | Live connections to the five C2 addresses, hosts file entries, the 27 C2 domains in the hosts file or DNS cache | Reported; domains and addresses blocked on quarantine |
| Browser artifacts | Edge profile `domain_actions.dll` and `well_known_domains.dll`; recent browser saved-password or Discord token-store writes | Reported only |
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
- Services, reported for manual review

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
- **Automatic repair of other software.** Edge profile DLLs, browser and Discord credential-store writes, and SDK or project source infections are reported for review. The tool never edits the browser, Discord client, SDK or project files.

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
