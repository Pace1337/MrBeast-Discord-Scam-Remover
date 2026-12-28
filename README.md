# MrBeast Discord Scam: Malware and Hack Removal (Windows)

[![CI](https://github.com/Pace1337/MrBeast-Discord-Scam-Remover/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Pace1337/MrBeast-Discord-Scam-Remover/actions/workflows/ci.yml)

A double-click tool that finds the malware behind the fake **MrBeast giveaway on Discord**, removes it, and repairs what it changed. It is for people whose account sent the spam, and for people who pasted the "verify you are human" command.

One PowerShell file, one `.cmd` launcher. No installer, no account, no network connection, no switches. Built by [Pace1337](https://github.com/Pace1337).

**[Download](../../releases/latest)** · [Project page](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/) · [Removal guide](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/remove-mrbeast-discord-scam.html) · [Changelog](CHANGELOG.md)

```text
  +--------------------------------------------------------------------+
  |  MrBeast Discord Scam Remover 3.4.0                                |
  |  MrBeast scam malware and AdobeARM implant: find and remove        |
  +--------------------------------------------------------------------+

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
  Remove and repair these now? [Y/n]
  ...
   Re-ran 26 removal checks: nothing from this family remains.
  Delete this quarantine folder for good? [y/N]
```

## Which page do I need?

| Situation | Page |
|---|---|
| My account sent the giveaway or casino screenshots | [Account recovery](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/discord-account-sent-mrbeast-scam.html) |
| I pasted a command | [Removal guide](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/remove-mrbeast-discord-scam.html) |
| I found `AdobeARM.exe`, `S836.ps1` or `curandle.txt` | [File reference](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/adobearm-s836-removal.html) |
| I found `WindowsSystemService.exe` | [AmcaStealer](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/windowssystemservice-exe-amcastealer.html) |
| I have Exodus or Atomic Wallet on that PC | [Wallet check](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/exodus-atomic-wallet-discord-stealer.html) |
| I want hashes, timeline and detection rules | [Analysis](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/mrbeast-discord-scam-analysis.html), [variants](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/mrbeast-discord-scam-variants.html), [IOC file](iocs/mrbeast-discord-scam-iocs.json) |

## Run it

1. Download `MrBeast-Discord-Scam-Remover-3.4.0.zip` from [Releases](../../releases) and extract it.
2. Double-click **`MrBeast-Discord-Scam-Remover.cmd`** and allow administrator rights. Without them it still scans, and skips what Windows does not let it read.
3. Read the findings and answer the questions.
4. Restart, then run it again.

If SmartScreen stops it: **More info**, **Run anyway**. The files come from the internet and are not signed with a paid certificate.

There is no `irm ... | iex` one-liner here, on purpose. This tool exists because people paste commands from web pages.

## What it covers

| Area | Found | Fixed |
|---|---|---|
| Giveaway malware | Loader script, fake Adobe ARM, VBS launcher, `curandle.txt`, Startup shortcut, `Berok.exe`, `Retev.exe`, `PokerFace` and `Luckyware` markers | Stopped and quarantined |
| Discord, PTB, Canary, Development | Start file, every module, both `asar` archives with their checksums, `resources\app`, unsigned programs, planted system DLLs, update address | Start file repaired, the rest quarantined |
| Exodus and Atomic Wallet | Swapped `app.asar`, webhook in the licence file, extra start folder, planted DLLs | Program files quarantined, wallet data untouched |
| Borrowed names | AmcaStealer as "Windows System Service", Skuld as "Realtek", Powercat as "Display Calibration", self-made Microsoft certificates | Entry removed, program stopped and quarantined |
| Disguised Java | Java archives with a program or DLL ending, fake `jli.dll` | Stopped and quarantined |
| Autostart | Startup, Run keys, tasks, services, WMI, COM, Winlogon, IFEO, logon scripts, `AutoRun`, screen saver, local policy scripts | Removed; services are only disabled |
| Browsers | Forced, unpacked or matching extensions, launch flags on shortcuts, Edge profile DLLs | Removed; shortcuts are repaired |
| Code editors and projects | Geaix and Alpme extensions, malicious `PreBuildEvent`, infected `windows.h` or `imgui_impl_win32.cpp` | Quarantined; the project file is repaired |
| Windows settings | Defender exclusions, SmartScreen, cloud protection, blocked browsers and tools, dead Windows key | Set back, with a backup |
| ClickFix traces | Clipboard, Run dialog, File Explorer address bar, PowerShell history, DNS cache | Cleaned after a copy is saved |
| Stolen data | Archives and folders of known stealers, or sorted into passwords, cookies and tokens | Quarantined, so you can see what was taken |
| Network | Five C2 addresses, 27 C2 domains, hosts entries | Connection ended, both lists blocked on this PC |

Prefetch, BAM and the PowerShell event log are reported and left alone. They are proof, not an infection.

## How it decides

- **High** is the infection. All of it shares one question.
- **Medium** could be yours: an unsigned program, a developer extension, a policy of your school or company. Every item has its own question, and Enter means no.
- **Low and Info** are traces and context.

A file name alone is rarely enough, because the kit is rebuilt for each victim. The tool scores how a script is built, what a program claims to be, where it lives and what starts it. The rules and the known gaps are on the [variants page](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/mrbeast-discord-scam-variants.html).

## Safety model

- **The scan only reads.** Nothing is written until your first yes.
- **Backup before every change.** Files move to `%USERPROFILE%\MrBeastScam_Quarantine\<run>` with a `.quarantine` ending. Registry values, tasks and the original of every repaired file are saved beside them.
- **Undo.** Keep the folder and the next run offers to put everything back. Each backup is checked against its SHA-256 first. A stopped process, the DNS cache and a wiped clipboard have nothing to put back, and a WMI consumer is saved as text.
- **Checked result.** After the cleanup 26 checks run again. What is left is named in the window and in `report.html`.
- **Hard limits.** System folders, whole profile folders and Windows processes can never be moved or stopped. Services are disabled, never deleted. An open editor is asked to close and never forced.
- **Offline.** No outbound connection and no telemetry. Online-only cloud files are skipped, so nothing is downloaded.
- **Never runs a sample.** Files are read, hashed and moved.
- **Local block.** In an administrator window a confirmed cleanup adds firewall rules named `MrBeastScamRemover - C2 block <ip>` and a marked section in the hosts file. Delete them to undo the block.

## After the cleanup

Removing the malware does not log the attacker out. Use another device: email first, then Discord with all sessions, then everything that was saved in the browser. The tool writes `account-recovery.html` with the browsers, wallets, games and chat programs it saw on this PC. If the scan is clean but the account sent the spam, it offers the same list.

## Limits

- It is narrow on purpose: the malware behind the MrBeast giveaway spam, the stealers that hijack Discord the same way, and how they get in and come back. Since version 3.2.0 it no longer looks for campaigns with no known link to that scam; the [changelog](CHANGELOG.md) lists them. It does not replace an antivirus.
- A new build with a new size, new names and a new start method can be missed.
- It cannot rebuild a Discord archive, a wallet program or an SDK header. It removes the bad copy, and you install a clean one.
- The wallet check covers Exodus and Atomic. The archive checksum helps only when the wallet program contains it.
- Defender exclusions can only be read in an administrator window while Defender is on. Tamper Protection or a company policy can stop the tool from turning Defender on.
- Extensions and ClickFix lures are matched by names, addresses and patterns. A repacked one with new names can slip through, and a plain `irm ... | iex` install command is ignored on purpose.
- Not every reported stealer is known to send the MrBeast spam. AmcaStealer, Powercat, Skuld and HADES are covered because they take over Discord in the same way.

**How it was tested.** The full path from scan to restore was run on made-up infections on a real Windows 11 PC, including scheduled tasks, registry values, a changed Discord, a changed wallet and a forged certificate. No live malware was used. Disabling a service and turning Defender back on were only tested on sample data.

## Questions

**My antivirus says the PC is clean. Is it?**
Maybe not. On the PC this project started with, Defender had been turned off months earlier, and the malware started through an ordinary shortcut.

**Will it remove my own tools or games?**
Not without asking about that exact item, and you can restore it.

**Why do some articles call this ClickFix?**
ClickFix is the industry name for "paste this to prove you are human". The MrBeast scam is one campaign that uses it.

**Does it work on Windows 10 and 11?**
Yes. Windows PowerShell 5.1 is already installed on both.

## Why this exists

It started with a real infection: a Discord message, a fake check, a pasted command. Cleaning it took an evening with Prefetch files and registry keys. The guides I found skipped the Startup shortcut or told me to paste another command from a stranger. So this is the tool I wanted that evening.

## Repository layout

```text
MrBeast-Discord-Scam-Remover.cmd       double-click launcher
src/MrBeast-Discord-Scam-Remover.ps1   the engine, one file
guides/                                offline guide that ships in the zip
docs/                                  the project page, one topic per page
iocs/mrbeast-discord-scam-iocs.json    machine-readable indicators
tests/                                 Pester tests
tools/Build-Release.ps1                builds the release archive
CHANGELOG.md                           release notes by version
```

## Contributing

Samples, hashes, false positives and new start locations are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Do not attach live malware to an issue.

## License and disclaimer

MIT, see [LICENSE](LICENSE). The tool is provided as is. Use it on a PC you own or are allowed to manage.

Not affiliated with, endorsed by, or connected to MrBeast, YouTube, Discord, Adobe, Exodus, Atomic Wallet or Microsoft. The scammers use the name MrBeast without permission. Maintained by [Pace1337](https://github.com/Pace1337).
