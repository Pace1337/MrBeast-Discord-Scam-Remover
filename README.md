<h1 align="center"><a href="https://pace1337.github.io/MrBeast-Discord-Scam-Remover/"><img src="docs/img/banner.svg" width="100%" alt="MrBeast Discord Scam Remover"></a></h1>

<p align="center"><a href="https://github.com/Pace1337/MrBeast-Discord-Scam-Remover/releases/latest"><img src="docs/img/download.svg" height="60" alt="Download for Windows"></a></p>

<div align="center">

Free and open source. Works offline. Windows 10 and 11.

[Website](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/) · [Get your account back](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/discord-account-sent-mrbeast-scam.html) · [Changelog](CHANGELOG.md)

</div>

<img src="docs/img/demo.svg" width="100%" alt="Left: a hacked Discord account sends a fake MrBeast giveaway. Right: the tool checks the PC, finds 3 threats, fixes them and shows All gone.">

## Three steps

<img src="docs/img/steps.svg" width="100%" alt="1. Download and unzip it. 2. Double-click the .cmd file. 3. Press Check, then press Fix.">

The colour of the window is the answer: **yellow** is checking, **red** is infected, **green** is clean.

Checking changes nothing. Before it fixes something it makes a backup, and **Put everything back** undoes the whole cleanup.

## What it looks at

<img src="docs/img/checks.svg" width="100%" alt="Discord, crypto wallets, browsers, programs, autostart, Windows settings, traces and files.">

## Good to know

<details>
<summary><b>Windows says the file is dangerous</b></summary>

<br>

SmartScreen warns about every program without a paid certificate. Click **More info**, then **Run anyway**. The whole program is one readable [PowerShell file](src/MrBeast-Discord-Scam-Remover.ps1), and each release shows the SHA-256 of its ZIP.

There is no "paste this command" installer here, on purpose. That is how the scam works.

</details>

<details>
<summary><b>My account still sends the scam</b></summary>

<br>

Then somebody else is logged in to it. Cleaning the PC does not throw them out. Press **Save my account** in the tool for a checklist made for your PC, or read [how to get the account back](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/discord-account-sent-mrbeast-scam.html).

</details>

<details>
<summary><b>Can it break something?</b></summary>

<br>

- Confirmed malware is ticked for you. Anything that could be yours is not ticked.
- Files move to `%USERPROFILE%\MrBeastScam_Quarantine` and cannot run from there. Registry values, tasks and repaired files are saved beside them.
- Every backup is checked against its SHA-256 before it goes back.
- System folders, whole profile folders and Windows processes are never moved or stopped. Services are turned off, never deleted.
- It never connects to the internet and sends nothing.
- With administrator rights a cleanup also blocks 5 addresses and 27 domains of the attackers on this PC.

</details>

<details>
<summary><b>I found a strange file</b></summary>

<br>

| File | Page |
|---|---|
| `AdobeARM.exe`, `S836.ps1`, `curandle.txt` | [The fake Adobe updater](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/adobearm-s836-removal.html) |
| `WindowsSystemService.exe` | [AmcaStealer](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/windowssystemservice-exe-amcastealer.html) |
| `InProcSvr32`, `CelSu16.exe`, `BlueSuite.exe`, `CircuitryAg.exe`, a busy `MSBuild.exe` | [The fake game](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/inprocsvr32-fake-game-malware.html) |
| `gvim.exe`, `vim64.dll`, "MNO Security notification icon" | [What stays after the theft](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/gvim-exe-mno-security-notification-icon.html) |
| A changed Exodus or Atomic Wallet | [Wallet check](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/exodus-atomic-wallet-discord-stealer.html) |
| I only pasted a command | [Removal guide](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/remove-mrbeast-discord-scam.html) |

</details>

<details>
<summary><b>The full list of what it finds and fixes</b></summary>

<br>

| Area | Found | Fixed |
|---|---|---|
| Giveaway malware | Loader script, fake Adobe ARM, VBS launcher, `curandle.txt`, Startup shortcut, `Berok.exe`, `Retev.exe`, `PokerFace` and `Luckyware` markers | Stopped and quarantined |
| Fake games | `InProcSvr32` folder, three startup files with one name, twin folders, hijacked MSBuild, hidden build projects, the download itself | Stopped and quarantined |
| What stays after the theft | gVim with a changed DLL, renamed MSBuild, AutoIt and NetSupport that nobody installed, scripts that pose as source code, the Needle browser extension | Stopped and quarantined, start entries removed |
| Discord, PTB, Canary, Development | Start file, every module, both `asar` archives, `resources\app`, unsigned programs, planted DLLs, update address | Start file repaired, the rest quarantined |
| Exodus and Atomic Wallet | Swapped `app.asar`, webhook in the licence file, planted DLLs | Program files quarantined, wallet data untouched |
| Borrowed names | "Windows System Service", "Realtek", "Display Calibration", self-made Microsoft certificates | Entry removed, program quarantined |
| Disguised Java | Java archives with a program or DLL ending, fake `jli.dll` | Stopped and quarantined |
| Autostart | Startup, Run keys, tasks, services, WMI, COM, Winlogon, IFEO, logon scripts, `AutoRun`, screen saver, policy scripts | Removed; services turned off |
| Browsers | Forced, unpacked or matching extensions, launch flags, Edge profile DLLs | Removed; shortcuts repaired |
| Code editors and projects | Geaix and Alpme extensions, malicious `PreBuildEvent`, infected `windows.h` or `imgui_impl_win32.cpp` | Quarantined; project file repaired |
| Windows settings | Defender exclusions, SmartScreen, cloud protection, blocked browsers and tools | Set back |
| How it got in | The day of the infection, the downloads just before it, what Defender caught earlier, stealers somebody allowed in Defender | Shown; the permission is taken back |
| Traces | Clipboard, Run dialog, address bar, PowerShell history, DNS cache | Cleaned after a copy |
| Stolen data | Archives and folders of known stealers | Quarantined, so you can see what was taken |

Prefetch, BAM, the PowerShell event log and the Defender history are shown and left alone. They are proof, not an infection.

</details>

<details>
<summary><b>What it cannot do</b></summary>

<br>

- It is not an antivirus. It knows this scam, the stealers that hijack Discord the same way, and how they come back.
- A brand new build with new names and a new way to start can be missed.
- It checks the account that is signed in. Other people on the same PC run it in their own account.
- It cannot rebuild a Discord archive, a wallet program or an SDK header. It removes the bad copy and you install a clean one.
- Tamper Protection or a company policy can stop it from turning Defender back on.

It was tested from scan to restore on made-up infections on a real Windows 11 PC. No live malware was used.

</details>

<details>
<summary><b>For analysts and contributors</b></summary>

<br>

[![CI](https://github.com/Pace1337/MrBeast-Discord-Scam-Remover/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Pace1337/MrBeast-Discord-Scam-Remover/actions/workflows/ci.yml)

[Analysis](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/mrbeast-discord-scam-analysis.html) · [Variants](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/mrbeast-discord-scam-variants.html) · [Indicators as JSON](iocs/mrbeast-discord-scam-iocs.json) · [Contributing](CONTRIBUTING.md)

```text
MrBeast-Discord-Scam-Remover.cmd       double-click launcher
src/MrBeast-Discord-Scam-Remover.ps1   engine and window, one file
guides/                                offline guide that ships in the ZIP
docs/                                  the website
iocs/                                  machine-readable indicators
tests/                                 Pester tests
tools/                                 release archive and pictures
```

Samples, hashes and false positives are welcome. Do not attach live malware to an issue. Where the window cannot open, the same steps run as text in the console.

</details>

---

Made by [Pace1337](https://github.com/Pace1337) after a real infection. [MIT license](LICENSE). Not affiliated with MrBeast, Discord, Adobe, Exodus, Atomic Wallet or Microsoft; the scammers use these names without permission.
