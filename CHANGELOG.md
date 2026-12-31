# Changelog

All notable changes to this project are documented here. Maintained by [Pace1337](https://github.com/Pace1337).

## 4.2.0 - 2026-12-31

What stays after the theft. Stealing takes a minute. After that other programs stay on the PC, so that somebody can come back. Most of them are real, signed tools in the wrong place. Two people whose accounts sent the MrBeast scam had such programs, and version 4.1.0 missed them.

- **New check: what stays after the theft.** The tool finds and removes:
  - gVim, a real text editor, with a changed `vim64.dll` in a folder with a random name. It starts as "MNO Security notification icon"
  - MSBuild under another name with a project that loads malware (PavinLoader)
  - AutoIt with a script disguised as `app.asar`, and NetSupport that nobody installed
  - scripts between files that look like source code, for example in `Microsoft\Crypto`
  - the Needle browser extension, the helper that lets it read your files, and its policy
  - the Windows programs and invisible browsers they hide in. Only the running copy is stopped
- **"vim64.dll was not found."** When an antivirus took the malware and left the start entry, the entry is removed too.
- **The right account.** If you allowed the start with the password of another administrator, the tool checked that person's files instead of yours. Now it follows whoever is signed in, and the start screen names the account.
- **How it got in.** The tool also notices a Ren'Py game that ran for the first time shortly before the malware appeared.
- **More pasted commands.** It recognises a download command that is hidden behind a wildcard, and invisible consoles that start a script from your user folder.
- **Corrected:**
  - programs and tasks in folders with a space in the name were not checked fully
  - a task from a user folder that hid between the tasks of Microsoft was skipped
  - removing a WMI entry could take the binding of another entry with a similar name, and it left a filter behind
  - if you unpacked the tool straight into Downloads, the whole Downloads folder was skipped
- **Quieter.** The notes about recently saved passwords and the Discord token appear only when malware was found.
- **New page:** [vim64.dll was not found](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/gvim-exe-mno-security-notification-icon.html). The account page now covers Instagram and Steam.
- 28 checks run again after a cleanup, one more than before. The hosts block and the firewall rules are unchanged: 27 domains and five addresses.

## 4.1.0 - 2026-12-30

The fake game. A victim opened what looked like an ordinary download, and later the account sent the MrBeast crypto message to every friend and server. The tool now knows that malware, removes it, and shows you the day it got in.

- **Fake games, mods and cracks** built with the Ren'Py engine. The tool finds and removes:
  - the folder `InProcSvr32` with a real, signed program and a changed DLL (`CelSu16.exe`, `Stella-Adapter.exe`, `CircuitryAg.exe`, `BlueSuite.exe`; the name changes, the folder does not)
  - every start entry, also when an antivirus took the files and left the entry: Run keys, tasks, services, and three startup files with one name
  - the working copies in ProgramData and AppData, and the hidden copy that brings everything back
  - the hidden build projects, and the download itself, as a folder or a ZIP. Real Ren'Py games stay
- **Hijacked MSBuild.** The malware hides inside this Microsoft program. The running copy is stopped, the file stays. A build in Visual Studio is not touched.
- **How it got in.** The window, the report and the recovery checklist name the day of the infection. The tool also lists what you downloaded just before, with the site it came from.
- **What Defender already caught.** A stealer needs seconds. If Windows Defender caught one here in the last six months, the window no longer just says that the PC is clean. It names the day and asks about your accounts.
- **Allowed threats.** Some videos tell you to press "Allow on device" in Defender. If that was done for a password stealer, the permission is taken back.
- **Programs of other companies.** A signed program that starts by itself, that nobody installed, and that sits beside a changed DLL is found under any name.
- **Faster.** The last step, the longest one, takes about a third of the time. The check of the scripts in temporary folders is quicker too.
- **New page:** [InProcSvr32, the fake game](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/inprocsvr32-fake-game-malware.html).
- 27 checks run again after a cleanup, one more than before. The hosts block and the firewall rules are unchanged: 27 domains and five addresses.

## 4.0.0 - 2026-12-28

The tool has a window now. Yellow while it checks, red when it finds the malware, green when the PC is clean.

- **One button: Check this PC.** Eight tiles show what is being checked and turn red where something was found. No more text scrolling by, and no more questions to answer with `y` or `n`.
- **Then one button: Fix.** Everything that is certainly part of the infection is ticked. What could be yours is not. Click an item to see where it is, why it was found and what will happen.
- **After the cleanup** the window says what is gone, what is left, and what to do next with your accounts, in the right order.
- **Put everything back** and **Delete backup** are buttons on the start screen.
- **If the PC is clean but your account still sends the scam,** one button opens the recovery checklist.
- The report and the recovery checklist have the same look and are shorter.
- The window cannot be closed in the middle of a cleanup, and it never says "clean" when a check did not run.
- If the window cannot open, the text version still works.
- **New website and README.** A picture instead of a page of text: what the scam looks like, what the tool does, three steps. All the details are still there, folded until you want them.
- What is detected, the 26 checks after a cleanup, the 27 blocked domains and the backup are the same as in 3.4.0. Backups made by older versions can still be put back.

## 3.4.0 - 2026-12-28

Stealers that pose as Windows, change your wallet and lock you out of your own browsers. All of them take over Discord accounts, which is how the MrBeast spam spreads. Not every one of them has been seen sending it.

- **Crypto wallet programs.** Skuld (Check Point), Pentagon (ANY.RUN) and Powercat (ThreatLocker) swap a part of Exodus or Atomic Wallet, and the changed program sends the recovery phrase when you unlock it. The tool looks for:
  - a webhook, a Telegram bot or a tracking code in the licence file
  - stealer code in `app.asar`
  - an archive that does not match the checksum inside the wallet program
  - an extra start folder and planted system DLLs
  - Changed program files go to quarantine. Your wallet data is never touched, and the recovery checklist starts with moving the funds.
- **Programs behind a trusted name.** An autostart entry called Google Updater or Realtek is compared with the signature of the program it starts. Self-made certificates that say Microsoft are recognised. AmcaStealer (ThreatMon, December 26) uses both tricks.
- **Disguised Java.** Powercat hides a Java program in a file called `mscorlib.dll`. The tool looks at the content, stops the Java process and removes the file and its start entry.
- **Blocked browsers and a locked desktop.** The HADES stealer stops every browser from starting, turns off the Windows key and hides the taskbar icons, so that you cannot sign in to Discord. These settings are removed and can be restored.
- **More leftovers** of AmcaStealer, SakuraCraft, Skuld, HADES and Powercat, and 12 new known hashes.
- **Discord:** every script in an extra `resources\app` folder is read, not only the first one. New signs of stealer code: watching network answers, backup codes and uploads to public file hosts.
- **Defender exclusions** for the folders of these stealers are removed as confirmed.
- **Website rebuilt.** Google read the pages and did not add them to its index. Large parts of the text were on two or three pages at once. Now every topic has one page, and a test keeps it that way. The technical documents `ANALYSIS.md` and `VARIANTS.md` are gone, because the same text is on the site.
- **New pages:** [WindowsSystemService.exe](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/windowssystemservice-exe-amcastealer.html) and [Exodus or Atomic Wallet after a Discord stealer](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/exodus-atomic-wallet-discord-stealer.html).
- The verification pass now re-runs 26 removal checks. Hosts block and firewall rules are unchanged: 27 domains and five addresses.

## 3.3.0 - 2026-12-25

The whole Discord client, the stolen data, and the way back into your account. Everything here deals with how a PC ends up sending the MrBeast spam.

- **Discord is checked completely.** Until now the tool read one folder. It now covers:
  - `app.asar` and `core.asar`, compared with the SHA-256 checksums Discord stores inside them, and searched for stealer code
  - an extra `resources\app` folder that starts before the real client (Cipher stealer, JFrog)
  - every module, not only the core (SANS ISC described the same trick with `discord_voice`)
  - a `package.json` that starts a different file, which is repaired
  - unsigned programs and 20 Windows DLL names in the Discord folder, before only `profapi.dll`
  - an update address that points to another server
- **Stealer code is recognised by what it does:** webhooks and Telegram bots, card and PayPal entries, logins and 2FA codes, QR code logins, and asking the client for the account token.
- **Stolen data left on the PC.** `<user>_vault.zip` from VVS Stealer (Unit 42), the work folders of NyxStealer, Cipher and SILENT, and any folder or zip sorted into passwords, cookies, tokens and so on. Zip files are not unpacked, only their file names are read.
- **What brings it back.** VVS Stealer copies itself to the Startup folder and changes Discord again after a reinstall. Known samples and packed Python programs are recognised there. Per-user redirects of Windows programs (SILENT stealer, Breakglass) are removed.
- **Recovery checklist for your PC.** After a cleanup the tool writes `account-recovery.html` with the steps in order and the browsers, wallets, games and chat programs that were in reach. It opens none of their files. If the scan is clean but the account sent the spam, the tool offers the same list.
- **New page:** [My Discord account sent a MrBeast scam message](docs/discord-account-sent-mrbeast-scam.html).
- **Fixed:**
  - a changed `index.js` that mentioned BetterDiscord or another mod was treated as that mod, even with stealer code in it
  - only the first 64 KB of Discord scripts were read
  - a pasted command that downloads with `Start-BitsTransfer`, as NyxStealer does, was missed
- Six known samples added. The verification pass now re-runs 25 removal checks. Hosts block and firewall rules are unchanged: 27 domains and five addresses.

## 3.2.0 - 2026-12-25

Back to one job: the malware behind the MrBeast giveaway spam on Discord. Every check was compared with the published reports on that scam. Campaigns with no known link to it are gone from the tool, the site and the indicator file.

- **Removed, no known link to the giveaway spam:**
  - the OpenCode and fake PDF Viewer campaign (Microsoft: browser cookies of crypto users)
  - TerminalFix and the DLL sideload chains (Huntress, Microsoft: remote access to company networks)
  - KongTuke, SUOMIRAT and CrashFix (Elastic, Huntress: a backdoor and worm for networks)
  - the fake GTA 6 installers, Mops Stealer, REVSTEALER and the other fake cheat campaigns added in 3.1.0, together with their page
- **Kept, part of the scam or its known family:** the S836 loader and the AdobeARM implant, the changed Discord client, the Luckyware giveaway kit with its 27 domains, and the Geaix/Alpme fake AI extension with its fake `jli.dll`, which a victim traced to MrBeast spam sent from their own account.
- **Kept, because any stealer behind this spam can use them:** pasted commands in the clipboard, Run dialog, File Explorer address bar and PowerShell history, autostart places, logon hooks, browser extensions, and Windows security settings.
- `DEFENDER-EXCLUSION` now recognises the scam's own files: `%APPDATA%\Adobe\ARM`, `AdobeARM.vbs`, the fake Java folder in Temp, `Berok.exe` and `Retev.exe`. Broad exclusions are still asked about one by one.
- Fixed: a pasted command that continued on the next line with a backtick was only partly removed from the PowerShell history.
- New question in the guide: how this malware gets on a PC.
- Items quarantined by an earlier version can still be restored.
- The verification pass now re-runs 24 removal checks. The hosts block and firewall rules stay at 27 domains and five addresses. A new test fails if a removed campaign comes back into the tool or the site.

## 3.1.0 - 2026-12-25

The Christmas update. It covers the malware aimed at players in December 2026 and repairs the security settings that malware switches off.

- **Fake game cheats and GTA 6 installers.** Finds and removes Mops Stealer (Socket, 2026-12-07; Huntress, 2026-12-10), the infostealer from fake GitHub release pages (SafeDep, 2026-12-09; JFrog, 2026-12-01), REVSTEALER and the AutoIt loader from fake GTA 6 downloads (Huntress), and the every-minute task from fake install pages for AI coding tools (Push Security, 2026-12-18). Files, tasks, Run values, registry entries and processes are handled after one yes. Rules: `FAKECHEAT-*`.
- **Downloads are checked by hash.** Campaign file names in Downloads, on the Desktop and in Temp are compared with 126 known hashes, 104 of them fake cheat archives. A matching name alone is ignored.
- **Tasks hidden below `\Microsoft\`.** The general task check skips the Windows folders. Four exact names used by Mops Stealer are now looked up there.
- **Defender exclusions.** Exclusions added by the malware are removed, together with the broad ones next to them. Other broad exclusions are asked about one by one. Single program folders are ignored. Rule: `DEFENDER-EXCLUSION`.
- **More repairs, always asked first:** Defender cloud protection and sample submission, SmartScreen, and a blocked Task Manager, Registry Editor or Command Prompt. When Defender exclusions from the malware are present, cloud protection is part of the confirmed items. Rules: `DEFENDER-CLOUD-OFF`, `SMARTSCREEN-OFF`, `SMARTSCREEN-POLICY`, `TOOL-LOCKED`.
- **FileFix.** Commands pasted into the File Explorer address bar are found and can be cleaned like the Run dialog history. Rule: `FILEFIX`.
- ClickFix scoring recognises `curl` piped into PowerShell, program names spelled with `%PUBLIC:~-1%` and long runs of spaces that hide the command.
- Restore puts removed exclusions, cloud settings and registry entries back.
- 13 campaign domains and the DuckDNS fallback names are looked up in the DNS cache as Low traces. Two addresses are compared with open connections. The hosts block and firewall rules stay at 27 domains and five addresses.
- New page about fake GTA 6 downloads and game cheats (removed again in 3.2.0), with checks you can do by hand. All pages now link to each other and have short, accurate descriptions.
- The verification pass now re-runs 29 removal checks. 23 new Pester tests cover the new checks, the repairs, the restore and the limits, 253 in total.

## 3.0.0 - 2026-12-24

The tool now resolves what it detects. Earlier versions found the 2026 campaigns but only listed them. This version removes or repairs them after you say yes, with a backup of everything first.

- **One question for confirmed infections.** Files and folders move to quarantine. Malware processes are stopped. Run values, scheduled tasks, WMI consumers, logon hooks, Group Policy script entries and forced extensions are removed. Changed `Winlogon` values go back to the Windows default.
- **Repairs that keep your files.** A modified Discord loader gets its original line back. The SUOMIRAT worm block is cut out of your scripts. A malicious Visual Studio `PreBuildEvent` is emptied. Bad launch flags are taken off browser shortcuts. C2 lines are removed from the hosts file.
- **One question per item when it could be yours.** Unsigned programs, unknown tasks, services in a user folder, unpacked extensions, store policies, debugger entries, your own logon script, infected SDK files and Windows Defender turned off. The default is no. Services are stopped and disabled, never deleted.
- **Leftover traces.** Lures in Run dialog and PowerShell history, and C2 domains in the DNS cache, can be cleaned after one yes.
- **Still left alone:** Prefetch, BAM, the PowerShell event log, writes to browser and Discord credential stores, and known Discord mods. They are evidence or your own choice.
- **Restore covers the new actions.** Folders, single registry values and repaired files can be put back. A repaired file is not overwritten if you edited it after the repair. A stopped process, the DNS cache and Defender have nothing to put back, and a WMI consumer still has to be re-created by hand.
- **Safety limits.** System and profile folders can never be moved as a whole, core Windows processes are never stopped, and browsers, Discord and editors are closed only if you agree. An editor is never forced to close.
- The report shows what you declined, and the tool lists it again on the next run.
- The verification pass now re-runs 27 removal checks. The hosts block and firewall rules stay at 27 domains and five addresses.
- Fixed: exporting a registry key could fail because of the path format. If a backup fails now, nothing is removed.
- Fixed: when both `Winlogon\Shell` and `Userinit` were changed, only one was reported.
- Fixed: a weak finding could hide a confirmed one on the same item.
- Fixed: the tool's own hosts block made the C2 domains show up as DNS lookups on the next run.
- Fixed: installed Chromium extensions with a relative path in the browser profile were not found.
- 43 new Pester tests cover the repairs, the backups, the restore and the limits, 230 in total. One of them fails if a rule has neither a remedy nor a reason to be evidence only.

## 2.11.0 - 2026-12-24

- KongTuke worm and CrashFix guard (report-only): checks for the SUOMIRAT backdoor (Elastic Security Labs, 2026-12-18) and the CrashFix campaign (Huntress, January 2026; Microsoft, 2026-02-05). It covers SUOMIRAT files in the Windows Themes folder and in Public, scripts changed by its worm, the hidden `Explorer\b0` browser profile, the NexShield extension, ModeloRAT in a `WPy64-*` folder, `finger.exe` renamed to `ct.exe`, and matching Run values, tasks and processes. Rules: `KONGTUKE-*`.
- File names that are also real Delphi packages (`vclx370.bpl`, `vclimg370.bpl`) only count inside the campaign folders.
- Hidden logon hooks (report-only): `UserInitMprLogonScript`, Command Processor `AutoRun`, legacy Windows `Load` and `Run`, screen savers outside the Windows and Program Files folders, and local Group Policy scripts. High when the command or the script it starts matches a known pattern, otherwise a Medium note. Rules: `LOGON-HOOK`, `POLICY-SCRIPT`.
- Fixed: `.bat`, `.cmd` and `.ps1` files in the Startup folder were skipped. They are now reported, High with a known pattern and Low otherwise, and never moved. Rules: `STARTUP-BATCH`, `STARTUP-BATCH-REVIEW`.
- Fixed: a copied article or indicator list that only names a campaign was reported as a clipboard lure. Text of 12 or more lines with no command in it is now ignored.
- ClickFix scoring recognises the KongTuke curl command, the CrashFix `finger.exe` command and the SUOMIRAT loader. A one-line curl installer on its own is still ignored.
- Eight KongTuke domains are looked up in the DNS cache as Low traces. They are not added to the hosts block or firewall, which stay at 27 domains and five addresses.
- The post-quarantine verification pass now re-runs 24 removal checks, and 19 new Pester tests cover the new checks and their limits.

## 2.10.0 - 2026-12-22

- ClickFix DLL sideload staging guard (report-only): the scan now checks user-writable staging folders for the 2026 ClickFix DLL-sideloading chains that plant a signed executable beside a rogue DLL (Huntress, 2026-11-10; Elastic Security Labs, 2026-08-28; Deception.Pro, 2026-12-15). Nothing in this guard is quarantined, stopped, deleted, edited or blocked.
- Staging folders checked: `%TEMP%`, Windows Temp, `C:\Users\Public`, `ProgramData` and Downloads (shallow), non-standard profile folders and the `%LOCALAPPDATA%` root.
- Known hosts and hashes (High, `SIDELOAD-STAGING`): the Windows hosts `CertEnrollCtrl.exe` (original name `EnrollComServer.exe`) and `LockScreenContentServer.exe` in a user-writable staging folder, even without a DLL; a renamed signed third-party host (`topoedit.exe` as `OptMatrix.exe`, `HearthstoneDeckTracker.exe` as `SignExplorer32.exe`, `vb7to8.exe`); and the known malicious `dui70.dll` hash `ed37c12fc4beea98722f6f308cec45e6440c3089e1a002c837bed147fbeb0c52` or `tedutil.dll` hash `041111392197f7d3b868b2cc03da05ef2900d419e5684aa49b7e24a173d77956`.
- Sideload pair heuristic: a signed executable beside an unsigned DLL is High when the DLL copies a Windows system DLL name or the executable was renamed, and the folder has a random staging name (16-character hex folder under `ProgramData`, `DutekBot`, 13-digit or random alphanumeric Temp folder). In an ordinary-named folder, or with an unsigned Windows-named DLL alone, it is Medium (`SIDELOAD-REVIEW`). `Update.exe`, common bundled runtime DLLs (`d3dcompiler_47.dll`, `vcruntime140.dll`, `msvcp140*.dll`, `ucrtbase.dll` and similar), Electron/Chromium-style app bundles and folders with more than eight DLLs are skipped by the pair heuristic.
- Persistence (High, `SIDELOAD-RUN`, `SIDELOAD-TASK`): Run values and scheduled tasks named `CertEnrollCtrl_Y0db6oZq9` or `LockScreenContentServer_qQrRrJiHX`, or pointing at the known staging paths (`ProgramData` 16-hex folders, `DutekBot`, 13-digit Temp folders, `%TEMP%\<random>\vb7to8.exe`), are report-only findings.
- The staging names and hashes are not added to the hosts block or firewall rules; those stay at 27 domains and five addresses. The post-quarantine verification pass now re-runs 22 removal checks, and 18 new Pester tests cover the guard and its limits.

## 2.9.0 - 2026-12-21

- TerminalFix guard (report-only): the scan now checks for artifacts from the December 2026 TerminalFix ClickFix variant that tells victims to paste a fake Cloudflare verification script into Windows Terminal (Huntress, 2026-12-15). The chain runs `wt.exe -> WindowsTerminal.exe -> powershell.exe` and can leave the payload in PSReadLine history.
- Staging and persistence: hidden backup-vendor-themed folders under `ProgramData` (`ArcserveUDP`, `VeritasAltaRecoveryVault`, `CommvaultCompleteBackup`, `AzureRecoveryServices`) that are hidden or contain `bin.exe`; a hidden three-digit folder in the profile root with `bin.exe`; `C:\Users\Public\python\client.py`; Run values pointing at those paths; scheduled tasks whose action runs from them; and processes running from those paths are High report-only findings (`TERMINALFIX-STAGING`, `TERMINALFIX-PYTHON`, `TERMINALFIX-RUN`, `TERMINALFIX-TASK`).
- Running processes with a live ClickFix-style command line are also reported as High report-only findings (`TERMINALFIX-PROCESS`). Nothing in this guard is quarantined, stopped, deleted or edited.
- ClickFix scoring now recognises `&('i'+'e'+'x')`-style obfuscated Invoke-Expression, custom request headers (`-Headers`, `X-WUA`), JSON-escaped `http:\/\/` URLs, headless `conhost --headless ... powershell`, fake Cloudflare terminal banners, the TerminalFix domains `cloudredirect.online`, `forest-pet.com` and `qurl.sh`, `get_verify?i=`, `debug_info?i=`, `&runned=`, and a download combined with `attrib +h +s` and a `CurrentVersion\Run` value. A plain `irm ... | iex` install one-liner is still ignored.
- PowerShell history is now also scanned in 12-line windows for multi-line TerminalFix pastes with strong markers, reported as Low traces and left in place.
- New report-only script-block check (`PSSCRIPTBLOCK`): single-part interactive blocks in the PowerShell Operational log (event ID 4104, last 30 days, up to 1,500 newest events) are checked for ClickFix-style commands. File-backed blocks and the engine marker are skipped; the log is left untouched.
- The result summary now distinguishes removable High findings from report-only High findings, so a machine with only report-only High items is not told to quarantine them.
- The TerminalFix domains and staging names are not added to the hosts block or firewall rules; those stay at 27 domains and five addresses. The post-quarantine verification pass still re-runs 21 removal checks, and 11 new Pester tests cover the new guard, paste forensics and limits.

## 2.8.0 - 2026-12-19

- AI agent abuse guard (report-only): the scan now checks for artifacts from the December 2026 ClickFix campaign that abuses AI coding agents such as OpenCode as a task runner (Microsoft Security Blog, 2026-12-08).
- Fake PDF Viewer staging folders: `%LOCALAPPDATA%\PDFViewer`, `%LOCALAPPDATA%\PDFViewerExt` and the same names under `%TEMP%` are checked for `run-ai.ps1`, `prompt.md` and `prompt-default.json`. Runner files present is High; the folder alone is a Medium review note (`AIAGENT-STAGING`).
- Fake PDF Viewer browser extension: Chromium profile extension folders with the known campaign ID `kklpcoclpjjfiboodbmcpogicnanoopp`, any installed extension manifest referencing `wln.ink`, and the known-ID `Local Extension Settings` storage folder are High report-only findings (`AIAGENT-EXTENSION`).
- Hourly persistence: the `PDFViewerMaintenance` scheduled task, or any task whose action references `wln.ink`, `run-ai.ps1`, `prompt-default.json` or `PDFViewer`, is a High report-only finding (`AIAGENT-TASK`).
- Running processes whose command line or path references `wln.ink`, `run-ai.ps1`, `prompt-default.json` or the PDFViewer folders are High report-only findings (`AIAGENT-PROCESS`).
- OpenCode configuration: an `OPENCODE_CONFIG` override pointing at the campaign files, and OpenCode config files under the user profile, AppData, ProgramData or custom paths that reference `wln.ink` or the task runner, are High; a PDFViewer-only mention is Medium (`AIAGENT-CONFIG`).
- ClickFix scoring now recognises `wln.ink` and the `run-ai.ps1` / `prompt-default.json` runner in clipboard, Run dialog and PowerShell history lures.
- Every AI agent guard finding is report-only: nothing is quarantined, edited or uninstalled. `wln.ink` is not added to the hosts block or firewall rules; those stay at 27 domains and five addresses.
- The post-quarantine verification pass now re-runs 21 checks (added AI agent abuse guard), and 11 new Pester tests cover the new guard and its limits.

## 2.7.0 - 2026-12-18

- Browser hijack guard (report-only): the scan now checks browser extension policies, installed extensions, running browsers and Start Menu or taskbar shortcuts for hijacks from the 2026 fake-giveaway family.
- Forced extension policies: `ExtensionInstallForcelist` and `ExtensionSettings` keys for Edge, Chrome, Brave, Chromium and Vivaldi (HKLM and HKCU), plus Firefox `distribution\policies.json`. A non-store update URL is High; an official store URL is Medium. Rule `BROWSER-FORCED-EXT`.
- Unpacked or temporary add-ons: Chromium `Preferences` and `Secure Preferences` entries marked unpacked (location 4) or loaded from the command line (location 8), or installed from a Temp or Downloads path outside the profile, and active Firefox add-ons from `app-temporary` or a Temp or Downloads path outside the profile, are Medium findings (`BROWSER-EXT-UNPACKED`).
- Family-matching browser extensions: installed Chromium extension folders and Firefox add-ons whose name, `manifest.json` or JavaScript files match family markers, C2 domains or Geaix/Alpme brands and endpoints are High report-only findings (`BROWSER-EXT-FAMILY`).
- Browser launch flags: running `msedge`, `chrome`, `brave`, `vivaldi`, `chromium`, `firefox` or `opera` processes, and Start Menu or taskbar shortcuts, with `--load-extension`, `--disable-extensions-except` or `--remote-debugging-port`/`--remote-debugging-pipe` are reported as `BROWSER-LAUNCH-FLAG`. An extension path in Temp or Downloads is High; other flags are Medium.
- Nothing in a browser profile, policy key, running process or shortcut is removed, edited or reset. The post-quarantine verification pass now re-runs 20 checks (added browser hijack guard), and 16 new Pester tests cover the new guard and its limits.

## 2.6.0 - 2026-12-18

- ClickFix 2026 clipboard guard: the clipboard is checked for hidden or encoded PowerShell download-and-run commands, remote `mshta` or `msiexec`, `regsvr32` or `rundll32` remote scriptlets, the browser-cache batch trick (`for /r` scanning a browser cache, then `copy` into a `.bat` or `.cmd`) and fake verification ZIP names. A plain `irm ... | iex` install one-liner is ignored unless another signal is present.
- A clipboard lure is a Medium finding. After you answer yes, the text is saved as `clipboard_lure.txt` in the quarantine folder and the clipboard is cleared (result `cleared`). Restore never puts clipboard text back and keeps the folder with the backup. If the clipboard is the only finding, the hosts file and firewall are not touched.
- PowerShell history (`ConsoleHost_history.txt`, last 5,000 lines) and Run dialog history (now including `cmd`-based lures) are checked for the same ClickFix patterns and reported as Low traces, left in place.
- Fake AI coding editor extensions: extension folders for VS Code, VS Code Insiders, Antigravity, Cursor, Windsurf and Positron are checked for the 2026 Geaix/Alpme family. A brand folder or family endpoint or marker in the head or tail of `extension.js` is a report-only High finding. The tool never uninstalls or edits editor files.
- Fake Java runtime sideload: `%TEMP%` update-style folders (`<prefix>_<hex>` or `<prefix>-<hex>`) with `jli.dll` are checked. The known fake hash or an unsigned `jli.dll` is High and can be quarantined; a signed DLL is a Medium review note, sibling executables and scripts are a Medium note, and `javaw.exe` or `java.exe` running from such a folder is a High trace.
- Fake AI delivery and C2 domains are reported as Low DNS-cache traces. The hosts-file block stays at 27 domains and five firewall rules; these names are not added to it.
- The post-quarantine verification pass now re-runs 19 checks (added editor extensions, Java sideload staging and clipboard lure). 20 new Pester tests cover the new checks and flows.

## 2.5.0 - 2026-12-17

- Wider family coverage: five C2 addresses and 27 C2 domains from the fake-giveaway kit are now known indicators, used in command lines, files, the hosts file and the DNS cache.
- Quarantine now blocks the 27 C2 domains in the hosts file, mapping them to `0.0.0.0` inside a marked `MrBeastScamRemover C2 block` section. Existing hosts lines are kept, the block is replaced in place on later runs, and an unchanged file is left untouched. It is written only alongside the firewall rules, when the window is elevated and you confirm quarantine.
- Family indicators in files: `Berok.exe`, `Retev.exe`, the `PokerFace` and `Luckyware` markers and the known C2 domains are looked for in temp, profile and other user-writable folders. Strong indicators in the usual payload folders are High and can be quarantined; copies in Desktop, Downloads and Public, generic markers and signed files are Medium review notes only. A copy of the tool is never flagged.
- Running `Berok.exe` or `Retev.exe` processes are reported as High and left for you to stop.
- The Discord client check now reports `profapi.dll` inside a Discord `app-*` folder as a High finding, without touching the client files.
- Scheduled tasks that run from a user-writable folder or carry a long encoded argument are reported as Medium review notes; hidden or encoded command lines stay High.
- New report-only checks: known C2 domains in the hosts file pointed at other addresses or blocked, the DNS cache, the Edge profile folders `Domain Actions` and `Well Known Domains` for `domain_actions.dll` and `well_known_domains.dll`, recent writes to browser saved-password files and the Discord token store, an infected Windows SDK `windows.h`, a Visual Studio `PreBuildEvent` with a known indicator or hidden download, and an infected `imgui_impl_win32.cpp`. None of these are quarantined automatically.
- The post-quarantine verification pass now re-runs 16 checks, including the new file, process, browser and source checks.

## 2.4.0 - 2026-12-17

- Discord client check: the scan now reads the `discord_desktop_core\index.js` loader inside Discord, Discord PTB, Discord Canary and Discord Development. A stock install is the one-line `module.exports = require("./core.asar")` loader; anything else is reported.
- A modified loader with token, webhook, network or code-evaluation indicators is a High finding, because that is how Discord token stealers inject themselves. It is reported for manual review and never quarantined: the fix is reinstalling Discord from discord.com, then changing the password and revoking sessions.
- A known client mod (BetterDiscord, Vencord, Equicord, Powercord, GooseMod, Replugged) is reported as Info, not as malware. An unknown modification is Medium.
- Extra `.js` files in the same folder are reported too, at High when they carry the same indicators and Medium otherwise.
- The check runs on every scan and in the post-quarantine verification pass.

## 2.3.0 - 2026-12-16

- Cleanup verification: after the quarantine step the tool re-runs its removal checks and reports whether anything it can remove is still present.
- The result appears as a "Verifying the cleanup" section in the console, a "Cleanup verification" section in `report.html`, and a `verification` object in `report.json` with the checks that ran, the remaining items and any high-severity finding left for manual review.
- If an item could not be moved, the verification names it and the report says so instead of claiming a clean result. The deep sweep is repeated only when it had found something to quarantine, so the ordinary verification pass stays fast.

## 2.2.1 - 2026-12-16

- Restore now verifies every quarantined file against the SHA-256 recorded in `manifest.csv`. A file that changed since quarantine is refused instead of copied back.
- Restore also refuses a manifest entry whose backup path is outside the quarantine run folder.
- Every quarantined file is hashed after the move, so the manifest and HTML report show the hash of the bytes actually stored.

## 2.2.0 - 2026-12-15

- Every quarantine now writes `report.html` next to `report.json`: a readable browser report with the verdict, summary counts, what was moved or removed, every finding, hashes and backup file names.
- The HTML report is self-contained. It opens offline, runs no scripts, loads no remote resources, and escapes scanned paths and notes before displaying them.
- The quarantine `README.txt` now points to `report.html` and `report.json`.

## 2.1.2 - 2026-12-14

- Removed the README banner image and its social-card metadata. The repository no longer carries a PNG.
- The release archive now contains one top-level folder, so WinRAR or Explorer extracts everything into `MrBeast-Discord-Scam-Remover-2.1.2` instead of scattering four files on the desktop.

## 2.1.1 - 2026-12-14

- Fixed the engine trying to ask a question on a build runner with no console. CI now scans and exits, and never waits for input.

## 2.1.0 - 2026-12-14

- Removed every command-line switch. Double-click is the only interface.
- The deep sweep now runs on every scan.
- New flow: scan, quarantine, open the folder for review, then ask `y/n` before permanent deletion. The default is no.
- One quarantine folder per run, with `README.txt` and `manifest.csv`.
- If a quarantine exists, the next run offers to restore it before scanning.
- Execution traces are reported only. They are no longer deleted.
- The C2 firewall block is part of the quarantine confirmation instead of a separate command.
- README, docs and console text rewritten in a plainer voice. The banner is smaller.

## 2.0.0 - 2026-12-14

Reworked for people who are not analysts.

- Renamed to **MrBeast Discord Scam Remover** before the first public release. The repository, the launcher, the engine, the documentation and the release archive now use the campaign name; the detection logic is unchanged.
- `MrBeast-Discord-Scam-Remover.cmd`, a double-click launcher. It starts the engine, the engine scans, prints the findings with their paths, and asks before removing.
- Variant-tolerant detection. The loader is scored on obfuscation profile, runtime script construction, shellcode allocation, download and decryption calls, and filename pattern. Hashes are a fast path, not the only rule.
- New checks: VBS launchers, a redirected Startup folder, `Winlogon\Shell` and `Userinit`, `Image File Execution Options`, `SilentProcessExit`, Run dialog history.
- Quarantine with registry and task backups, and a CSV manifest. A keep-or-delete question handles the quarantine folder.
- Quarantined files are renamed to `.quarantine` so they cannot be started by accident.
- The empty fake Adobe ARM folder is removed after its files are quarantined.
- Deduplicated findings: a file reached by two checks is reported once and removed once.
- The JSON report is built explicitly, fixing a PowerShell 5.1 serialization error.
- The engine carries a marker so a copy of the tool is never flagged or quarantined.
- Desktop and Downloads are review-only unless the file hash is known.
- Release build script and a tag-driven release workflow.

## 1.0.0 - 2026-12-14

Initial release.

- Detection of the ClickFix loader in `%TEMP%` by known hash, filename and size profile.
- Detection of the AdobeARM payload, VBS launcher and Startup shortcut.
- Run/RunOnce, scheduled task, service, WMI, COM hijack and AppInit checks.
- Prefetch and BAM evidence reporting.
- Quarantine with `.reg` and task XML backups, and a CSV manifest.
- Local firewall rules for the known command and control addresses.
- Recursive sweep and JSON report.
