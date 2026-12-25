# MrBeast Discord Scam Removal: Five-Minute Guide

The short version: scan for the fake giveaway malware, say yes to remove and repair it, read the cleanup verification result, look at what was moved, then decide whether to delete the quarantine folder. Reboot. Change passwords.

## 1. Get the tool

Download the latest `MrBeast-Discord-Scam-Remover-3.3.0.zip` from the Releases page and extract it. Inside the folder you get four files; two of them are the tool.

## 2. Unblock it, if Windows asks

Windows marks files that came from the internet. If double-clicking gives you a SmartScreen warning:

- Click **More info**, then **Run anyway**.

Or clear the mark before running: right-click the zip, **Properties**, tick **Unblock**, **OK**, then extract.

## 3. Run it

Double-click **`MrBeast-Discord-Scam-Remover.cmd`**. Accept the administrator prompt.

The tool prints what it is checking. A line that ends with `clean` means nothing was found in that section. `1 finding` means something was found, and the details are printed underneath with the full path.

Since version 3.0.0 the tool resolves what it finds instead of only listing it. Every finding falls into one of these groups:

- **Confirmed infection, one question.** Files and folders move to quarantine. Running malware is stopped. Run values, scheduled tasks, WMI consumers, logon hooks and forced extensions are removed. Changed Windows settings such as `Winlogon\Shell` go back to their default.
- **Repaired, not deleted.** A modified Discord loader gets its original line back. A malicious `PreBuildEvent` is emptied and the project stays. A bad launch flag is taken off a browser shortcut. C2 lines are removed from the hosts file. These are part of the same question.
- **Could be yours, asked one by one.** Unsigned programs, unknown tasks, a service in a user folder, unpacked extensions, debugger entries, your own logon script, broad Defender exclusions, SmartScreen or Windows Defender turned off, or a blocked Task Manager. The default is no.
- **Leftover traces, one question.** The pasted command in the Run dialog, File Explorer address bar and PowerShell history, and bad domains in the DNS cache.
- **Evidence, left alone.** Prefetch, BAM, the PowerShell event log, recent writes to saved-password files, the Discord token store and known Discord mods. They are proof or your own choice, and there is nothing to remove.

Read the findings. `HIGH` is this infection: the loader, the implant, its persistence, a Discord client that contains stealer code, or a copy of stolen data. `MEDIUM` is suspicious but could be yours, so check the path. `LOW` and `INFO` are traces and context.

The scan also checks the whole Discord client in Discord, Discord PTB, Canary and Development: the start file `discord_desktop_core\index.js`, every module, the `app.asar` and `core.asar` archives with their own checksums, an extra `resources\app` folder, unsigned programs, Windows DLL names such as `profapi.dll`, and the update address. Stealer code is `HIGH`, known client mods such as BetterDiscord and Vencord are `INFO`, and an unknown change is `MEDIUM` and asked about. The start file gets its original line back. If an archive or a module had to go, reinstall Discord from discord.com.

The scan also looks for copies of stolen data that a stealer left on the PC, and for the program in the Startup folder that puts the Discord change back. After a cleanup the tool writes `account-recovery.html` into `%USERPROFILE%\MrBeastScam_Quarantine`: a checklist with the browsers, wallets, games and chat programs that were in reach on this PC. If the scan is clean but your account sent the spam, the tool offers the same list at the end.

It also looks for indicators from the wider family. Strong markers and C2 domains in temp and profile folders are `HIGH` and are quarantined after one yes; copies in Desktop, Downloads and Public, generic markers and signed files are `MEDIUM` and asked about. Running `Berok.exe` or `Retev.exe` processes are stopped, C2 lines leave the hosts file, confirmed Edge profile DLLs (`domain_actions.dll`, `well_known_domains.dll`) are quarantined, and a malicious Visual Studio `PreBuildEvent` is emptied. Tasks from user-writable folders and an infected `windows.h` or `imgui_impl_win32.cpp` are asked about. Recent writes to browser saved-password files or the Discord token store are only reported.

Version 2.6.0 also checks three things from the 2026 wave:

- **Clipboard lure.** A ClickFix-style command on the clipboard (hidden or encoded PowerShell download-and-run, remote `mshta` or `msiexec`, remote `regsvr32`/`rundll32`, the browser-cache batch trick or fake verification ZIP names) is a `MEDIUM` finding with a clear action. A plain `irm ... | iex` install one-liner is ignored unless another signal is present. The same patterns in Run dialog history and the last 5,000 lines of PowerShell history (`ConsoleHost_history.txt`) are `LOW` traces and can be cleaned after one yes, with a copy saved first.
- **Fake AI editor extension.** The Geaix/Alpme family spreads as trojanized extensions in VS Code, VS Code Insiders, Antigravity, Cursor, Windsurf and Positron. Brand folders or family endpoint markers in `extension.js` are a `HIGH` finding. After one yes the extension folder moves to quarantine. Then change passwords and revoke sessions from a clean device.
- **Fake Java runtime sideload.** A rogue `jli.dll` dropped in a `%TEMP%` update-style folder such as `wuauclt-b38806a7` or `runtime_d43f300e` next to a signed `javaw.exe`. The known fake hash or an unsigned `jli.dll` is `HIGH` and is quarantined after one yes; a signed DLL and the other files in the folder are asked about. A `javaw.exe` or `java.exe` running from that folder is stopped. Fake AI domains in the DNS cache are `LOW` traces only and are not added to hosts or firewall rules.

Version 2.7.0 adds a browser hijack guard:

- **Forced extension policies.** `ExtensionInstallForcelist` and `ExtensionSettings` keys for Edge, Chrome, Brave, Chromium and Vivaldi (HKLM and HKCU), plus Firefox `distribution\policies.json`. A non-store update URL is `HIGH`; an official store URL is `MEDIUM`.
- **Unpacked or temporary add-ons.** Chromium `Preferences` entries marked unpacked (location 4) or loaded from the command line (location 8), or installed from a Temp or Downloads path outside the profile, and active Firefox add-ons from `app-temporary` or a Temp or Downloads path outside the profile, are `MEDIUM`.
- **Family-matching extensions.** Installed browser extension folders whose name, `manifest.json` or JavaScript files match a family marker, C2 domain or Geaix/Alpme brand or endpoint are `HIGH`.
- **Launch flags.** Running browsers and Start Menu or taskbar shortcuts with `--load-extension`, `--disable-extensions-except` or `--remote-debugging-port` / `--remote-debugging-pipe` are reported: `HIGH` when an extension path is in Temp or Downloads, `MEDIUM` otherwise.

Since version 3.0.0 confirmed hijacks are fixed after one yes: the family extension moves to quarantine, the policy that forces a non-store extension is removed with a backup, and the flag is taken off the shortcut while the shortcut stays. A store policy, an unpacked extension or a debugging flag could be yours, so each one is asked about and the default is no. The browser has to close for some of these, and the tool asks before it closes it. Then change passwords and revoke sessions from a clean device.

**Weakened security settings.** Infostealers turn protections off first and leave them off. The tool now checks these settings and repairs them:

- **Defender exclusions.** Exclusions for the scam's own files, such as `%APPDATA%\Adobe\ARM` or the fake Java folder, are removed after one yes, together with the broad ones next to them. A whole drive, Downloads, Temp, all `.exe` files or `powershell.exe` on the list is asked about, because you may have added it. An exclusion for a single game or project folder is ignored.
- **Defender cloud protection.** If cloud reporting and sample submission are both off, the tool offers to turn them back on.
- **SmartScreen and blocked tools.** SmartScreen switched off, and Task Manager, Registry Editor or Command Prompt blocked by a policy. The tool asks first, since a school or a company can set this.
- **Undo.** The old value is saved in quarantine, and a restore puts it back.

**Hidden logon hooks and policy scripts.** Version 2.11.0 also reads the places that start a program at logon without showing up in the Startup folder or in Task Manager. A confirmed hook is removed after one yes; any other is asked about first:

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
- The fake AI domains from 2.6.0 are not added to the hosts-file block; it still lists the 27 known C2 domains and the firewall rules cover the five known C2 addresses.
- Files, folders, registry values, tasks and repaired files are backed up first and can be put back on the next run. A stopped process, the DNS cache and Windows Defender have nothing to put back, a clipboard copy is never put back, and a WMI consumer is saved as text and has to be re-created by hand.
- If the tool removed something you want to keep, restore the run as above. A repaired file is only put back if you have not edited it since.
- Defender exclusions can only be read in an administrator window and while Defender is on.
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
