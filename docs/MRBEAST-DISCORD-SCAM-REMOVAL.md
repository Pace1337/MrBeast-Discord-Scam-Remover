# MrBeast Discord Scam Removal: Five-Minute Guide

The short version: check for the fake giveaway malware, quarantine it, read the cleanup verification result, look at what was moved, then decide whether to delete the quarantine folder. Reboot. Change passwords.

## 1. Get the tool

Download the latest `MrBeast-Discord-Scam-Remover-2.5.0.zip` from the Releases page and extract it. Inside the folder you get four files; two of them are the tool.

## 2. Unblock it, if Windows asks

Windows marks files that came from the internet. If double-clicking gives you a SmartScreen warning:

- Click **More info**, then **Run anyway**.

Or clear the mark before running: right-click the zip, **Properties**, tick **Unblock**, **OK**, then extract.

## 3. Run it

Double-click **`MrBeast-Discord-Scam-Remover.cmd`**. Accept the administrator prompt.

The tool prints what it is checking. A line that ends with `clean` means nothing was found in that section. `1 finding` means something was found, and the details are printed underneath with the full path.

Read the findings. `HIGH` is this family, or a Discord client loader that looks like a token stealer. `MEDIUM` matches the profile or an unknown client change: look at the path before agreeing. `LOW` and `INFO` are traces and context.

The scan also reads the Discord client loader, `discord_desktop_core\index.js`, in Discord, Discord PTB, Canary and Development. A stock file is one line. A modified loader with token, webhook, network or code-evaluation indicators is reported as `HIGH`; known client mods such as BetterDiscord and Vencord are `INFO`, and an unknown change is `MEDIUM`. A `profapi.dll` inside a Discord `app-*` folder is `HIGH` too: that system DLL does not belong there. The tool never changes those files. If the finding is a stealer indicator, reinstall Discord from discord.com, then change the password and revoke sessions.

It also looks for indicators from the wider family. Strong markers and C2 domains in temp and profile folders are `HIGH` and can be quarantined; copies in Desktop, Downloads and Public, generic markers and signed files are `MEDIUM` review notes only. Running `Berok.exe` or `Retev.exe` processes, scheduled tasks from user-writable folders or with a long encoded argument, Edge profile DLLs (`domain_actions.dll`, `well_known_domains.dll`), recent writes to browser saved-password files or the Discord token store, known C2 domains in the hosts file or DNS cache, and an infected Windows SDK `windows.h`, Visual Studio `PreBuildEvent` or `imgui_impl_win32.cpp` are reported for review and never quarantined automatically.

## 4. Quarantine

At the end it prints the list of files it can quarantine and asks:

```text
Move these to quarantine now? [Y/n]
```

Press Enter to accept, or type `n` to stop. If you accept, the files move to:

```text
%USERPROFILE%\MrBeastScam_Quarantine\<date-time>
```

After moving the files, the tool re-runs its removal checks and prints `Verifying the cleanup`: `clean` means nothing it can remove is left, while `STILL PRESENT` names an item that survived. In an elevated window it also adds local firewall rules for the five known C2 addresses and a marked `MrBeastScamRemover C2 block` section to the hosts file mapping the 27 known C2 domains to `0.0.0.0`; existing hosts lines are kept. Then the folder opens. Open `report.html` in a browser for the readable summary: what was found, what was moved, the verification result, and the backup name for each item. `README.txt` and `manifest.csv` are there too. The files keep a `.quarantine` extension, so Windows will not run them even if you double-click. Registry keys and scheduled tasks are exported next to them.

Nothing has been deleted yet.

## 5. Delete or keep

When you come back to the window, it asks:

```text
Delete this quarantine folder for good? [y/N]
```

The default is no. If you are sure this is the MrBeast scam, type `y`. If you are not sure, press Enter. The folder stays, and the next run offers to put the files back after checking each one against the SHA-256 in `manifest.csv`.

If you delete it, there is no undo.

## 6. Reboot

```powershell
Restart-Computer
```

Then run the tool again. The high findings must be zero. If a file could not be moved because it was in use, the verification result says `STILL PRESENT`: reboot and run the tool again, and it will move the file on the second pass.

## 7. Change your passwords

From a different device, in this order:

1. Email.
2. Discord: password, 2FA, Settings, Devices, Remove all.
3. Steam, banking, exchanges, VPN.
4. Crypto wallets. If an extension was open, the seed is compromised.

Removing the file does not close the session the attacker already has. Revoking the sessions does.

## If something looks wrong

- To undo a quarantine you kept, run the tool again and answer `y` to "Put those files back before scanning?" It checks each file against the manifest first and refuses anything that changed.
- The scan itself never changes anything. You can close the window before answering the first question.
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
