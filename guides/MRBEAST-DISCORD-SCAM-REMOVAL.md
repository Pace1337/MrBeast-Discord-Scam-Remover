# MrBeast Discord Scam Removal: the guide in this zip

You can read this file without internet. The longer version, with all account steps, is on the [project page](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/).

## Before you start

- Close Discord, your browser, your code editor and your crypto wallet.
- Have your phone ready. You will change passwords there, not on this PC.
- If the PC holds an Exodus or Atomic wallet, do not open it until the scan is done.

## 1. Start the tool

Double-click **`MrBeast-Discord-Scam-Remover.cmd`** and allow administrator rights.

If Windows shows a blue warning, click **More info**, then **Run anyway**. You can avoid it: right-click `MrBeast-Discord-Scam-Remover-3.4.0.zip`, open **Properties**, tick **Unblock**, and extract it again.

A scan takes about two minutes. `clean` means that nothing was found in that area.

## 2. Read the list

| Word | Meaning |
|---|---|
| `HIGH` | Part of the infection, or left behind by it |
| `MEDIUM` | Suspicious, but it could be yours. Look at the path |
| `LOW`, `INFO` | Traces and background. Nothing is running |

Each finding shows the full path, the reason and what the tool will do.

## 3. Answer the questions

A question only appears when there is something to ask.

1. **Remove and repair these now?** Enter means yes. This covers all confirmed items at once: programs are stopped, files move to quarantine, start entries are removed, and changed files and settings are repaired.
2. **Go through the items one by one?** These could be yours. Enter means no for each of them.
3. **Clean the leftover traces?** The pasted command in your history and bad addresses in the DNS cache.
4. **May I close this program?** Only if Discord, a browser, a wallet or an editor still holds a file open.

Nothing was changed before your first yes. You can close the window at any time during the scan.

## 4. Check the result

Below `Verifying the cleanup` the tool says that nothing is left, or it names what is `STILL PRESENT`. In that case restart the PC and run it again.

Then this folder opens:

```text
%USERPROFILE%\MrBeastScam_Quarantine\<date-time>
```

- `report.html` is the readable summary. It works offline.
- `account-recovery.html`, one folder up, lists the accounts that were in reach on this PC.
- Files ending in `.quarantine` cannot start. To look inside one, use **Open with**, **Notepad**. Never rename it back and run it.

The last question is whether to delete the folder for good. Enter means no. If you are not sure, keep it for a week.

## 5. Restart and scan again

The second scan must show no high findings. This is the one that counts, because it shows that nothing came back at logon.

## 6. Change your passwords on the phone

1. **Email.** New password, sign out other devices, delete forwarding rules you did not create.
2. **Discord.** New password, sign out all devices, remove unknown authorized apps, new backup codes. Then empty Settings, Content & Social, Ignored accounts.
3. **Everything saved in the browser**: Steam, bank, exchanges, VPN. Close all sessions there too.
4. **Wallets.** A new password is not enough. Make a new wallet with a new recovery phrase on a clean device and move the funds. Get Exodus only from exodus.com and Atomic only from atomicwallet.io.

## If something goes wrong

| Problem | Solution |
|---|---|
| I removed something I need | Run the tool again and say yes to "Put everything back before scanning?" |
| Discord does not start | A file in it was infected. Install Discord again from discord.com |
| Browsers or the Windows key still do not work | Sign out of Windows and in again |
| Windows Defender does not turn on | Restart, then turn it on in Windows Security |
| A finding comes back after every restart | Something else on the PC restores it. Run a full antivirus scan, and think about resetting Windows |
| I want to undo the network block | Delete the firewall rules named `MrBeastScamRemover - C2 block` and the marked section in the hosts file |

Three things cannot be put back: a stopped program, the cleared DNS cache and a command that was wiped from the clipboard. A WMI entry is saved as text and has to be made again by hand.

## Please do not

- run a second cleaner at the same time
- paste another command that a website or a stranger gives you
- pay anyone who offers to recover your account or your coins

---

Maintained by [Pace1337](https://github.com/Pace1337). Not affiliated with MrBeast or Discord.
