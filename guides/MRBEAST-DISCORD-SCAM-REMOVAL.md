# MrBeast Discord Scam Removal: the guide in this zip

You can read this file without internet. The longer version, with all account steps, is on the [project page](https://pace1337.github.io/MrBeast-Discord-Scam-Remover/).

## Before you start

- Close Discord, your browser, your code editor and your crypto wallet.
- Have your phone ready. You will change passwords there, not on this PC.
- If the PC holds an Exodus or Atomic wallet, do not open it until the check is done.

## 1. Start the tool

Double-click **`MrBeast-Discord-Scam-Remover.cmd`** and allow administrator rights.

If Windows shows a blue warning, click **More info**, then **Run anyway**. You can avoid it: right-click `MrBeast-Discord-Scam-Remover-4.2.0.zip`, open **Properties**, tick **Unblock**, and extract it again.

## 2. Press “Check this PC”

It takes 2 to 5 minutes and changes nothing. You can close the window at any time.

The window says which account it checks: the one that is signed in. If other people use this PC, run the tool in their accounts too.

| Colour | Meaning |
|---|---|
| Yellow | It is still checking. At the end: no sign of the scam, but something deserves a look, or Windows Defender caught a password stealer here earlier |
| Red | It found the malware |
| Green | It found nothing |

## 3. Press “Fix”

| Group | What it is | Ticked? |
|---|---|---|
| **The infection** | Certainly part of the scam | Yes |
| **Could be yours** | Suspicious, but maybe a program you installed. Look at the path | No |
| **Old traces** | Harmless on their own, such as the command you pasted | Yes |

Click an item to see where it is, why it was found and what will happen. The window also says on which day the malware got in. Under “Could be yours” you may see what you downloaded just before: if you opened it, tick it.

If Discord, a browser, a wallet or an editor still holds a file open, the window asks before it closes that program.

Do not switch off the PC during the cleanup.

## 4. Look at the result

After the cleanup the tool runs its checks again. **All gone** means that nothing is left. **Done, with leftovers** names what is still there: restart the PC and check again.

The buttons below open the report and the backup:

```text
%USERPROFILE%\MrBeastScam_Quarantine\<date-time>
```

- `report.html` is the readable summary. It works offline.
- `account-recovery.html`, one folder up, lists the accounts that were in reach on this PC.
- Files ending in `.quarantine` cannot start. To look inside one, use **Open with**, **Notepad**. Never rename it back and run it.

Keep the backup for a week. When everything still works, press **Delete backup**.

## 5. Restart and check again

The second check is the one that counts, because it shows that nothing came back at logon. It must be green.

## 6. Change your passwords on the phone

1. **Email.** New password, sign out other devices, delete forwarding rules you did not create.
2. **Discord.** New password, sign out all devices, remove unknown authorized apps, new backup codes. Then empty Settings, Content & Social, Ignored accounts.
3. **Everything saved in the browser**: Steam, bank, exchanges, VPN. Close all sessions there too.
4. **Wallets.** A new password is not enough. Make a new wallet with a new recovery phrase on a clean device and move the funds. Get Exodus only from exodus.com and Atomic only from atomicwallet.io.

## If something goes wrong

| Problem | Solution |
|---|---|
| I removed something I need | Start the tool again and press **Put everything back** |
| Discord does not start | A file in it was infected. Install Discord again from discord.com |
| Browsers or the Windows key still do not work | Sign out of Windows and in again |
| Windows says that `vim64.dll` was not found | An antivirus took the malware and left its start entry. Check this PC and press **Fix** |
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
