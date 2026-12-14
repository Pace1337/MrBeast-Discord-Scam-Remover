# MrBeast Discord Scam Removal: Five-Minute Guide

The short version: detect the MrBeast Discord giveaway malware, quarantine it, reboot, change passwords.

## 1. Get the tool

Download `MrBeast-Discord-Scam-Remover-2.0.0.zip` from the Releases page and extract it. You get four files; two of them are the tool.

## 2. Unblock it, if Windows asks

Windows marks files that came from the internet. If double-clicking gives you a SmartScreen warning:

- Click **More info**, then **Run anyway**.

Or clear the mark before running: right-click the zip, **Properties**, tick **Unblock**, **OK**, then extract.

## 3. Run it

Double-click **`MrBeast-Discord-Scam-Remover.cmd`**. Accept the administrator prompt.

The tool prints what it is checking. A line that ends with `clean` means nothing was found in that section. `1 finding` means something was found, and the details are printed underneath with the full path.

Read the findings. `HIGH` is this family. `MEDIUM` matches the profile but not a known sample: look at the path before agreeing. `LOW` and `INFO` are traces and context.

## 4. Answer the question

At the end it prints a numbered plan and asks:

```text
Do you want to start the removal procedure? [Y/n]
```

Press Enter to accept, or type `n` to stop. If you press Enter, files are moved to:

```text
%USERPROFILE%\MrBeastScam_Quarantine
```

They keep a `.quarantine` extension, so Windows will not run them even if you double-click. Registry keys and scheduled tasks are exported next to them, and a manifest records every original path.

Nothing is permanently deleted.

## 5. Reboot

```powershell
Restart-Computer
```

Then run the tool again. The high findings must be zero. If a file could not be moved because it was in use, the first run says `failed`: the second run after the reboot removes it.

## 6. Change your passwords

From a different device, in this order:

1. Email.
2. Discord: password, 2FA, Settings, Devices, Remove all.
3. Steam, banking, exchanges, VPN.
4. Crypto wallets. If an extension was open, the seed is compromised.

Removing the file does not close the session the attacker already has. Revoking the sessions does.

## If something looks wrong

Undo the whole run:

```text
MrBeast-Discord-Scam-Remover.cmd -Restore
```

Show the plan without touching anything:

```text
MrBeast-Discord-Scam-Remover.cmd -WhatIf
```

Save a report to attach to an issue:

```text
MrBeast-Discord-Scam-Remover.cmd -ReportPath report.json
```

Block the known command and control addresses (needs administrator):

```text
MrBeast-Discord-Scam-Remover.cmd -BlockC2
```

Remove those rules later:

```text
MrBeast-Discord-Scam-Remover.cmd -UnblockC2
```

## What not to do

- Do not run a second "cleaner" at the same time.
- Do not delete the quarantine folder before you have rebooted and checked the machine.
- Do not assume the machine is clean because the Run keys are empty. This family does not use them.
