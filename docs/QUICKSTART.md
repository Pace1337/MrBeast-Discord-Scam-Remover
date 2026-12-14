# Quick start

Five minutes, no installation.

## 1. Run the audit

Open a normal PowerShell window in the repository folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\src\ClickFixGuard.ps1
```

It prints findings and changes nothing. Exit code is not used; read the summary.

## 2. Read the findings

```text
[HIGH]   matches this family directly. Act on it.
[MEDIUM] matches the profile but not a known hash. Check it yourself.
[LOW]    context, usually leftovers.
[INFO]   posture and traces.
```

Every finding shows the exact path and the reason. If you do not recognise a path, look at it before continuing.

## 3. Apply the remediation

```powershell
.\src\ClickFixGuard.ps1 -Remediate
```

Files are moved to `%USERPROFILE%\ClickFixGuard_Quarantine`. A manifest with the original path and the hash is written next to them. Registry keys are exported before removal, tasks before unregistration.

## 4. Reboot and re-check

```powershell
Restart-Computer
```

After the reboot:

```powershell
.\src\ClickFixGuard.ps1
```

The summary should show no high or medium findings.

## 5. Rotate credentials

From a different device, in this order: email, Discord (password, 2FA, remove all devices), Steam and banking, crypto wallets, everything else.

Do not skip this step. Removing the file does not log the attacker out.

## Optional

Block the C2 addresses (needs an elevated window):

```powershell
.\src\ClickFixGuard.ps1 -BlockC2
```

Remove the block later:

```powershell
.\src\ClickFixGuard.ps1 -UnblockC2
```

Full recursive sweep, slow:

```powershell
.\src\ClickFixGuard.ps1 -Deep
```

Save a report for a support thread:

```powershell
.\src\ClickFixGuard.ps1 -Deep -ReportPath .\clickfix-report.json
```

## If something looks wrong

Open an issue with the output of the audit and the Windows version. Do not attach live malware.
