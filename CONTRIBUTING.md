# Contributing

Thanks for taking the time to look at this.

## Good contributions

- **New persistence locations** used by this family, with evidence.
- **Additional hashes** for stage 1 or stage 2, with the size and where they were observed.
- **False positive reports.** These are as valuable as detections. A removal tool that flags a legitimate file is worse than no tool.
- **Bug reports** on the remediation path, especially anything that could touch a file it should not.
- **Documentation fixes**, including language and clarity.

## Before you open a pull request

1. Test the audit mode (`.\src\MrBeast-Discord-Scam-Remover.ps1`) on a real Windows machine.
2. If you touch the remediation path, test it with `-WhatIf` first, then on a virtual machine.
3. Keep the script compatible with Windows PowerShell 5.1. No ternary operators, no null-coalescing, no `??`.
4. Do not remove the `MrBeastScamRemover-Engine-Marker` comment. The scanner skips any file that carries it, which is what prevents a copy of the tool from being reported as a loader.
5. Run the parser check:

```powershell
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile(".\src\MrBeast-Discord-Scam-Remover.ps1", [ref]$null, [ref]$errors) | Out-Null
if ($errors) { $errors; exit 1 }
```

5. Update `CHANGELOG.md` if the change is user-visible.
6. Run the tests and the audit before opening the pull request:

```powershell
Invoke-Pester -Path .\tests -Output Detailed
.\src\MrBeast-Discord-Scam-Remover.ps1 -NoPause -NoElevate -WhatIf
```

## Style

- Functions use `Verb-Noun` names and a short comment only where the behaviour is not obvious.
- Every removal must have a backup. If a new action cannot be backed up, it is reported, not removed.
- New checks must not assume administrator rights. If elevation is required, report that and continue.
- No network access in the tool. The only exception is the local firewall rule creation behind `-BlockC2`.

## Reporting a sample

Do not attach live malware. Provide:

```text
SHA-256:
Size:
Observed path:
First seen:
Related network indicators:
```

That is enough to add a detection rule.
