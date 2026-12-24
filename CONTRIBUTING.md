# Contributing

Thanks for taking the time to look at this. The project is maintained by [Pace1337](https://github.com/Pace1337).

## Good contributions

- **New persistence locations** used by this family, with evidence.
- **Additional hashes** for stage 1 or stage 2, with the size and where they were observed.
- **False positive reports.** These are as valuable as detections. A removal tool that flags a legitimate file is worse than no tool.
- **Bug reports** on the remediation path, especially anything that could touch a file it should not.
- **Documentation fixes**, including language and clarity.

## Before you open a pull request

1. Run the `.cmd` on a real Windows machine. The scan is read-only, so you can stop at the first question.
2. If you touch the quarantine path, test it on a virtual machine with a harmless fake file first. The Pester tests use a temporary folder and do not touch your profile.
3. Keep the script compatible with Windows PowerShell 5.1. No ternary operators, no null-coalescing, no `??`.
4. Do not remove the `MrBeastScamRemover-Engine-Marker` comment. The scanner skips any file that carries it, which is what prevents a copy of the tool from being reported as a loader.
5. Do not add user-facing switches. Double-click is the interface; the only choices are the `y/n` prompts.
6. Run the parser check:

```powershell
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile(".\src\MrBeast-Discord-Scam-Remover.ps1", [ref]$null, [ref]$errors) | Out-Null
if ($errors) { $errors; exit 1 }
```

7. Update `CHANGELOG.md` if the change is user-visible.
8. Run the tests before opening the pull request:

```powershell
Invoke-Pester -Path .\tests -Output Detailed
```

## Style

- Functions use `Verb-Noun` names and a short comment only where the behaviour is not obvious.
- Every removal must have a backup. If a new action cannot be backed up, it is reported, not removed. Stopping a process, clearing the DNS cache and turning Defender back on are the only exceptions, because there is nothing to save.
- Every new rule needs an entry in `$script:RemedyRules`, or a reason to be evidence only. Use `Fix` only for a confirmed match, and `Review` for anything that could belong to the user. A test fails if a rule has neither.
- New checks must not assume administrator rights. If elevation is required, report that and continue.
- No network access in the tool. The only network-adjacent action is the local firewall block for the known C2 addresses, and it happens only after the user says yes to the cleanup.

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
