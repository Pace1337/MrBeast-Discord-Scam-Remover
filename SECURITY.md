# Security policy

## Scope

This repository contains a defensive removal tool and a written analysis. It does not contain live malware samples and it never will. The project is maintained by [Pace1337](https://github.com/Pace1337).

Relevant reports:

- A detection bypass: a variant of this family that the tool does not catch.
- A false positive: a legitimate file or registry entry the tool flags as malicious.
- A destructive bug: a path where the quarantine step removes something it should not.
- A privilege or safety issue in the script itself.

Out of scope:

- Requests to add offensive capability.
- Requests to remove detection for a specific sample.
- "Is this file malware?" questions. Open a [discussion](https://github.com/Pace1337/MrBeast-Discord-Scam-Remover/discussions) instead.

## Reporting

Open a [private security advisory](https://github.com/Pace1337/MrBeast-Discord-Scam-Remover/security/advisories/new), or open an issue if the report does not contain sensitive data.

Include:

- Tool version and how you launched it (the `.cmd` or the `.ps1`).
- Windows version and PowerShell version.
- The output of the run, with paths.
- For a bypass: the SHA-256, the file size and the artefacts you observed.

Do not upload live samples to an issue. Share a hash, or a link to a public analysis report.

## Supported versions

Only the latest release is supported. Fixes are published as a new tagged release.
