#Requires -Version 5.1

# Build the release zip. Run it from the repo root:
#   .\tools\Build-Release.ps1
#
# CI passes the version from the tag. Locally, the default is fine.
param(
    [string]$Version = '3.1.0'
)

$ErrorActionPreference = 'Stop'

$root  = Split-Path -Parent $PSScriptRoot
$dist  = Join-Path $root 'dist'
$stage = Join-Path $dist ('MrBeast-Discord-Scam-Remover-' + $Version)
$zip   = Join-Path $dist ('MrBeast-Discord-Scam-Remover-' + $Version + '.zip')

foreach ($file in @('MrBeast-Discord-Scam-Remover.cmd', 'src\MrBeast-Discord-Scam-Remover.ps1')) {
    $full = Join-Path $root $file
    if (-not (Test-Path -LiteralPath $full)) { throw "Missing file: $full" }
}

if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null

Copy-Item -LiteralPath (Join-Path $root 'MrBeast-Discord-Scam-Remover.cmd')      -Destination $stage
Copy-Item -LiteralPath (Join-Path $root 'src\MrBeast-Discord-Scam-Remover.ps1')  -Destination $stage
Copy-Item -LiteralPath (Join-Path $root 'docs\MRBEAST-DISCORD-SCAM-REMOVAL.md') -Destination (Join-Path $stage 'MRBEAST-DISCORD-SCAM-REMOVAL.md')

$readme = @'
MrBeast Discord Scam Remover 3.1.0
by Pace1337

Double-click MrBeast-Discord-Scam-Remover.cmd.

Windows will ask for administrator rights. The tool scans the machine and shows
what it found. Nothing changes until you answer its questions:

1. Confirmed infection. One yes stops the malware, moves its files to
   quarantine, removes its scheduled tasks, Run values, logon hooks and
   extensions, and repairs what it changed: the Discord loader, your scripts,
   project files, browser shortcuts, the hosts file and Windows settings.
2. Items that could be yours, such as an unsigned program or a service in a
   user folder. The tool asks about each one. The default is no.
3. Leftover traces: the pasted command in your history and bad domains in the
   DNS cache.

A question only appears when there is something to ask. Everything is backed up
first in:

    %USERPROFILE%\MrBeastScam_Quarantine

Then the tool re-runs its removal checks and opens that folder, so you can read
report.html in a browser, or the list in README.txt and manifest.csv. The last
question is whether to delete the folder for good. The default is no. If you
keep it, running the tool again will offer to put everything back. Restore
checks each backup against the manifest hash. A cleared clipboard copy stays in
the folder and is never put back. A stopped process, the DNS cache and Windows
Defender have nothing to put back.

What it covers: the MrBeast loader and AdobeARM implant, a modified Discord
client, ClickFix lures on the clipboard and in your history, fake AI coding
editor extensions, fake Java runtime DLLs, hijacked browser extensions,
policies and shortcuts, and the 2026 campaigns that use the same trick: the
fake PDF Viewer AI agent, TerminalFix, ClickFix DLL sideloading, the KongTuke
worm (SUOMIRAT), CrashFix (NexShield, ModeloRAT), and the fake game cheats and
GTA 6 installers that carry Mops Stealer or REVSTEALER. It also reads hidden
logon hooks such as logon scripts, AutoRun and local Group Policy scripts, and
repairs Windows Defender exclusions and other settings that malware weakens.

In an administrator window, the cleanup also blocks five known C2 addresses in
Windows Firewall and 27 known C2 domains in a marked section of the hosts file.

Prefetch, BAM and the PowerShell event log are evidence. They are reported and
left alone.

Removing the malware does not log the attacker out. Reboot, run the tool again,
then change your passwords from another device and revoke every session. If
SUOMIRAT was found, disconnect the PC from the network and run the tool on
every PC that shares folders with it.

There are no switches to remember.

Requirements: Windows 10 or 11, Windows PowerShell 5.1 (already installed).

If Windows shows a SmartScreen warning because the file came from the
internet: More info, then Run anyway. Or right-click the .zip, Properties,
Unblock before extracting.

This is a defensive tool. It never runs anything it finds.
'@

Set-Content -LiteralPath (Join-Path $stage 'README.txt') -Value $readme -Encoding ASCII

if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path $stage -DestinationPath $zip -CompressionLevel Optimal

$size = [Math]::Round((Get-Item $zip).Length / 1KB, 1)
Write-Host "Built $zip ($size KB)"

Get-ChildItem -LiteralPath $stage | Select-Object Name, Length | Format-Table -AutoSize
