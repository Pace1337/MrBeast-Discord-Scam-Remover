#Requires -Version 5.1

# Build the release zip. Run it from the repo root:
#   .\tools\Build-Release.ps1
#
# CI passes the version from the tag. Locally, the default is fine.
param(
    [string]$Version = '4.0.0'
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
Copy-Item -LiteralPath (Join-Path $root 'guides\MRBEAST-DISCORD-SCAM-REMOVAL.md') -Destination (Join-Path $stage 'MRBEAST-DISCORD-SCAM-REMOVAL.md')

$readme = @'
MrBeast Discord Scam Remover 4.0.0
by Pace1337


HOW TO USE IT

  1. Double-click MrBeast-Discord-Scam-Remover.cmd
     Windows asks for administrator rights. Allow it.

  2. Press "Check this PC"
     It takes 2 to 5 minutes and changes nothing.

  3. Look at the colour
     Yellow  it is still checking, or something deserves a look
     Red     it found the malware. Press "Fix".
     Green   it found nothing.

  4. Restart the PC and check again.

  5. Change your passwords from your phone. Email first, then Discord.
     The thief stays logged in until you log out every device.

If you have a crypto wallet on this PC, do not open it before the check is done.


GOOD TO KNOW

- What is certainly part of the infection is ticked for you. What could be
  yours is not. You decide before anything changes.

- Everything is backed up first in %USERPROFILE%\MrBeastScam_Quarantine
  "Put everything back" on the start screen undoes the cleanup.

- Three things have no backup, because there is nothing to save: a program
  that was stopped, the DNS cache and the state of Windows Defender. A scam
  command that was wiped from the clipboard is never put back.

- The cleanup also blocks five known addresses in Windows Firewall and 27 known
  domains in a marked section of the hosts file.

- The tool never goes online and never runs anything it finds.

- It knows this one scam and its relatives. It is not an antivirus.


IF WINDOWS SHOWS A BLUE WARNING

  More info, then Run anyway. Or right-click the zip, Properties, tick Unblock,
  and extract it again.


Works on Windows 10 and 11. Nothing to install.
The full guide is in MRBEAST-DISCORD-SCAM-REMOVAL.md, next to this file.
'@

Set-Content -LiteralPath (Join-Path $stage 'README.txt') -Value $readme -Encoding ASCII

if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path $stage -DestinationPath $zip -CompressionLevel Optimal

$size = [Math]::Round((Get-Item $zip).Length / 1KB, 1)
Write-Host "Built $zip ($size KB)"

Get-ChildItem -LiteralPath $stage | Select-Object Name, Length | Format-Table -AutoSize
