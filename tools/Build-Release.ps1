#Requires -Version 5.1
<#
.SYNOPSIS
    Build the release archive for MrBeastScamRemover.

.DESCRIPTION
    Copies the launcher and the engine into a clean folder, adds a short readme
    and a copy of the quick start, then compresses the folder. The launcher
    looks for MrBeast-Discord-Scam-Remover.ps1 next to itself first, so the archive works when
    it is extracted anywhere.

.EXAMPLE
    .\tools\Build-Release.ps1 -Version 2.0.0
#>
param(
    [string]$Version = '2.0.0'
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
MrBeast Discord Scam Remover
============================

Double-click MrBeast-Discord-Scam-Remover.cmd.

Windows will ask for administrator rights. The tool scans the machine, shows
what it found and where, and then asks whether it should remove it.

Nothing is deleted. Files are moved to %USERPROFILE%\MrBeastScam_Quarantine
and a manifest is written next to them. To undo a run, use:

    MrBeast-Discord-Scam-Remover.cmd -Restore

Requirements: Windows 10 or 11, Windows PowerShell 5.1 (already installed).

If Windows shows a SmartScreen warning because the file came from the
internet: More info, then Run anyway. Or right-click the .zip, Properties,
Unblock before extracting.

This is a defensive tool. It never executes anything it finds.
'@

Set-Content -LiteralPath (Join-Path $stage 'README.txt') -Value $readme -Encoding ASCII

if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -CompressionLevel Optimal

$size = [Math]::Round((Get-Item $zip).Length / 1KB, 1)
Write-Host "Built $zip ($size KB)"

Get-ChildItem -LiteralPath $stage | Select-Object Name, Length | Format-Table -AutoSize
