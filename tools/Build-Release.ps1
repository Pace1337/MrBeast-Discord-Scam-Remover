#Requires -Version 5.1

# Build the release zip. Run it from the repo root:
#   .\tools\Build-Release.ps1
#
# CI passes the version from the tag. Locally, the default is fine.
param(
    [string]$Version = '2.11.0'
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
MrBeast Discord Scam Remover 2.11.0
by Pace1337

Double-click MrBeast-Discord-Scam-Remover.cmd.

Windows will ask for administrator rights. The tool scans the machine, shows
what it found, and moves the bad files into:

    %USERPROFILE%\MrBeastScam_Quarantine

It opens that folder so you can read report.html in a browser, or the list in
README.txt and manifest.csv. After moving files it re-runs its removal checks
and writes the result into report.html. Then it asks whether to delete the
folder for good. The default is no. If you keep it, running the tool again will
offer to put the files back. Restore checks each file against the manifest hash.
A cleared clipboard copy stays in the folder and is never put back.

It also reads the Discord client files, checks for ClickFix lures on the
clipboard and in PowerShell history, checks the PowerShell script-block log
for interactive ClickFix-style commands, checks fake AI coding editor
extensions, fake Java runtime DLLs in temp staging folders, browser extension
policies, installed browser extensions, running browsers and shortcuts for
hijacks, and the 2026 ClickFix AI agent campaign: fake PDF Viewer staging
folders, the kklpcoclpjjfiboodbmcpogicnanoopp browser extension, the
PDFViewerMaintenance task, run-ai.ps1 processes, OPENCODE_CONFIG overrides
and OpenCode config files that reference wln.ink. A clipboard lure is saved
in the quarantine folder and then cleared.

The report-only TerminalFix guard checks the December 2026 ClickFix variant
that targets Windows Terminal: hidden backup-vendor staging folders under
ProgramData, a hidden three-digit profile folder with bin.exe,
C:\Users\Public\python\client.py, matching Run values, scheduled tasks and
processes, and live ClickFix-style command lines. PowerShell history is also
checked for multi-line TerminalFix pastes. TerminalFix findings, script-block
traces, browser hijack guard findings and AI agent guard findings are
report-only: forced extension policies, unpacked or temporary add-ons,
family-matching extensions, extension load or remote-debugging launch flags,
the fake PDF Viewer extension, the PDFViewerMaintenance task, run-ai.ps1
processes, OpenCode config, TerminalFix staging folders, Run values, tasks
and processes are never removed, stopped, edited or reset. The TerminalFix
domains are not added to the hosts block or firewall. It also checks wider
family indicators, known scam processes, Edge profile DLLs, recent browser
or Discord credential writes, and infected Windows SDK or project source.
Editor extension, history, script-block, Edge profile, browser guard, AI
agent guard, TerminalFix guard, credential-store and source findings are for
review and are never quarantined automatically. An unsigned or known fake
jli.dll in a temp staging folder can be quarantined with your confirmation.

Version 2.10.0 adds a report-only ClickFix DLL sideload staging guard for
signed executables copied next to rogue DLLs in user-writable staging folders.
It checks known hosts in user-writable staging folders and known DLL hashes
(for example CertEnrollCtrl.exe with a fake CertEnroll.dll,
LockScreenContentServer.exe with dui70.dll, a renamed topoedit.exe as
OptMatrix.exe with tedutil.dll), signed-EXE plus unsigned-DLL pairs in random
staging folders, and matching Run values or scheduled tasks.
Electron/Chromium app bundles, folders with more than eight DLLs, Update.exe
and common bundled runtime DLLs are skipped by the pair heuristic. Sideload
findings are report-only: nothing is quarantined, stopped, deleted or edited,
and the staging names and hashes are not added to the hosts block or
firewall.

Version 2.11.0 adds two report-only checks. The first covers the KongTuke
campaigns: SUOMIRAT backdoor files in the Windows Themes folder, scripts
changed by its worm, the NexShield fake ad blocker and ModeloRAT. The second
reads hidden logon hooks: logon scripts, Command Processor AutoRun, screen
savers, local Group Policy scripts and batch files in Startup. Nothing they
find is moved, stopped or edited. If SUOMIRAT is found, disconnect the PC from
the network and scan every PC that shares folders with it.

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
