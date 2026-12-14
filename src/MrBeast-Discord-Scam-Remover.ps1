#Requires -Version 5.1
# MrBeastScamRemover-Engine-Marker: the scanner skips any file that carries this
# line, so a copy of the tool is never reported or quarantined.
<#
.SYNOPSIS
    MrBeast Discord Scam Remover - find and remove the MrBeast Discord
    giveaway malware and the fake AdobeARM implant, plus the persistence
    shapes used by its variants.

.DESCRIPTION
    Double-click MrBeast-Discord-Scam-Remover.cmd for the guided mode. The tool scans the
    machine, prints what it found and where, then asks whether it should run
    the removal procedure.

    The scan itself is read-only. Removal moves files into a quarantine folder,
    exports every registry key it touches, writes scheduled tasks to XML, and
    records the whole operation in a manifest that can be used to undo it.

.PARAMETER Interactive
    Force the guided interface. Used by MrBeast-Discord-Scam-Remover.cmd.

.PARAMETER Remediate
    Run the removal without asking. Skips the interactive prompt.

.PARAMETER Yes
    Answer yes to the confirmation prompts. Intended for scripted use together
    with -Remediate.

.PARAMETER WhatIf
    Print the removal plan and stop. Nothing is changed.

.PARAMETER Deep
    Add a recursive size and hash sweep over the user profile, ProgramData,
    Windows\Temp and the Public folder. Slow.

.PARAMETER ScanAllDrives
    Run the recursive sweep on every fixed drive.

.PARAMETER CleanTraces
    Delete Prefetch entries that belong to an identified payload. The entries
    are evidence only; deleting them does not affect the repair.

.PARAMETER Purge
    Delete the quarantine folder after a successful run. This removes the
    ability to restore what was quarantined.

.PARAMETER BlockC2
    Create outbound firewall rules for the known command and control
    addresses. Requires an elevated window.

.PARAMETER UnblockC2
    Remove the firewall rules created by -BlockC2.

.PARAMETER Restore
    Restore the files and registry keys listed in the newest manifest inside
    the quarantine folder. Nothing is scanned.

.PARAMETER QuarantineDir
    Folder for quarantined files, backups and manifests.
    Default: %USERPROFILE%\MrBeastScam_Quarantine

.PARAMETER ReportPath
    Write the findings to a JSON file at this path.

.PARAMETER NoElevate
    Do not offer to restart with administrator rights.

.PARAMETER NoPause
    Do not wait for a key press at the end.

.PARAMETER ExcludePath
    One or more paths to skip during scanning. Useful for analysis folders
    that contain extracted malware text.

.EXAMPLE
    .\MrBeast-Discord-Scam-Remover.cmd

    Double-click equivalent. Audit, show findings, ask, remove.

.EXAMPLE
    .\src\MrBeast-Discord-Scam-Remover.ps1 -Remediate -Yes -Deep -ReportPath .\report.json

    Unattended full run with a JSON report.

.EXAMPLE
    .\src\MrBeast-Discord-Scam-Remover.ps1 -Restore

    Undo the most recent removal run using its manifest.

.NOTES
    Version 2.0.0
    License: MIT
    Documentation: README.md and docs/ in this repository
#>

[CmdletBinding()]
param(
    [switch]$Interactive,
    [switch]$Remediate,
    [switch]$Yes,
    [switch]$WhatIf,
    [switch]$Deep,
    [switch]$ScanAllDrives,
    [switch]$CleanTraces,
    [switch]$Purge,
    [switch]$BlockC2,
    [switch]$UnblockC2,
    [switch]$Restore,
    [string]$QuarantineDir,
    [string]$ReportPath,
    [switch]$NoElevate,
    [switch]$NoPause,
    [string[]]$ExcludePath = @()
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$script:Version = '2.0.0'
$script:RunId   = Get-Date -Format 'yyyyMMdd-HHmmss'

if ($QuarantineDir) {
    $script:QuarantineDir = [IO.Path]::GetFullPath($QuarantineDir)
} else {
    $script:QuarantineDir = Join-Path $env:USERPROFILE 'MrBeastScam_Quarantine'
}

$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# The guided interface needs a real console. Piping the output, running under
# a CI agent or using -NoPause all disable the prompts.
$script:CanPrompt = ($Host.Name -eq 'ConsoleHost') -and [Environment]::UserInteractive -and (-not $NoPause)

$script:Findings   = New-Object System.Collections.Generic.List[object]
$script:CheckName  = ''
$script:CheckOpen  = $false
$script:CheckCount = 0
$script:CheckBuffer = New-Object System.Collections.Generic.List[object]
$script:SigCache   = @{}
$script:Actions    = New-Object System.Collections.Generic.List[object]
$script:Targets    = @{}

# Observed in the reference infection. Variants change names, sizes and
# addresses, so these are used as a fast path and never as the only rule.
$script:KnownHashes = @{
    'BF90FD5B423AF3520413B5D6683839D98445535D15045E9C8966C858B8060B12' = 'MrBeast scam loader (PowerShell)'
    '732CB4ED71E84810C4EFFC9AD84734B67AF0D590E217EDE06C710E7B79200F46' = 'stage 2 payload / AdobeARM.exe'
    '17EE0D0015B14D44F2220E7C47F1198DF199F4A40C3CB62B9CE4803221505AB7' = 'AdobeARM.vbs launcher'
    '98750C970207C7E1AB191DB617A13CEF6FE6685B94F241BDC20108F3B78280F6' = 'startup shortcut'
}

$script:KnownSizes = @(5938176, 581335)
$script:KnownC2    = @('85.234.100.31', '68.164.4.84', '81.127.234.248')

$script:QuietPaths = @()
foreach ($p in $ExcludePath) {
    if ($p) { $script:QuietPaths += [IO.Path]::GetFullPath($p).TrimEnd('\') }
}
if ($PSCommandPath) {
    $script:QuietPaths += (Split-Path -Parent $PSCommandPath).TrimEnd('\')
}
$script:QuietPaths += $script:QuarantineDir.TrimEnd('\')

#region console output

function Write-Banner {
    $width = 68
    $border = '  +' + ('-' * $width) + '+'

    Write-Host ''
    Write-Host $border -ForegroundColor DarkCyan
    Write-Host ('  |' + (('  MrBeast Discord Scam Remover ' + $script:Version).PadRight($width)) + '|') -ForegroundColor DarkCyan
    Write-Host ('  |' + ('  MrBeast scam malware and AdobeARM implant: find and remove'.PadRight($width)) + '|') -ForegroundColor DarkCyan
    Write-Host $border -ForegroundColor DarkCyan
    Write-Host ''

    $os = 'Windows'
    try { $os = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).Caption } catch { }
    $role = 'standard user'
    if ($script:IsAdmin) { $role = 'administrator' }

    Write-Host ('  {0}  |  {1}  |  {2}  |  {3}' -f $os.Trim(), $env:COMPUTERNAME, $env:USERNAME, $role) -ForegroundColor DarkGray
    Write-Host ('  {0}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')) -ForegroundColor DarkGray
    Write-Host ''
}

function Write-Section {
    param([string]$Text)
    Write-Host ''
    Write-Host ('  {0}' -f $Text) -ForegroundColor White
    Write-Host ('  {0}' -f ('-' * [Math]::Min(68, $Text.Length + 2))) -ForegroundColor DarkGray
}

function Start-Check {
    param([string]$Name)

    $script:CheckName = $Name
    $script:CheckCount = 0
    $script:CheckBuffer.Clear()
    $script:CheckOpen = $true

    $pad = 54 - $Name.Length
    if ($pad -lt 3) { $pad = 3 }

    Write-Host ('  {0} ' -f $Name) -NoNewline -ForegroundColor Gray
    Write-Host ('.' * $pad) -NoNewline -ForegroundColor DarkGray
    Write-Host ' ' -NoNewline
}

function Stop-Check {
    if (-not $script:CheckOpen) { return }

    if ($script:CheckCount -eq 0) {
        Write-Host 'clean' -ForegroundColor DarkGreen
    } else {
        $label = 'finding'
        if ($script:CheckCount -ne 1) { $label = 'findings' }
        Write-Host ('{0} {1}' -f $script:CheckCount, $label) -ForegroundColor Yellow
    }

    foreach ($finding in $script:CheckBuffer) {
        Write-FindingBlock $finding
    }

    $script:CheckOpen = $false
}

function Format-ShortPath {
    param([string]$Path)
    if (-not $Path) { return '' }

    $result = $Path
    $pairs = @(
        @($env:TEMP, '%TEMP%'),
        @($env:APPDATA, '%APPDATA%'),
        @($env:LOCALAPPDATA, '%LOCALAPPDATA%'),
        @($env:USERPROFILE, '%USERPROFILE%'),
        @($env:ProgramData, '%ProgramData%'),
        @($env:SystemRoot, '%SystemRoot%')
    )

    foreach ($pair in $pairs) {
        if ($pair[0] -and $result.StartsWith($pair[0], [StringComparison]::OrdinalIgnoreCase)) {
            $result = $pair[1] + $result.Substring($pair[0].Length)
            break
        }
    }
    return $result
}

function Format-Size {
    param([long]$Bytes)
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N0} KB' -f ($Bytes / 1KB)) }
    return ('{0} bytes' -f $Bytes)
}

function Write-FindingBlock {
    param($Finding)

    $color = switch ($Finding.Severity) {
        'High'   { 'Red' }
        'Medium' { 'Yellow' }
        'Low'    { 'DarkYellow' }
        default  { 'Gray' }
    }

    $tag = $Finding.Severity.ToUpper()
    Write-Host ''
    Write-Host ('       [{0}] {1}' -f $tag, $Finding.Title) -ForegroundColor $color
    if ($Finding.Target) {
        Write-Host ('              {0}' -f (Format-ShortPath $Finding.Target)) -ForegroundColor Gray
    }
    if ($Finding.Detail) {
        Write-Host ('              {0}' -f $Finding.Detail) -ForegroundColor DarkGray
    }
    if ($Finding.Evidence) {
        Write-Host ('              evidence: {0}' -f $Finding.Evidence) -ForegroundColor DarkGray
    }
    if ($Finding.Removable) {
        Write-Host ('              action: {0}' -f $Finding.ActionLabel) -ForegroundColor DarkCyan
    } else {
        Write-Host '              action: manual review, not removed automatically' -ForegroundColor DarkGray
    }
}

function Write-InfoLine {
    param([string]$Text, [string]$Color = 'DarkGray')
    Write-Host ('  {0}' -f $Text) -ForegroundColor $Color
}

function Get-Answer {
    param([string]$Question, [string]$Default = 'Y')

    if (-not $script:CanPrompt) { return $Default }

    $suffix = '[Y/n]'
    if ($Default -eq 'N') { $suffix = '[y/N]' }

    Write-Host ''
    Write-Host ('  {0} {1} ' -f $Question, $suffix) -NoNewline -ForegroundColor White
    $answer = Read-Host

    if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
    $answer = $answer.Trim().ToLowerInvariant()
    if ($answer -eq 'y' -or $answer -eq 'yes' -or $answer -eq 's' -or $answer -eq 'si') { return 'Y' }
    return 'N'
}

#endregion

#region helpers

function Add-Finding {
    param(
        [Parameter(Mandatory = $true)][string]$Rule,
        [Parameter(Mandatory = $true)][ValidateSet('High', 'Medium', 'Low', 'Info')][string]$Severity,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Title,
        [string]$Target = '',
        [string]$Detail = '',
        [string]$Evidence = '',
        [string]$Sha256 = '',
        [switch]$Removable,
        [string]$Action = 'None',
        [string]$ActionLabel = '',
        [hashtable]$Data = @{}
    )

    $finding = [pscustomobject]@{
        Rule        = $Rule
        Severity    = $Severity
        Category    = $Category
        Title       = $Title
        Target      = $Target
        Detail      = $Detail
        Evidence    = $Evidence
        Sha256      = $Sha256
        Removable   = [bool]$Removable
        Action      = $Action
        ActionLabel = $ActionLabel
        Data        = $Data
    }

    # Two checks can reach the same file (the fake Adobe folder is one
    # example). Report it once and remove it once.
    if ($Target) {
        $key = $Target.ToLowerInvariant()
        if ($script:Targets.ContainsKey($key)) { return }
        $script:Targets[$key] = $true
    }

    $script:Findings.Add($finding) | Out-Null

    if ($script:CheckOpen) {
        $script:CheckCount++
        $script:CheckBuffer.Add($finding) | Out-Null
    } else {
        Write-FindingBlock $finding
    }
}

function Test-QuietPath {
    param([string]$Path)
    $full = $Path.TrimEnd('\')
    foreach ($quiet in $script:QuietPaths) {
        if ($quiet -and $full.StartsWith($quiet, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Get-FileSha256 {
    param([string]$Path)
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { return '' }
}

function Test-IsSigned {
    param([string]$Path)

    if (-not $Path) { return $false }
    if ($script:SigCache.ContainsKey($Path)) { return $script:SigCache[$Path] }

    $valid = $false
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $valid = ($signature.Status -eq 'Valid')
    } catch {
        $valid = $false
    }

    $script:SigCache[$Path] = $valid
    return $valid
}

function Get-TextHead {
    param([string]$Path, [int]$Bytes = 131072)

    try {
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $size = [int][Math]::Min($Bytes, $stream.Length)
            if ($size -le 0) { return '' }
            $buffer = New-Object byte[] $size
            $read = $stream.Read($buffer, 0, $size)
            if ($read -lt 2) { return [Text.Encoding]::ASCII.GetString($buffer, 0, $read) }
            if ($buffer[0] -eq 0xFF -and $buffer[1] -eq 0xFE) { return [Text.Encoding]::Unicode.GetString($buffer, 2, $read - 2) }
            if ($buffer[0] -eq 0xFE -and $buffer[1] -eq 0xFF) { return [Text.Encoding]::BigEndianUnicode.GetString($buffer, 2, $read - 2) }
            return [Text.Encoding]::ASCII.GetString($buffer, 0, $read)
        } finally {
            $stream.Dispose()
        }
    } catch {
        return ''
    }
}

function Get-ObfuscationRatio {
    param([string]$Text)

    if (-not $Text -or $Text.Length -lt 20000) { return 0 }

    $sample = $Text.Substring(0, [Math]::Min(65536, $Text.Length))
    $letters = 0
    $spaces  = 0

    foreach ($character in $sample.ToCharArray()) {
        if ([char]::IsLetter($character)) { $letters++ }
        elseif ($character -eq ' ') { $spaces++ }
    }

    return [Math]::Round(($letters + $spaces) / $sample.Length, 3)
}

function Get-LoaderScore {
    param([string]$Text, [string]$Name, [long]$Size)

    $score   = 0
    $strong  = $false
    $reasons = New-Object System.Collections.Generic.List[string]

    if (-not $Text) { $Text = '' }

    if ($Name -match '^[A-Z]\d{3}\.ps1$') {
        $score += 3
        $strong = $true
        $reasons.Add('loader filename pattern')
    }

    if ($Size -gt 300KB) { $score += 1 }

    if ($Text -match '(?i)ScriptBlock\s*::\s*Create') {
        $score += 3
        $strong = $true
        $reasons.Add('script block built at runtime')
    }

    if (($Text -match '(?i)VirtualAlloc') -and ($Text -match '(?i)CreateThread')) {
        $score += 3
        $strong = $true
        $reasons.Add('allocates and runs shellcode')
    }

    if ($Text -match '(?i)(DownloadData|DownloadString|DownloadFile|Invoke-WebRequest)') {
        $score += 2
        $reasons.Add('downloads a remote payload')
    }

    if (($Text -match '(?i)(AesManaged|Aes\.Create|RijndaelManaged)') -and ($Text -match '(?i)FromBase64String')) {
        $score += 2
        $reasons.Add('AES + base64 decryption')
    }

    if ($Text -match '(?i)(CloudTrust|Verifying you are human|verify you are human)') {
        $score += 4
        $strong = $true
        $reasons.Add('fake verification page strings')
    }

    if (($Text -match '(?i)(-ep\s+bypass|ExecutionPolicy\s+Bypass)') -and ($Text -match '(?i)(-w\s+h\b|WindowStyle\s+Hidden)')) {
        $score += 3
        $reasons.Add('hidden PowerShell with policy bypass')
    }

    if (($Text -match '(?i)GetConsoleWindow') -and ($Text -match '(?i)ShowWindow')) {
        $score += 2
        $reasons.Add('hides its console window')
    }

    if ($Text -match '(?i)TR1991') {
        $score += 3
        $strong = $true
        $reasons.Add('loader class name TR1991')
    }

    $ratio = Get-ObfuscationRatio $Text
    if ($ratio -ge 0.90 -and $Size -ge 200KB) {
        $score += 3
        $strong = $true
        $reasons.Add(('word-list obfuscation, {0:P0} letters' -f $ratio))
    }

    return [pscustomobject]@{
        Score   = $score
        Strong  = $strong
        Reasons = $reasons
    }
}

function Get-CommandRisk {
    param([string]$CommandLine)

    $score   = 0
    $reasons = New-Object System.Collections.Generic.List[string]

    if (-not $CommandLine) {
        return [pscustomobject]@{ Score = 0; Reasons = $reasons }
    }

    $c = $CommandLine.ToLowerInvariant()

    $isPowerShell = $c -match '(^|\\)(powershell|pwsh)(\.exe)?\b'
    $isScriptHost = $c -match '(^|\\)(wscript|cscript)(\.exe)?\b'
    $isMshta      = $c -match '(^|\\)mshta(\.exe)?\b'
    $isRundll     = $c -match '(^|\\)rundll32(\.exe)?\b'

    if ($isPowerShell) {
        if ($c -match '-enc(odedcommand)?\b') { $score += 3; $reasons.Add('encoded PowerShell') }
        if ($c -match '-w(indowstyle)?\s+h(idden)?\b') { $score += 3; $reasons.Add('hidden window') }
        if ($c -match '\.ps1\b') { $score += 1; $reasons.Add('runs a script file') }
        if ($c -match '(-nop|-noprofile)\b') { $score += 1 }
        if ($c -match '(-ep|-executionpolicy)\s+bypass') { $score += 2; $reasons.Add('policy bypass') }
    }

    if ($isScriptHost) {
        $score += 2
        if ($c -match '\.(vbs|js|jse|wsf)\b') { $score += 2; $reasons.Add('script host runs a script') }
    }

    if ($isMshta) {
        $score += 2
        if ($c -match 'https?:|javascript:') { $score += 3; $reasons.Add('mshta loads remote content') }
    }

    if ($isRundll -and $c -match 'javascript:') { $score += 4; $reasons.Add('rundll32 javascript') }

    if ($c -match '(^|\\)regsvr32\b' -and $c -match '(/i:http|scrobj\.dll)') { $score += 4; $reasons.Add('regsvr32 remote scriptlet') }

    if ($c -match '(^|\\)cmd(\.exe)?\b' -and $c -match 'curl|bitsadmin|certutil') { $score += 2; $reasons.Add('command shell downloads content') }

    if ($c -match '\\appdata\\') { $score += 2 }
    if ($c -match '\\windows\\temp\\|\\temp\\') { $score += 1 }
    if ($c -match '\\programdata\\') { $score += 1 }
    if ($c -match '\\users\\public\\') { $score += 2; $reasons.Add('runs from a world-writable folder') }

    if ($c -match 'adobearm') { $score += 4; $reasons.Add('references AdobeARM') }

    return [pscustomobject]@{ Score = $score; Reasons = $reasons }
}

function Get-RegPath {
    param([string]$PSPath)
    return ($PSPath -replace '^HKCU:', 'HKEY_CURRENT_USER' -replace '^HKLM:', 'HKEY_LOCAL_MACHINE' -replace '^HKCR:', 'HKEY_CLASSES_ROOT')
}

#endregion

#region filesystem checks

function Test-LoaderFiles {
    Start-Check 'Loader scripts in user-writable folders'

    $roots = @(
        @{ Path = $env:TEMP;                          Depth = 1; Mode = 'temp' },
        @{ Path = (Join-Path $env:SystemRoot 'Temp');  Depth = 1; Mode = 'temp' },
        @{ Path = $env:APPDATA;                        Depth = 3; Mode = 'appdata' },
        @{ Path = $env:PUBLIC;                         Depth = 2; Mode = 'docs' },
        @{ Path = (Join-Path $env:USERPROFILE 'Downloads'); Depth = 2; Mode = 'docs' },
        @{ Path = (Join-Path $env:USERPROFILE 'Desktop');   Depth = 2; Mode = 'docs' }
    )

    $seen = @{}
    $extensions = @('.ps1', '.hta', '.js', '.vbs', '.wsf')

    foreach ($root in $roots) {
        if (-not $root.Path -or -not (Test-Path -LiteralPath $root.Path)) { continue }
        if (Test-QuietPath $root.Path) { continue }

        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $root.Path -File -Force -Recurse -Depth $root.Depth -ErrorAction SilentlyContinue |
                Where-Object { $extensions -contains $_.Extension.ToLowerInvariant() -and $_.Length -lt 20MB })
        } catch {
            continue
        }

        foreach ($file in $files) {
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            $text  = Get-TextHead -Path $file.FullName
            if ($text -match 'MrBeastScamRemover-Engine-Marker') { continue }

            $score = Get-LoaderScore -Text $text -Name $file.Name -Size $file.Length
            $hash  = ''

            $isHigh   = $false
            $isMedium = $false

            switch ($root.Mode) {
                'temp' {
                    if ($score.Strong -and $score.Score -ge 6) { $isHigh = $true }
                    elseif ($score.Score -ge 5) { $isMedium = $true }
                }
                'appdata' {
                    if ($score.Strong -and $score.Score -ge 9) { $isHigh = $true }
                    elseif ($score.Score -ge 7) { $isMedium = $true }
                }
                default {
                    # Desktop, Downloads and Public are where people keep
                    # analysis copies and their own tooling. Only a known
                    # sample is removed from here.
                    $hash = Get-FileSha256 $file.FullName
                    if ($script:KnownHashes.ContainsKey($hash)) { $isHigh = $true }
                    elseif ($score.Score -ge 9) { $isMedium = $true }
                }
            }

            if (-not $isHigh -and -not $isMedium) { continue }

            if (-not $hash) { $hash = Get-FileSha256 $file.FullName }

            $why   = ($score.Reasons | Select-Object -First 3) -join '; '
            $known = $script:KnownHashes.ContainsKey($hash)
            if ($known) { $why = 'known sample: ' + $script:KnownHashes[$hash] }

            $detail = ('{0}, {1}' -f (Format-Size $file.Length), $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
            if ($why) { $detail += ' - ' + $why }

            if ($isHigh) {
                Add-Finding -Rule 'LOADER-SCRIPT' -Severity High -Category File `
                    -Title 'MrBeast scam loader script' -Target $file.FullName -Detail $detail -Sha256 $hash `
                    -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
            } else {
                Add-Finding -Rule 'SCRIPT-PROFILE' -Severity Medium -Category File `
                    -Title 'Script matches the loader profile' -Target $file.FullName -Detail $detail -Sha256 $hash
            }
        }
    }

    Stop-Check
}

function Test-LauncherFiles {
    Start-Check 'Launch command and VBS launchers'

    $curandle = Join-Path $env:TEMP 'curandle.txt'
    if ((Test-Path -LiteralPath $curandle) -and -not (Test-QuietPath $curandle)) {
        $text = Get-TextHead -Path $curandle -Bytes 8192
        if ($text -match '(?i)(-ep\s+bypass|-executionpolicy\s+bypass|-enc(odedcommand)?\b|\.ps1\b)') {
            $clean = ($text -replace '\s+', ' ').Trim()
            if ($clean.Length -gt 160) { $clean = $clean.Substring(0, 160) + '...' }
            Add-Finding -Rule 'LAUNCH-COMMAND' -Severity High -Category File `
                -Title 'Command file written by the scam kit' -Target $curandle `
                -Detail $clean -Sha256 (Get-FileSha256 $curandle) `
                -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
        }
    }

    $roots = @($env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData)
    $seen = @{}

    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }

        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $root -File -Force -Recurse -Depth 3 -Filter '*.vbs' -ErrorAction SilentlyContinue |
                Where-Object { $_.Length -lt 2MB })
        } catch {
            continue
        }

        foreach ($file in $files) {
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            # Per-user application installers keep their own helper scripts
            # here. This tool only looks at the roaming profile and ProgramData.
            if ($file.FullName -match '(?i)\\appdata\\(roaming|local)\\programs\\') { continue }

            $text = Get-TextHead -Path $file.FullName -Bytes 65536
            if (-not $text) { continue }

            $hasShell = $text -match '(?i)WScript\.\s*Shell|Wscript\."\s*\+|CreateObject\s*\(\s*"WScript\.Shell"'
            $hasExec  = $text -match '(?i)\.\s*(Exec|Run|ShellExecute)\s*[\(\s]'
            if (-not ($hasShell -and $hasExec)) { continue }

            $looksRemote = $text -match '(?i)\b\d{1,3}(\.\d{1,3}){3}\b|https?://'
            $splitTrick  = $text -match '(?i)wscript\.\s*"\s*\+'
            $isAdobePath = $file.FullName -match '(?i)\\adobe\\arm\\'

            $exePath = ''
            if ($text -match '(?i)([a-z]:\\[^"'']+?\.exe)') { $exePath = $matches[1] }

            $sameDirExe = $false
            $unsignedExe = $false
            if ($exePath) {
                $exeDir = Split-Path -Parent $exePath
                if ($exeDir -and $exeDir -ieq $file.DirectoryName) { $sameDirExe = $true }
                if ((Test-Path -LiteralPath $exePath -ErrorAction SilentlyContinue) -and -not (Test-IsSigned $exePath)) {
                    $unsignedExe = $true
                }
            }

            # A launcher directly under AppData\Roaming or AppData\Local that
            # starts an executable from its own folder is the implant shape.
            $isRootLevel = $false
            if ($file.DirectoryName -match '(?i)^[a-z]:\\users\\[^\\]+\\appdata\\(roaming|local)\\[^\\]+$') {
                $isRootLevel = $true
            }

            $high = $looksRemote -or $isAdobePath -or ($sameDirExe -and $isRootLevel)
            $medium = (-not $high) -and ($splitTrick -or ($sameDirExe -and $unsignedExe))
            if (-not $high -and -not $medium) { continue }

            $detail = 'launches an executable from its own folder'
            if ($looksRemote) { $detail = 'launches an executable with network arguments' }
            if ($splitTrick) { $detail += ', builds the shell name at runtime' }

            $findingArgs = @{
                Rule     = 'VBS-LAUNCHER'
                Category = 'File'
                Title    = 'VBS launcher used for persistence'
                Target   = $file.FullName
                Detail   = $detail
                Sha256   = (Get-FileSha256 $file.FullName)
            }

            if ($high) {
                Add-Finding @findingArgs -Severity High -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
            } else {
                Add-Finding @findingArgs -Severity Medium
            }
        }
    }

    Stop-Check
}

function Test-PayloadFiles {
    Start-Check 'Payload executables'

    $roots = @(
        @{ Path = $env:TEMP;      Depth = 1 },
        @{ Path = (Join-Path $env:SystemRoot 'Temp'); Depth = 1 },
        @{ Path = $env:APPDATA;   Depth = 3 },
        @{ Path = $env:LOCALAPPDATA; Depth = 3 },
        @{ Path = $env:ProgramData;  Depth = 2 },
        @{ Path = (Join-Path $env:USERPROFILE 'Downloads'); Depth = 2 },
        @{ Path = (Join-Path $env:USERPROFILE 'Desktop');   Depth = 2 }
    )

    $seen = @{}

    foreach ($root in $roots) {
        if (-not $root.Path -or -not (Test-Path -LiteralPath $root.Path)) { continue }

        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $root.Path -File -Force -Recurse -Depth $root.Depth -Filter '*.exe' -ErrorAction SilentlyContinue |
                Where-Object { $_.Length -gt 1MB })
        } catch {
            continue
        }

        foreach ($file in $files) {
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            $reason = ''
            $high   = $false
            $hash   = ''

            # Version resources are cheap to read. Hashing every large
            # executable under AppData is not, so it only runs on a candidate.
            $version = $null
            try { $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($file.FullName) } catch { }

            if ($version) {
                $company  = [string]$version.CompanyName
                $original = [string]$version.OriginalFilename
                if ($company -match '(?i)Google LLC' -and $original -match '(?i)cleanmgr') {
                    $reason = 'forged version info (Google LLC / cleanmgr.exe)'
                    $high = $true
                }
            }

            if (-not $high -and $file.Name -ieq 'AdobeARM.exe') {
                $reason = 'AdobeARM outside Program Files'
                $high = $true
            }

            if (-not $high -and ($script:KnownSizes -contains [long]$file.Length)) {
                $reason = 'exact payload size'
                $high = $true
            }

            if ($high) {
                $hash = Get-FileSha256 $file.FullName
                if ($script:KnownHashes.ContainsKey($hash)) {
                    $reason = 'known sample: ' + $script:KnownHashes[$hash]
                }

                $detail = ('{0}, {1}' -f (Format-Size $file.Length), $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
                if ($reason) { $detail += ' - ' + $reason }

                Add-Finding -Rule 'PAYLOAD-EXE' -Severity High -Category File `
                    -Title 'Stage 2 payload' -Target $file.FullName -Detail $detail -Sha256 $hash `
                    -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
                continue
            }

            # Unsigned and recently written in Temp is worth a look, but not
            # worth deleting without the user reading it first.
            if ($file.FullName.StartsWith($env:TEMP, [StringComparison]::OrdinalIgnoreCase)) {
                $age = (Get-Date) - $file.LastWriteTime
                if ($age.TotalDays -le 30 -and -not (Test-IsSigned $file.FullName)) {
                    $hash = Get-FileSha256 $file.FullName
                    Add-Finding -Rule 'TEMP-UNSIGNED-EXE' -Severity Medium -Category File `
                        -Title 'Unsigned executable in the temporary folder' -Target $file.FullName `
                        -Detail ('{0}, created {1}' -f (Format-Size $file.Length), $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) `
                        -Sha256 $hash
                }
            }
        }
    }

    # A legitimate Adobe ARM lives under Program Files. Anything called
    # AdobeARM in a roaming profile is the implant or a copy of it.
    $armDirs = @((Join-Path $env:APPDATA 'Adobe\ARM'), (Join-Path $env:LOCALAPPDATA 'Adobe\ARM'))
    foreach ($dir in $armDirs) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }

        $items = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue)
        if ($items.Count -eq 0) { continue }

        foreach ($item in $items) {
            if (Test-QuietPath $item.FullName) { continue }
            if ($seen.ContainsKey($item.FullName)) { continue }
            $seen[$item.FullName] = $true

            Add-Finding -Rule 'ADOBEARM-DIR' -Severity High -Category File `
                -Title 'File in the fake Adobe ARM folder' -Target $item.FullName `
                -Detail ('{0}, legitimate Adobe ARM is installed under Program Files' -f (Format-Size $item.Length)) `
                -Sha256 (Get-FileSha256 $item.FullName) `
                -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
        }
    }

    Stop-Check
}

#endregion

#region persistence checks

function Test-StartupFolders {
    Start-Check 'Startup folders'

    $folders = @(
        [Environment]::GetFolderPath('Startup'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
    )

    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }

    $seen = @{}

    foreach ($folder in $folders) {
        if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { continue }

        foreach ($file in @(Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue)) {
            if ($file.Name -ieq 'desktop.ini') { continue }
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            $extension = $file.Extension.ToLowerInvariant()

            if ($extension -eq '.lnk' -and $shell) {
                $target = ''
                $arguments = ''

                try {
                    $shortcut  = $shell.CreateShortcut($file.FullName)
                    $target    = [string]$shortcut.TargetPath
                    $arguments = [string]$shortcut.Arguments
                } catch {
                    continue
                }

                $command    = ('{0} {1}' -f $target, $arguments).Trim()
                $isHost     = $target -match '(?i)\\(wscript|cscript|mshta|powershell|pwsh|cmd)\.exe$'
                $hasRemote  = $arguments -match '(?i)https?://'
                $hasEncoded = $arguments -match '(?i)-enc(odedcommand)?\b'
                $isAdobe    = $command -match '(?i)AdobeARM'
                $risk       = Get-CommandRisk $command

                if ($isHost -or $hasRemote -or $hasEncoded -or $isAdobe -or $risk.Score -ge 5) {
                    $causes = New-Object System.Collections.Generic.List[string]
                    if ($isAdobe) { $causes.Add('references AdobeARM') }
                    if ($hasRemote) { $causes.Add('arguments contain a URL') }
                    if ($hasEncoded) { $causes.Add('encoded PowerShell') }
                    if ($isHost) { $causes.Add('targets a script host') }
                    foreach ($reason in $risk.Reasons) { $causes.Add($reason) }

                    $why = (($causes | Select-Object -Unique) | Select-Object -First 3) -join '; '
                    if (-not $why) { $why = 'command profile' }

                    Add-Finding -Rule 'STARTUP-SHORTCUT' -Severity High -Category File `
                        -Title 'Startup shortcut' -Target $file.FullName `
                        -Detail ('{0} -> {1}' -f $why, (Format-ShortPath $command)) `
                        -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
                    continue
                }

                # Signed applications installed per user are normal here.
                if ($target -and $target -match '(?i)\\appdata\\|\\programdata\\|\\users\\public\\') {
                    if ((Test-Path -LiteralPath $target) -and -not (Test-IsSigned $target)) {
                        Add-Finding -Rule 'STARTUP-UNSIGNED' -Severity Medium -Category File `
                            -Title 'Startup shortcut to an unsigned program' -Target $file.FullName `
                            -Detail ('{0} -> {1}' -f 'unsigned target', (Format-ShortPath $target))
                    }
                }
                continue
            }

            if (@('.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta') -contains $extension) {
                $text = Get-TextHead -Path $file.FullName -Bytes 65536
                $risk = Get-CommandRisk $text

                if ($risk.Score -ge 4 -or $text -match '(?i)https?://|WScript\.Shell') {
                    Add-Finding -Rule 'STARTUP-SCRIPT' -Severity High -Category File `
                        -Title 'Script in a Startup folder' -Target $file.FullName `
                        -Detail 'runs on every logon' -Sha256 (Get-FileSha256 $file.FullName) `
                        -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
                } else {
                    Add-Finding -Rule 'STARTUP-SCRIPT-REVIEW' -Severity Medium -Category File `
                        -Title 'Script in a Startup folder' -Target $file.FullName `
                        -Detail 'uncommon, review the content'
                }
                continue
            }

            if ($extension -eq '.exe' -and -not (Test-IsSigned $file.FullName)) {
                Add-Finding -Rule 'STARTUP-EXE' -Severity Medium -Category File `
                    -Title 'Unsigned executable in a Startup folder' -Target $file.FullName `
                    -Detail 'runs on every logon'
            }
        }
    }

    if ($shell) {
        try { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) } catch { }
    }

    Stop-Check
}

function Test-RunKeys {
    Start-Check 'Run and RunOnce keys'

    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )

    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }

        $item = $null
        try { $item = Get-Item -LiteralPath $key -ErrorAction Stop } catch { continue }

        foreach ($name in $item.GetValueNames()) {
            $value = [string]$item.GetValue($name)
            if (-not $value) { continue }

            $risk = Get-CommandRisk $value
            if ($risk.Score -lt 3) { continue }

            $why = ($risk.Reasons | Select-Object -First 3) -join '; '
            if (-not $why) { $why = 'command profile' }

            $data = @{ Path = $key; Name = $name }

            if ($risk.Score -ge 5) {
                Add-Finding -Rule 'RUN-VALUE' -Severity High -Category Registry `
                    -Title 'Suspicious autorun value' -Target ('{0} :: {1}' -f (Format-ShortPath $key), $name) `
                    -Detail ('{0}  [{1}]' -f (Format-ShortPath $value), $why) `
                    -Removable -Action 'RemoveValue' -ActionLabel 'export and remove the value' -Data $data
            } else {
                Add-Finding -Rule 'RUN-VALUE-REVIEW' -Severity Medium -Category Registry `
                    -Title 'Autorun value worth checking' -Target ('{0} :: {1}' -f (Format-ShortPath $key), $name) `
                    -Detail ('{0}  [{1}]' -f (Format-ShortPath $value), $why) -Data $data
            }
        }
    }

    Stop-Check
}

function Test-ScheduledTasks {
    Start-Check 'Scheduled tasks'

    $tasks = @()
    try { $tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch {
        Write-Host 'not available' -ForegroundColor DarkGray
        $script:CheckOpen = $false
        return
    }

    foreach ($task in $tasks) {
        if ($task.TaskPath -like '\Microsoft\*') { continue }

        $commands = New-Object System.Collections.Generic.List[string]
        foreach ($action in @($task.Actions)) {
            if (-not $action) { continue }
            $line = ('{0} {1}' -f $action.Execute, $action.Arguments).Trim()
            if ($line) { $commands.Add($line) }
        }

        foreach ($command in $commands) {
            $risk = Get-CommandRisk $command
            if ($risk.Score -lt 4) { continue }

            $why = ($risk.Reasons | Select-Object -First 3) -join '; '
            if (-not $why) { $why = 'command profile' }

            $fullName = ('{0}{1}' -f $task.TaskPath, $task.TaskName)
            $data = @{ Name = $task.TaskName; Path = $task.TaskPath }

            if ($risk.Score -ge 5) {
                Add-Finding -Rule 'TASK-SUSPICIOUS' -Severity High -Category Task `
                    -Title 'Suspicious scheduled task' -Target $fullName `
                    -Detail ('{0}  [{1}]' -f (Format-ShortPath $command), $why) `
                    -Removable -Action 'UnregisterTask' -ActionLabel 'export to XML and unregister' -Data $data
            } else {
                Add-Finding -Rule 'TASK-REVIEW' -Severity Medium -Category Task `
                    -Title 'Scheduled task worth checking' -Target $fullName `
                    -Detail ('{0}  [{1}]' -f (Format-ShortPath $command), $why) -Data $data
            }
        }
    }

    Stop-Check
}

function Test-Services {
    Start-Check 'Services'

    $services = @()
    try { $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop) } catch { }

    foreach ($service in $services) {
        $image = [string]$service.PathName
        if (-not $image) { continue }

        $exe = $image
        if ($exe -match '^\s*"([^"]+)"') { $exe = $matches[1] }
        elseif ($exe -match '^\s*(\S+\.exe)') { $exe = $matches[1] }

        if ($image -match '(?i)\\(appdata|windows\\temp|users\\public)\\') {
            Add-Finding -Rule 'SERVICE-USERPATH' -Severity High -Category Service `
                -Title 'Service runs from a user-writable folder' -Target $service.Name `
                -Detail ('{0} -> {1}' -f $service.State, (Format-ShortPath $image))
        }
    }

    Stop-Check
}

function Test-WmiPersistence {
    Start-Check 'WMI event subscriptions'

    try {
        $consumers = @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'CommandLineEventConsumer' -ErrorAction Stop)
        foreach ($consumer in $consumers) {
            $command = [string]$consumer.CommandLineTemplate
            $risk = Get-CommandRisk $command
            if ($risk.Score -lt 4) { continue }

            $why = ($risk.Reasons | Select-Object -First 3) -join '; '
            Add-Finding -Rule 'WMI-CONSUMER' -Severity High -Category Wmi `
                -Title 'WMI command consumer' -Target $consumer.Name `
                -Detail ('{0}  [{1}]' -f (Format-ShortPath $command), $why) `
                -Removable -Action 'RemoveWmiConsumer' -ActionLabel 'back up and remove the consumer' `
                -Data @{ Name = $consumer.Name; Class = 'CommandLineEventConsumer' }
        }
    } catch { }

    try {
        $consumers = @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'ActiveScriptEventConsumer' -ErrorAction Stop)
        foreach ($consumer in $consumers) {
            $scriptText = [string]$consumer.ScriptText
            $detail = ($script -replace '\s+', ' ').Trim()
            if ($detail.Length -gt 140) { $detail = $detail.Substring(0, 140) + '...' }

            Add-Finding -Rule 'WMI-SCRIPT' -Severity High -Category Wmi `
                -Title 'WMI script consumer' -Target $consumer.Name `
                -Detail $detail `
                -Removable -Action 'RemoveWmiConsumer' -ActionLabel 'back up and remove the consumer' `
                -Data @{ Name = $consumer.Name; Class = 'ActiveScriptEventConsumer' }
        }
    } catch { }

    Stop-Check
}

function Test-ComHijacks {
    Start-Check 'COM hijacks'

    $root = 'HKCU:\Software\Classes\CLSID'
    if (-not (Test-Path -LiteralPath $root)) {
        Stop-Check
        return
    }

    foreach ($clsid in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        foreach ($server in @('InprocServer32', 'LocalServer32')) {
            $path = Join-Path $clsid.PSPath $server
            if (-not (Test-Path -LiteralPath $path)) { continue }

            $item = $null
            try { $item = Get-Item -LiteralPath $path -ErrorAction Stop } catch { continue }

            $dll = [string]$item.GetValue('')
            if (-not $dll) { continue }

            # Values are stored either as a bare path or as a quoted path
            # followed by arguments. Strip both forms before touching the disk.
            $clean = $dll.Trim()
            if ($clean.StartsWith('"')) {
                $closing = $clean.IndexOf('"', 1)
                if ($closing -gt 1) { $clean = $clean.Substring(1, $closing - 1) } else { $clean = $clean.Substring(1) }
            } else {
                $clean = ($clean -split '\s+')[0]
            }

            if (-not $clean) { continue }
            $clean = [Environment]::ExpandEnvironmentVariables($clean)
            if ($clean -match '^\\SystemRoot\\') { $clean = $clean -replace '^\\SystemRoot', $env:SystemRoot }

            $exists = $false
            try { $exists = Test-Path -LiteralPath $clean -ErrorAction Stop } catch { $exists = $false }

            if ($clean -match '(?i)\\temp\\') {
                Add-Finding -Rule 'COM-TEMP' -Severity High -Category Com `
                    -Title 'COM server in the temporary folder' -Target $clsid.PSChildName `
                    -Detail ('{0} -> {1}' -f $server, (Format-ShortPath $clean)) `
                    -Removable -Action 'RemoveKey' -ActionLabel 'export and remove the key' `
                    -Data @{ Path = $clsid.PSPath }
                break
            }

            if ($clean -match '(?i)\\appdata\\' -and $exists -and -not (Test-IsSigned $clean)) {
                Add-Finding -Rule 'COM-UNSIGNED' -Severity Medium -Category Com `
                    -Title 'Unsigned COM server in a user profile' -Target $clsid.PSChildName `
                    -Detail ('{0} -> {1}' -f $server, (Format-ShortPath $clean))
                break
            }
        }
    }

    Stop-Check
}

function Test-SystemTampering {
    Start-Check 'System-wide autostart tampering'

    $appInit = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
    )

    foreach ($path in $appInit) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $item = $null
        try { $item = Get-Item -LiteralPath $path -ErrorAction Stop } catch { continue }
        $value = [string]$item.GetValue('AppInit_DLLs')
        if ($value) {
            Add-Finding -Rule 'APPINIT' -Severity Medium -Category Registry `
                -Title 'AppInit_DLLs is not empty' -Target $path -Detail $value
        }
    }

    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if (Test-Path -LiteralPath $winlogon) {
        $item = Get-Item -LiteralPath $winlogon -ErrorAction SilentlyContinue
        if ($item) {
            $shell = [string]$item.GetValue('Shell')
            if ($shell -and $shell -notmatch '(?i)^explorer\.exe$') {
                Add-Finding -Rule 'WINLOGON-SHELL' -Severity High -Category Registry `
                    -Title 'Winlogon shell was changed' -Target $winlogon -Detail $shell
            }
            $userinit = [string]$item.GetValue('Userinit')
            if ($userinit -and $userinit -notmatch '(?i)^[a-z]:\\windows\\system32\\userinit\.exe,?$') {
                Add-Finding -Rule 'WINLOGON-USERINIT' -Severity High -Category Registry `
                    -Title 'Winlogon userinit was changed' -Target $winlogon -Detail $userinit
            }
        }
    }

    $ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    if (Test-Path -LiteralPath $ifeo) {
        foreach ($entry in @(Get-ChildItem -LiteralPath $ifeo -ErrorAction SilentlyContinue)) {
            $item = Get-Item -LiteralPath $entry.PSPath -ErrorAction SilentlyContinue
            if (-not $item) { continue }
            $debugger = [string]$item.GetValue('Debugger')
            if ($debugger) {
                $debugPath = (($debugger -split '\s+')[0]).Trim('"')

                # A debugger that points into System32 and carries a valid
                # Microsoft signature is a supported configuration, not a
                # hijack. mpcmdrun.exe -> systray.exe is the common example.
                $trusted = $false
                if ($debugPath -match ('(?i)^' + [regex]::Escape($env:SystemRoot) + '\\')) {
                    $trusted = Test-IsSigned $debugPath
                }

                if (-not $trusted) {
                    Add-Finding -Rule 'IFEO-DEBUGGER' -Severity Medium -Category Registry `
                        -Title 'Image File Execution Options debugger' -Target $entry.PSChildName -Detail $debugger
                }
            }
        }
    }

    $sper = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
    if (Test-Path -LiteralPath $sper) {
        foreach ($entry in @(Get-ChildItem -LiteralPath $sper -ErrorAction SilentlyContinue)) {
            $item = Get-Item -LiteralPath $entry.PSPath -ErrorAction SilentlyContinue
            if (-not $item) { continue }
            $monitor = [string]$item.GetValue('MonitorProcess')
            if ($monitor) {
                Add-Finding -Rule 'SILENT-EXIT' -Severity High -Category Registry `
                    -Title 'SilentProcessExit monitor' -Target $entry.PSChildName -Detail $monitor
            }
        }
    }

    # The Startup folder can be redirected in the registry. Variants do it to
    # survive cleanup of the default path.
    $shellFolders = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    if (Test-Path -LiteralPath $shellFolders) {
        $item = Get-Item -LiteralPath $shellFolders -ErrorAction SilentlyContinue
        if ($item) {
            $startup = [string]$item.GetValue('Startup')
            if ($startup -and $startup -notmatch '(?i)start menu\\programs\\startup') {
                Add-Finding -Rule 'STARTUP-REDIRECT' -Severity Medium -Category Registry `
                    -Title 'Startup folder points somewhere unusual' -Target $shellFolders -Detail $startup
            }
        }
    }

    $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hosts) {
        foreach ($line in @(Get-Content -LiteralPath $hosts -ErrorAction SilentlyContinue)) {
            foreach ($ip in $script:KnownC2) {
                if ($line -match [regex]::Escape($ip)) {
                    Add-Finding -Rule 'HOSTS-ENTRY' -Severity Medium -Category Network `
                        -Title 'Hosts file entry for a known C2' -Target $hosts -Detail $line.Trim()
                }
            }
        }
    }

    Stop-Check
}

#endregion

#region evidence and network

function Test-ExecutionTraces {
    Start-Check 'Execution traces'

    $payloadNames = @()
    foreach ($finding in $script:Findings) {
        if ($finding.Category -ne 'File') { continue }
        if (-not $finding.Target) { continue }
        if ($finding.Rule -ne 'PAYLOAD-EXE') { continue }
        $name = [IO.Path]::GetFileNameWithoutExtension($finding.Target)
        if ($name) { $payloadNames += $name.ToUpperInvariant() }
    }

    $prefetch = Join-Path $env:SystemRoot 'Prefetch'
    if (Test-Path -LiteralPath $prefetch) {
        $entries = @(Get-ChildItem -LiteralPath $prefetch -Filter '*.pf' -File -ErrorAction SilentlyContinue)

        foreach ($entry in $entries) {
            $match = $false
            foreach ($name in $payloadNames) {
                $prefix = $name
                if ($prefix.Length -gt 25) { $prefix = $prefix.Substring(0, 25) }
                if ($entry.Name.ToUpperInvariant().StartsWith($prefix)) { $match = $true; break }
            }
            if ($entry.Name -match '(?i)^(ADOBEARM|CURANDLE|PP3M)') { $match = $true }
            if (-not $match) { continue }

            Add-Finding -Rule 'PREFETCH' -Severity Low -Category Trace `
                -Title 'Prefetch entry shows the payload ran' -Target $entry.FullName `
                -Detail ('created {0}' -f $entry.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')) `
                -Removable -Action 'DeleteTrace' -ActionLabel 'delete the trace (optional)'
        }
    }

    $bam = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
    if (Test-Path -LiteralPath $bam) {
        foreach ($sid in @(Get-ChildItem -LiteralPath $bam -ErrorAction SilentlyContinue)) {
            $item = $null
            try { $item = Get-Item -LiteralPath $sid.PSPath -ErrorAction Stop } catch { continue }

            foreach ($valueName in $item.GetValueNames()) {
                if ($valueName -notmatch '(?i)adobearm|pp3mlu|curandle|s836|\\temp\\.*\.ps1') { continue }

                $when = ''
                try {
                    $raw = $item.GetValue($valueName)
                    if ($raw -is [byte[]] -and $raw.Length -ge 8) {
                        $stamp = [BitConverter]::ToInt64($raw, 0)
                        if ($stamp -gt 0) { $when = [DateTime]::FromFileTime($stamp).ToString('yyyy-MM-dd HH:mm:ss') }
                    }
                } catch { }

                $detail = 'recorded execution'
                if ($when) { $detail = 'last run ' + $when }

                Add-Finding -Rule 'BAM' -Severity Low -Category Trace `
                    -Title 'BAM execution record' -Target (Format-ShortPath $valueName) -Detail $detail
            }
        }
    }

    Stop-Check
}

function Test-Network {
    Start-Check 'Network connections'

    $connections = @()
    try {
        $previous = $WhatIfPreference
        $WhatIfPreference = $false
        $connections = @(Get-NetTCPConnection -ErrorAction Stop)
    } catch {
        $connections = @()
    } finally {
        $WhatIfPreference = $previous
    }

    foreach ($connection in $connections) {
        if ($script:KnownC2 -notcontains [string]$connection.RemoteAddress) { continue }

        $processName = ''
        try { $processName = (Get-Process -Id $connection.OwningProcess -ErrorAction Stop).ProcessName } catch { }

        Add-Finding -Rule 'C2-CONNECTION' -Severity High -Category Network `
            -Title 'Active connection to a known C2' -Target ('{0}:{1}' -f $connection.RemoteAddress, $connection.RemotePort) `
            -Detail ('state {0}, process {1} ({2})' -f $connection.State, $processName, $connection.OwningProcess)
    }

    Stop-Check
}

function Test-SecurityPosture {
    Start-Check 'Security posture'

    try {
        $status = Get-MpComputerStatus -ErrorAction Stop
        if (-not $status.AMServiceEnabled) {
            Add-Finding -Rule 'DEFENDER-OFF' -Severity Info -Category Posture `
                -Title 'Windows Defender is not running' -Target 'Antimalware service' `
                -Detail 'no antivirus telemetry and no second opinion on this host'
        } elseif (-not $status.RealTimeProtectionEnabled) {
            Add-Finding -Rule 'DEFENDER-RTP-OFF' -Severity Info -Category Posture `
                -Title 'Real-time protection is off' -Target 'Windows Defender' -Detail 'detection is reduced'
        }
    } catch {
        Add-Finding -Rule 'DEFENDER-UNKNOWN' -Severity Info -Category Posture `
            -Title 'Defender status could not be read' -Target 'Windows Defender'
    }

    Stop-Check
}

function Test-DeepSweep {
    param([switch]$AllDrives)

    Start-Check 'Recursive sweep'

    if ($AllDrives) {
        $roots = @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue |
            Where-Object { $_.Root -match '^[A-Za-z]:\\$' } |
            Select-Object -ExpandProperty Root)
    } else {
        $roots = @($env:USERPROFILE, $env:ProgramData, (Join-Path $env:SystemRoot 'Temp'), $env:PUBLIC)
    }

    $seen = @{}

    foreach ($root in $roots) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        if (Test-QuietPath $root) { continue }

        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $root -File -Force -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $script:KnownSizes -contains $_.Length -or $_.Name -match '(?i)^AdobeARM\.(exe|vbs)$' })
        } catch {
            continue
        }

        foreach ($file in $files) {
            if (Test-QuietPath $file.FullName) { continue }
            if ($seen.ContainsKey($file.FullName)) { continue }
            $seen[$file.FullName] = $true

            $hash = Get-FileSha256 $file.FullName
            $known = $script:KnownHashes.ContainsKey($hash)
            $sizeMatch = $script:KnownSizes -contains $file.Length

            if (-not ($known -or $sizeMatch)) { continue }

            # Already reported by the targeted checks.
            $duplicate = $false
            foreach ($finding in $script:Findings) {
                if ($finding.Target -eq $file.FullName) { $duplicate = $true; break }
            }
            if ($duplicate) { continue }

            $detail = ('{0}, found by size' -f (Format-Size $file.Length))
            if ($known) { $detail = 'known sample: ' + $script:KnownHashes[$hash] }

            Add-Finding -Rule 'DEEP-SWEEP' -Severity High -Category File `
                -Title 'Copy of the payload outside the usual folders' -Target $file.FullName `
                -Detail $detail -Sha256 $hash `
                -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
        }
    }

    Stop-Check
}

function Test-RunMru {
    Start-Check 'Run dialog history'

    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
    if (-not (Test-Path -LiteralPath $key)) {
        Stop-Check
        return
    }

    $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
    if (-not $item) {
        Stop-Check
        return
    }

    foreach ($name in $item.GetValueNames()) {
        if ($name -eq 'MRUList') { continue }
        $value = [string]$item.GetValue($name)
        if (-not $value) { continue }

        if ($value -match '(?i)powershell|pwsh|mshta|curl|wscript|cscript') {
            $risk = Get-CommandRisk $value
            if ($risk.Score -lt 3) { continue }

            Add-Finding -Rule 'RUNMRU' -Severity Medium -Category Trace `
                -Title 'Command pasted into the Run dialog' -Target ('RunMRU :: {0}' -f $name) `
                -Detail (Format-ShortPath $value) -Data @{ Path = $key; Name = $name }
        }
    }

    Stop-Check
}

#endregion

#region remediation

function Ensure-Quarantine {
    if (-not (Test-Path -LiteralPath $script:QuarantineDir)) {
        New-Item -ItemType Directory -Path $script:QuarantineDir -Force | Out-Null
    }
}

function Move-FileToQuarantine {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { throw 'file no longer exists' }
    Ensure-Quarantine

    $leaf  = Split-Path -Path $Path -Leaf
    $stamp = $script:RunId
    $dest  = Join-Path $script:QuarantineDir ('{0}_{1}.quarantine' -f $stamp, $leaf)

    $index = 1
    while (Test-Path -LiteralPath $dest) {
        $dest = Join-Path $script:QuarantineDir ('{0}_{1}_{2}.quarantine' -f $stamp, $index, $leaf)
        $index++
    }

    Move-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction Stop
    return $dest
}

function Export-RegistryKey {
    param([string]$PSPath, [string]$Label)

    Ensure-Quarantine
    $safe = ($Label -replace '[^A-Za-z0-9._-]', '_')
    $file = Join-Path $script:QuarantineDir ('{0}_reg_{1}.reg' -f $script:RunId, $safe)

    $regPath = Get-RegPath $PSPath
    & reg.exe export $regPath $file /y 2>&1 | Out-Null

    if (Test-Path -LiteralPath $file) { return $file }
    return ''
}

function Export-TaskXml {
    param([string]$Name, [string]$Path)

    Ensure-Quarantine
    $safe = ($Name -replace '[^A-Za-z0-9._-]', '_')
    $file = Join-Path $script:QuarantineDir ('{0}_task_{1}.xml' -f $script:RunId, $safe)

    try {
        Export-ScheduledTask -TaskName $Name -TaskPath $Path -ErrorAction Stop | Set-Content -LiteralPath $file -Encoding UTF8
    } catch {
        return ''
    }

    if (Test-Path -LiteralPath $file) { return $file }
    return ''
}

function Export-WmiConsumer {
    param([string]$Name, [string]$Class)

    Ensure-Quarantine
    $safe = ($Name -replace '[^A-Za-z0-9._-]', '_')
    $file = Join-Path $script:QuarantineDir ('{0}_wmi_{1}.txt' -f $script:RunId, $safe)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('WMI consumer removed by MrBeastScamRemover ' + $script:Version)
    $lines.Add('Class: ' + $Class)
    $lines.Add('Name : ' + $Name)

    try {
        $consumer = Get-CimInstance -Namespace 'root/subscription' -ClassName $Class -Filter ("Name='{0}'" -f $Name) -ErrorAction Stop
        foreach ($property in $consumer.CimInstanceProperties) {
            if ($property.Name -in @('CimClass', 'CimInstanceProperties', 'CimSystemProperties')) { continue }
            $lines.Add(('{0}: {1}' -f $property.Name, $property.Value))
        }
    } catch { }

    $lines | Set-Content -LiteralPath $file -Encoding UTF8
    return $file
}

function Stop-OwningProcess {
    param([string]$Path)

    $stopped = @()
    try {
        foreach ($process in @(Get-Process -ErrorAction SilentlyContinue)) {
            $processPath = ''
            try { $processPath = $process.Path } catch { continue }
            if (-not $processPath) { continue }
            if ($processPath -ieq $Path) {
                Stop-Process -Id $process.Id -Force -ErrorAction Stop
                $stopped += $process.ProcessName
            }
        }
    } catch { }

    return $stopped
}

function Invoke-Finding {
    param($Finding)

    $result = [pscustomobject]@{
        Time     = (Get-Date).ToString('s')
        Rule     = $Finding.Rule
        Severity = $Finding.Severity
        Kind     = $Finding.Category
        Original = $Finding.Target
        Backup   = ''
        Sha256   = $Finding.Sha256
        Result   = 'failed'
        Note     = ''
    }

    try {
        switch ($Finding.Action) {

            'Quarantine' {
                $path = $Finding.Target
                $stopped = Stop-OwningProcess -Path $path
                if ($stopped.Count -gt 0) {
                    $result.Note = 'stopped process: ' + ($stopped -join ', ')
                }

                $backup = Move-FileToQuarantine -Path $path
                $result.Kind = 'File'
                $result.Backup = $backup
                $result.Result = 'quarantined'
            }

            'RemoveValue' {
                $key  = $Finding.Data.Path
                $name = $Finding.Data.Name

                $result.Backup = Export-RegistryKey -PSPath $key -Label ($name + '_' + $Finding.Rule)
                Remove-ItemProperty -LiteralPath $key -Name $name -Force -ErrorAction Stop

                $result.Kind = 'RegistryValue'
                $result.Result = 'removed'
            }

            'RemoveKey' {
                $key = $Finding.Data.Path
                $result.Backup = Export-RegistryKey -PSPath $key -Label $Finding.Rule
                Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction Stop

                $result.Kind = 'RegistryKey'
                $result.Result = 'removed'
            }

            'UnregisterTask' {
                $name = $Finding.Data.Name
                $taskPath = $Finding.Data.Path

                $result.Backup = Export-TaskXml -Name $name -Path $taskPath
                Unregister-ScheduledTask -TaskName $name -TaskPath $taskPath -Confirm:$false -ErrorAction Stop

                $result.Kind = 'ScheduledTask'
                $result.Result = 'unregistered'
            }

            'RemoveWmiConsumer' {
                $name  = $Finding.Data.Name
                $class = $Finding.Data.Class

                $result.Backup = Export-WmiConsumer -Name $name -Class $class

                $consumer = Get-CimInstance -Namespace 'root/subscription' -ClassName $class -Filter ("Name='{0}'" -f $name) -ErrorAction Stop

                try {
                    Get-CimInstance -Namespace 'root/subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue |
                        Where-Object { $_.Consumer -match [regex]::Escape($name) } |
                        Remove-CimInstance -ErrorAction SilentlyContinue
                } catch { }

                Remove-CimInstance -InputObject $consumer -ErrorAction Stop

                try {
                    Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventFilter' -ErrorAction Stop |
                        Where-Object { $_.Name -eq $name } |
                        Remove-CimInstance -ErrorAction SilentlyContinue
                } catch { }

                $result.Kind = 'WmiConsumer'
                $result.Result = 'removed'
            }

            'DeleteTrace' {
                Remove-Item -LiteralPath $Finding.Target -Force -ErrorAction Stop
                $result.Kind = 'Trace'
                $result.Result = 'deleted'
            }

            default {
                $result.Note = 'action not automated'
                $result.Result = 'skipped'
            }
        }
    } catch {
        $result.Note = $_.Exception.Message
    }

    $script:Actions.Add($result) | Out-Null
    return $result
}

function Invoke-Remediation {
    $targets = @($script:Findings | Where-Object { $_.Removable -and $_.Rule -ne 'PREFETCH' })

    if ($targets.Count -eq 0) {
        Write-Host ''
        Write-InfoLine 'Nothing can be removed automatically.' 'Yellow'
        return
    }

    Write-Section 'Removal plan'

    $index = 1
    foreach ($target in $targets) {
        Write-Host ('   {0}. {1}' -f $index, $target.Title) -ForegroundColor White
        Write-Host ('      {0}' -f (Format-ShortPath $target.Target)) -ForegroundColor Gray
        Write-Host ('      {0}' -f $target.ActionLabel) -ForegroundColor DarkCyan
        $index++
    }

    if ($WhatIf) {
        Write-Host ''
        Write-InfoLine 'Read-only run: the plan above was not applied.' 'Yellow'
        return
    }

    if (-not $Remediate) {
        # Without a console there is nobody to answer, and removing malware
        # without consent is not something this tool does.
        if (-not $script:CanPrompt) {
            Write-Host ''
            Write-InfoLine 'Read-only run. Add -Remediate to apply the plan above.' 'Yellow'
            return
        }

        $answer = Get-Answer 'Do you want to start the removal procedure?'
        if ($answer -ne 'Y') {
            Write-Host ''
            Write-InfoLine 'Nothing was changed. Re-run the tool when you are ready.' 'Yellow'
            return
        }
    }

    Ensure-Quarantine

    Write-Section 'Removing'

    foreach ($target in $targets) {
        $result = Invoke-Finding -Finding $target

        if ($result.Result -eq 'failed' -or $result.Result -eq 'skipped') {
            Write-Host ('   [FAILED] {0}' -f (Format-ShortPath $target.Target)) -ForegroundColor Red
            if ($result.Note) { Write-Host ('            {0}' -f $result.Note) -ForegroundColor DarkGray }
            continue
        }

        $label = $result.Result.ToUpperInvariant()
        Write-Host ('   [{0}] {1}' -f $label, (Format-ShortPath $target.Target)) -ForegroundColor Green
        if ($result.Note) { Write-Host ('            {0}' -f $result.Note) -ForegroundColor DarkGray }
    }

    # The implant keeps its files in a folder it created. Once the files are
    # out, an empty %APPDATA%\Adobe\ARM is a leftover, not an Adobe install.
    $fakeArm = Join-Path $env:APPDATA 'Adobe\ARM'
    if (Test-Path -LiteralPath $fakeArm) {
        $left = @(Get-ChildItem -LiteralPath $fakeArm -Force -ErrorAction SilentlyContinue)
        if ($left.Count -eq 0) {
            try {
                Remove-Item -LiteralPath $fakeArm -Force -ErrorAction Stop
                Write-Host ('   [REMOVED]  {0}' -f (Format-ShortPath $fakeArm)) -ForegroundColor Green
            } catch { }
        }
    }

    Write-Manifest
    Write-RestoreNote
}

function Write-Manifest {
    if ($script:Actions.Count -eq 0) { return }

    $file = Join-Path $script:QuarantineDir ('manifest-{0}.csv' -f $script:RunId)
    $script:Actions | Export-Csv -LiteralPath $file -NoTypeInformation -Encoding UTF8
    Write-Host ''
    Write-InfoLine ('Manifest: {0}' -f $file)
}

function Write-RestoreNote {
    $file = Join-Path $script:QuarantineDir ('RESTORE-{0}.txt' -f $script:RunId)

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('MrBeastScamRemover ' + $script:Version + ' - restore instructions')
    $lines.Add('Run: ' + $script:RunId)
    $lines.Add('')
    $lines.Add('To undo this run, open PowerShell and execute:')
    $lines.Add('')
    $lines.Add('    .\MrBeast-Discord-Scam-Remover.cmd -Restore')
    $lines.Add('')
    $lines.Add('or, without the launcher:')
    $lines.Add('')
    $lines.Add('    powershell -ExecutionPolicy Bypass -File .\src\MrBeast-Discord-Scam-Remover.ps1 -Restore')
    $lines.Add('')
    $lines.Add('Files are stored with a .quarantine extension. Registry backups are .reg')
    $lines.Add('files, scheduled tasks are .xml files. The manifest with the original path')
    $lines.Add('of every item is next to this file.')
    $lines.Add('')
    $lines.Add('Kept for your own review. Nothing is uploaded anywhere.')

    try {
        $lines | Set-Content -LiteralPath $file -Encoding UTF8
    } catch { }
}

function Invoke-Restore {
    if (-not (Test-Path -LiteralPath $script:QuarantineDir)) {
        Write-InfoLine ('Quarantine folder not found: ' + $script:QuarantineDir) 'Yellow'
        return
    }

    $manifest = Get-ChildItem -LiteralPath $script:QuarantineDir -Filter 'manifest-*.csv' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1

    if (-not $manifest) {
        Write-InfoLine 'No manifest found. Nothing to restore.' 'Yellow'
        return
    }

    Write-Section ('Restoring ' + $manifest.Name)

    $rows = @(Import-Csv -LiteralPath $manifest.FullName)
    $restored = 0
    $failed = 0

    foreach ($row in $rows) {
        try {
            switch ($row.Kind) {
                'File' {
                    if (-not $row.Backup -or -not (Test-Path -LiteralPath $row.Backup)) { throw 'backup missing' }
                    if (Test-Path -LiteralPath $row.Original) { throw 'original path already exists' }

                    $parent = Split-Path -Parent $row.Original
                    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
                        New-Item -ItemType Directory -Path $parent -Force | Out-Null
                    }

                    Move-Item -LiteralPath $row.Backup -Destination $row.Original -Force -ErrorAction Stop
                    Write-Host ('   [RESTORED] {0}' -f (Format-ShortPath $row.Original)) -ForegroundColor Green
                    $restored++
                }
                'RegistryValue' {
                    if (-not $row.Backup -or -not (Test-Path -LiteralPath $row.Backup)) { throw 'backup missing' }
                    & reg.exe import $row.Backup 2>&1 | Out-Null
                    Write-Host ('   [IMPORTED] {0}' -f $row.Backup) -ForegroundColor Green
                    $restored++
                }
                'RegistryKey' {
                    if (-not $row.Backup -or -not (Test-Path -LiteralPath $row.Backup)) { throw 'backup missing' }
                    & reg.exe import $row.Backup 2>&1 | Out-Null
                    Write-Host ('   [IMPORTED] {0}' -f $row.Backup) -ForegroundColor Green
                    $restored++
                }
                'ScheduledTask' {
                    if (-not $row.Backup -or -not (Test-Path -LiteralPath $row.Backup)) { throw 'backup missing' }
                    $xml = Get-Content -LiteralPath $row.Backup -Raw
                    $taskName = Split-Path -Path $row.Original -Leaf
                    $taskPath = Split-Path -Path $row.Original -Parent
                    if (-not $taskPath) { $taskPath = '\' }
                    Register-ScheduledTask -Xml $xml -TaskName $taskName -TaskPath $taskPath -Force -ErrorAction Stop | Out-Null
                    Write-Host ('   [REGISTERED] {0}' -f $row.Original) -ForegroundColor Green
                    $restored++
                }
                default {
                    throw ('manual restore required for ' + $row.Kind)
                }
            }
        } catch {
            Write-Host ('   [FAILED] {0}: {1}' -f (Format-ShortPath $row.Original), $_.Exception.Message) -ForegroundColor Red
            $failed++
        }
    }

    Write-Host ''
    Write-InfoLine ('Restored {0} item(s), {1} failed.' -f $restored, $failed)
}

#endregion

#region firewall

function Set-C2Firewall {
    param([switch]$Remove)

    if (-not $script:IsAdmin) {
        Write-InfoLine 'Firewall changes need an elevated window.' 'Yellow'
        return
    }

    if ($Remove) {
        $rules = @(Get-NetFirewallRule -DisplayName 'MrBeastScamRemover - C2 block*' -ErrorAction SilentlyContinue)
        foreach ($rule in $rules) {
            Remove-NetFirewallRule -Name $rule.Name -Confirm:$false -ErrorAction SilentlyContinue
        }
        Write-InfoLine ('Removed {0} firewall rule(s).' -f $rules.Count) 'Green'
        return
    }

    foreach ($ip in $script:KnownC2) {
        $name = 'MrBeastScamRemover - C2 block ' + $ip
        if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) { continue }

        try {
            New-NetFirewallRule -DisplayName $name -Direction Outbound -Action Block -RemoteAddress $ip -Profile Any -ErrorAction Stop | Out-Null
            Write-InfoLine ('Blocked outbound traffic to ' + $ip) 'Green'
        } catch {
            Write-InfoLine ('Could not block ' + $ip + ': ' + $_.Exception.Message) 'Red'
        }
    }
}

#endregion

#region summary

function Write-Summary {
    $high   = @($script:Findings | Where-Object { $_.Severity -eq 'High' }).Count
    $medium = @($script:Findings | Where-Object { $_.Severity -eq 'Medium' }).Count
    $low    = @($script:Findings | Where-Object { $_.Severity -eq 'Low' }).Count
    $info   = @($script:Findings | Where-Object { $_.Severity -eq 'Info' }).Count
    $total  = $script:Findings.Count

    Write-Section 'Result'

    if ($total -eq 0) {
        Write-Host '   Nothing from this family is present on the machine.' -ForegroundColor Green
        return
    }

    Write-Host ('   {0} finding(s): {1} high, {2} medium, {3} low, {4} info' -f $total, $high, $medium, $low, $info)
    Write-Host ''

    if ($high -gt 0) {
        Write-Host '   The high findings are the infection. Remove them, then reboot.' -ForegroundColor Red
    } elseif ($medium -gt 0) {
        Write-Host '   Nothing conclusive. The medium findings are worth a look.' -ForegroundColor Yellow
    } elseif ($low -gt 0) {
        Write-Host '   No active infection. The low findings are traces of execution.' -ForegroundColor Green
    } else {
        Write-Host '   No active infection. The notes above are context.' -ForegroundColor Green
    }
}

function Write-NextSteps {
    param([int]$Removed)

    if ($Removed -gt 0) {
        Write-Section 'After the removal'
        Write-Host '   1. Reboot the machine.' -ForegroundColor White
        Write-Host '   2. Run the tool again. High findings must be zero.' -ForegroundColor White
        Write-Host '   3. Change the passwords from a different device: email first,' -ForegroundColor White
        Write-Host '      then Discord (password, 2FA, Devices, remove all sessions),' -ForegroundColor White
        Write-Host '      then Steam, banking, exchanges and wallets.' -ForegroundColor White
        Write-Host ''
        Write-Host '   Removing the file does not log the attacker out. A password change' -ForegroundColor DarkGray
        Write-Host '   does not end an open session: revoking the sessions is the step' -ForegroundColor DarkGray
        Write-Host '   that matters.' -ForegroundColor DarkGray
    }
}

function Write-Report {
    param([string]$Path)

    if (-not $Path) {
        if ($script:Actions.Count -eq 0) { return }
        Ensure-Quarantine
        $Path = Join-Path $script:QuarantineDir ('report-{0}.json' -f $script:RunId)
    }

    # Built explicitly: Select-Object on a generic list throws a type error in
    # Windows PowerShell 5.1 once the objects carry a hashtable property.
    $findingRows = New-Object System.Collections.Generic.List[object]
    foreach ($finding in $script:Findings) {
        $row = [ordered]@{}
        $row['rule']      = [string]$finding.Rule
        $row['severity']  = [string]$finding.Severity
        $row['category']  = [string]$finding.Category
        $row['title']     = [string]$finding.Title
        $row['target']    = [string]$finding.Target
        $row['detail']    = [string]$finding.Detail
        $row['evidence']  = [string]$finding.Evidence
        $row['sha256']    = [string]$finding.Sha256
        $row['removable'] = [bool]$finding.Removable
        $row['action']    = [string]$finding.Action
        $findingRows.Add($row)
    }

    $actionRows = New-Object System.Collections.Generic.List[object]
    foreach ($action in $script:Actions) {
        $row = [ordered]@{}
        $row['time']     = [string]$action.Time
        $row['rule']     = [string]$action.Rule
        $row['severity'] = [string]$action.Severity
        $row['kind']     = [string]$action.Kind
        $row['original'] = [string]$action.Original
        $row['backup']   = [string]$action.Backup
        $row['sha256']   = [string]$action.Sha256
        $row['result']   = [string]$action.Result
        $row['note']     = [string]$action.Note
        $actionRows.Add($row)
    }

    $report = [ordered]@{}
    $report['tool']      = 'MrBeastScamRemover'
    $report['version']   = $script:Version
    $report['run_id']    = $script:RunId
    $report['timestamp'] = (Get-Date).ToString('o')
    $report['host']      = $env:COMPUTERNAME
    $report['user']      = $env:USERNAME
    $report['admin']     = $script:IsAdmin
    $report['findings']  = $findingRows
    $report['actions']   = $actionRows

    try {
        $json = ConvertTo-Json -InputObject $report -Depth 6
        [IO.File]::WriteAllText($Path, $json, (New-Object Text.UTF8Encoding($false)))
        Write-Host ''
        Write-InfoLine ('Report: ' + $Path)
    } catch {
        Write-InfoLine ('Could not write the report: ' + $_.Exception.Message) 'Red'
    }
}

#endregion

#region main

if ($Restore) {
    Write-Banner
    Invoke-Restore
    Write-Host ''
    if ($script:CanPrompt -and -not $NoPause) { Read-Host 'Press Enter to close' | Out-Null }
    exit 0
}

if ($UnblockC2) {
    Write-Banner
    Set-C2Firewall -Remove
    Write-Host ''
    if ($script:CanPrompt -and -not $NoPause) { Read-Host 'Press Enter to close' | Out-Null }
    exit 0
}

if ($BlockC2 -and -not $Remediate) {
    Write-Banner
    Set-C2Firewall
    Write-Host ''
    if ($script:CanPrompt -and -not $NoPause) { Read-Host 'Press Enter to close' | Out-Null }
    exit 0
}

Write-Banner

if (-not $script:IsAdmin -and $script:CanPrompt -and -not $NoElevate) {
    Write-InfoLine 'Scheduled tasks, services and WMI checks need administrator rights.'
    $answer = Get-Answer 'Restart the tool as administrator?' 'Y'

    if ($answer -eq 'Y') {
        $arguments = '-NoProfile -ExecutionPolicy Bypass -NoExit -File "{0}" -Interactive' -f $PSCommandPath
        if ($Remediate) { $arguments += ' -Remediate' }
        if ($Yes) { $arguments += ' -Yes' }
        if ($Deep) { $arguments += ' -Deep' }
        if ($ScanAllDrives) { $arguments += ' -ScanAllDrives' }
        if ($CleanTraces) { $arguments += ' -CleanTraces' }
        if ($Purge) { $arguments += ' -Purge' }
        if ($QuarantineDir) { $arguments += (' -QuarantineDir "{0}"' -f $QuarantineDir) }
        if ($ReportPath) { $arguments += (' -ReportPath "{0}"' -f $ReportPath) }

        try {
            Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $arguments -ErrorAction Stop
            exit 0
        } catch {
            Write-InfoLine 'Elevation was refused. Continuing without it.' 'Yellow'
        }
    }
}

Write-Host ''
Write-Host '  Scanning. Read-only until you answer the question at the end.' -ForegroundColor Gray
Write-Host ''

Test-LoaderFiles
Test-LauncherFiles
Test-PayloadFiles
Test-StartupFolders
Test-RunKeys
Test-ScheduledTasks
Test-Services
Test-WmiPersistence
Test-ComHijacks
Test-SystemTampering
Test-RunMru
Test-ExecutionTraces
Test-Network
Test-SecurityPosture

if ($Deep)         { Test-DeepSweep }
if ($ScanAllDrives) { Test-DeepSweep -AllDrives }

Write-Summary

# Execution traces are evidence, not an active infection. They do not count
# towards the decision to run the removal.
$traces    = @($script:Findings | Where-Object { $_.Rule -eq 'PREFETCH' -and $_.Removable })
$active    = @($script:Findings | Where-Object { $_.Removable -and $_.Rule -ne 'PREFETCH' })
$removable = @($script:Findings | Where-Object { $_.Removable })

if ($BlockC2) {
    Write-Section 'Network block'
    Set-C2Firewall
}

$didSomething = $false

if ($active.Count -gt 0) {
    Invoke-Remediation

    if ($script:Actions.Count -gt 0) {
        $didSomething = $true

        $removed = @($script:Actions | Where-Object { $_.Result -in @('quarantined', 'removed', 'unregistered', 'deleted') }).Count
        $failed  = @($script:Actions | Where-Object { $_.Result -eq 'failed' }).Count

        Write-Section 'Removal result'
        Write-Host ('   {0} item(s) handled, {1} failed.' -f $removed, $failed)

        if ($failed -gt 0) {
            Write-Host '   A file that is in use cannot be moved. Reboot and run the tool again.' -ForegroundColor Yellow
        }

        Write-NextSteps -Removed $removed
    }
} elseif ($removable.Count -eq 0 -and $script:Findings.Count -gt 0) {
    Write-Section 'Removal'
    Write-Host '   Nothing removable was found.' -ForegroundColor Green
    Write-Host '   If a finding above looks wrong, check the path before deleting anything.' -ForegroundColor DarkGray
}

if ($traces.Count -gt 0) {
    $deleteTraces = [bool]$CleanTraces

    if (-not $deleteTraces -and $script:CanPrompt -and -not $Remediate) {
        Write-Section 'Execution traces'
        Write-Host '   Prefetch entries are left over from the execution. They are evidence,' -ForegroundColor Gray
        Write-Host '   not an active infection, and deleting them is optional.' -ForegroundColor Gray
        $answer = Get-Answer 'Delete the execution traces as well?' 'N'
        if ($answer -eq 'Y') { $deleteTraces = $true }
    }

    if ($deleteTraces) {
        Write-Section 'Execution traces'
        foreach ($trace in $traces) {
            try {
                Remove-Item -LiteralPath $trace.Target -Force -ErrorAction Stop
                Write-Host ('   [DELETED] {0}' -f (Format-ShortPath $trace.Target)) -ForegroundColor Green
                $didSomething = $true
            } catch {
                Write-Host ('   [FAILED] {0}' -f (Format-ShortPath $trace.Target)) -ForegroundColor Red
            }
        }
    } else {
        Write-InfoLine 'Execution traces are present. Add -CleanTraces to delete them.' 'DarkGray'
    }
}

if ($Purge -and $didSomething -and (Test-Path -LiteralPath $script:QuarantineDir)) {
    if ($script:CanPrompt -and -not $Yes) {
        $answer = Get-Answer 'Delete the quarantine folder now? This cannot be undone.' 'N'
        if ($answer -ne 'Y') {
            Write-InfoLine ('Kept: ' + $script:QuarantineDir) 'DarkGray'
        } else {
            Remove-Item -LiteralPath $script:QuarantineDir -Recurse -Force -ErrorAction SilentlyContinue
            Write-InfoLine 'Quarantine folder deleted.' 'DarkGray'
        }
    } else {
        Remove-Item -LiteralPath $script:QuarantineDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-InfoLine 'Quarantine folder deleted.' 'DarkGray'
    }
}

Write-Report -Path $ReportPath

Write-Host ''
if ($script:CanPrompt -and -not $NoPause) {
    Write-Host '  Press Enter to close.' -ForegroundColor DarkGray
    Read-Host | Out-Null
}

exit 0

#endregion
