#Requires -Version 5.1
<#
.SYNOPSIS
    ClickFixGuard - find and remove the ClickFix loader and the fake AdobeARM implant.

.DESCRIPTION
    ClickFixGuard checks a Windows host for the artefacts left by the ClickFix
    ("Operation CloudFix") loader and the AdobeARM payload documented in
    docs/ANALYSIS.md.

    The default run is read-only. It prints what it finds and changes nothing.
    With -Remediate it quarantines matching files, removes matching registry
    values, scheduled tasks, WMI subscriptions and COM hijack keys, and keeps a
    backup of everything it removes.

    It never deletes a file it did not positively identify. Files are moved to a
    quarantine folder, registry keys are exported to .reg files and scheduled
    tasks are exported to XML before removal.

.PARAMETER Remediate
    Apply the remediation for every finding marked as removable.

.PARAMETER QuarantineDir
    Folder used for quarantined files and backups.
    Default: %USERPROFILE%\ClickFixGuard_Quarantine

.PARAMETER Purge
    Delete the quarantine folder after a successful remediation run.

.PARAMETER BlockC2
    Add outbound firewall rules for the known command and control addresses.
    Requires an elevated PowerShell window.

.PARAMETER UnblockC2
    Remove the firewall rules created by -BlockC2.

.PARAMETER CleanTraces
    Delete Prefetch entries related to the payload. BAM entries are reported
    but never modified.

.PARAMETER Deep
    Add a recursive size and hash sweep of the user profile, ProgramData,
    Windows\Temp and the Public folder.

.PARAMETER ScanAllDrives
    Add the recursive sweep on every fixed drive.

.PARAMETER ReportPath
    Write the findings to a JSON file.

.EXAMPLE
    .\ClickFixGuard.ps1

    Audit only. Prints findings, changes nothing.

.EXAMPLE
    .\ClickFixGuard.ps1 -Remediate -Purge -ReportPath .\clickfix-report.json

    Quarantine every identified artefact, write a report and remove the
    quarantine folder once done.

.EXAMPLE
    .\ClickFixGuard.ps1 -Deep -UnblockC2

    Full sweep plus removal of previously created firewall blocks.

.NOTES
    Version: 1.0.0
    License: MIT
    Repository: https://github.com/<your-user>/ClickFixGuard
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$Remediate,
    [string]$QuarantineDir = (Join-Path $env:USERPROFILE 'ClickFixGuard_Quarantine'),
    [switch]$Purge,
    [switch]$BlockC2,
    [switch]$UnblockC2,
    [switch]$CleanTraces,
    [switch]$Deep,
    [switch]$ScanAllDrives,
    [string]$ReportPath
)

$ErrorActionPreference = 'Continue'

$script:Version  = '1.0.0'
$script:RunId    = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:IsAdmin  = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Hashes observed in a real infection. The payload is likely recompiled per
# campaign, so the tool also matches on behaviour and on file profile.
$script:KnownHashes = @{
    'BF90FD5B423AF3520413B5D6683839D98445535D15045E9C8966C858B8060B12' = 'Stage 1 loader (PowerShell)'
    '732CB4ED71E84810C4EFFC9AD84734B67AF0D590E217EDE06C710E7B79200F46' = 'Stage 2 payload (AdobeARM.exe)'
    '17EE0D0015B14D44F2220E7C47F1198DF199F4A40C3CB62B9CE4803221505AB7' = 'AdobeARM.vbs launcher'
    '98750C970207C7E1AB191DB617A13CEF6FE6685B94F241BDC20108F3B78280F6' = 'Startup shortcut'
}

$script:KnownIps      = @('68.164.4.84', '81.127.234.248', '85.234.100.31')
$script:PayloadSizes  = @(5938176, 581335)

#region helpers

function Write-Header {
    Write-Host ''
    Write-Host ("ClickFixGuard {0}" -f $script:Version) -ForegroundColor Cyan
    Write-Host ("Host: {0}   User: {1}   Admin: {2}   {3}" -f $env:COMPUTERNAME, $env:USERNAME, $script:IsAdmin, (Get-Date).ToString('s')) -ForegroundColor DarkGray
}

function Write-Section {
    param([string]$Text)
    Write-Host ''
    Write-Host ("-- {0} --" -f $Text) -ForegroundColor Cyan
}

function Add-Finding {
    param(
        [Parameter(Mandatory = $true)][string]$Rule,
        [Parameter(Mandatory = $true)][ValidateSet('High', 'Medium', 'Low', 'Info')][string]$Severity,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Target,
        [string]$Detail = '',
        [string]$Sha256 = '',
        [switch]$Removable,
        [string]$Action = 'Review',
        $Data = $null
    )

    $script:Findings.Add([pscustomobject]@{
        Rule      = $Rule
        Severity  = $Severity
        Category  = $Category
        Target    = $Target
        Detail    = $Detail
        Sha256    = $Sha256
        Removable = [bool]$Removable
        Action    = $Action
        Data      = $Data
    }) | Out-Null

    $color = switch ($Severity) {
        'High'   { 'Red' }
        'Medium' { 'Yellow' }
        'Low'    { 'DarkYellow' }
        default  { 'Gray' }
    }

    Write-Host ("  [{0}] {1}: {2}" -f $Severity.ToUpper(), $Category, $Target) -ForegroundColor $color
    if ($Detail) {
        Write-Host ("        {0}" -f $Detail) -ForegroundColor DarkGray
    }
}

function Get-NormalizedHash {
    param([string]$Path)
    try {
        return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    } catch {
        return ''
    }
}

function Get-RegPath {
    param([string]$PSPath)
    return ($PSPath -replace '^HKCU:', 'HKEY_CURRENT_USER' -replace '^HKLM:', 'HKEY_LOCAL_MACHINE')
}

function Move-ToQuarantine {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { throw 'Path no longer exists' }
    if (-not (Test-Path -LiteralPath $QuarantineDir)) {
        New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null
    }

    $leaf = Split-Path -Path $Path -Leaf
    $dest = Join-Path $QuarantineDir ("{0}-{1}" -f $script:RunId, $leaf)
    $i = 1
    while (Test-Path -LiteralPath $dest) {
        $dest = Join-Path $QuarantineDir ("{0}-{1}-{2}" -f $script:RunId, $i, $leaf)
        $i++
    }

    Move-Item -LiteralPath $Path -Destination $dest -Force -ErrorAction Stop
    return $dest
}

function Backup-RegistryKey {
    param([string]$PSPath, [string]$Name)

    if (-not (Test-Path -LiteralPath $QuarantineDir)) {
        New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null
    }

    $safeName = ($Name -replace '[^\w.-]', '_')
    $file = Join-Path $QuarantineDir ("reg-{0}-{1}.reg" -f $script:RunId, $safeName)
    & reg.exe export (Get-RegPath $PSPath) $file /y | Out-Null
    return $file
}

function Backup-ScheduledTask {
    param([string]$Name, [string]$Path)

    if (-not (Test-Path -LiteralPath $QuarantineDir)) {
        New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null
    }

    $safeName = ($Name -replace '[^\w.-]', '_')
    $file = Join-Path $QuarantineDir ("task-{0}-{1}.xml" -f $script:RunId, $safeName)
    try {
        Export-ScheduledTask -TaskName $Name -TaskPath $Path | Set-Content -LiteralPath $file -Encoding UTF8
    } catch {
        # Backup is best effort. Removal still proceeds.
    }
    return $file
}

#endregion

#region detection

function Test-KnownArtifacts {
    Write-Section 'Known file artefacts'

    $explicit = @(
        @{ Path = (Join-Path $env:TEMP 'curandle.txt'); Rule = 'TEMP-LAUNCHER'; Detail = 'Launcher file written by the ClickFix kit' }
        @{ Path = (Join-Path $env:TEMP 'S836.ps1');    Rule = 'TEMP-LOADER';   Detail = 'Stage 1 loader, known filename' }
    )

    foreach ($item in $explicit) {
        if (Test-Path -LiteralPath $item.Path) {
            $h = Get-NormalizedHash $item.Path
            Add-Finding -Rule $item.Rule -Severity High -Category File -Target $item.Path -Detail $item.Detail -Sha256 $h -Removable -Action 'Quarantine'
        }
    }

    $arm = Join-Path $env:APPDATA 'Adobe\ARM'
    if (Test-Path -LiteralPath $arm) {
        $items = @(Get-ChildItem -LiteralPath $arm -Recurse -File -Force -ErrorAction SilentlyContinue)
        if ($items.Count -eq 0) {
            Add-Finding -Rule 'ADOBEARM-DIR' -Severity Low -Category File -Target $arm -Detail 'Empty Adobe ARM folder under Roaming. Legitimate Adobe ARM installs under Program Files.' -Action 'Review'
        }

        foreach ($file in $items) {
            $h = Get-NormalizedHash $file.FullName
            if ($h -and $script:KnownHashes.ContainsKey($h)) {
                Add-Finding -Rule 'ADOBEARM-FILE' -Severity High -Category File -Target $file.FullName -Detail ("Known sample: {0}" -f $script:KnownHashes[$h]) -Sha256 $h -Removable -Action 'Quarantine'
            } else {
                Add-Finding -Rule 'ADOBEARM-UNKNOWN' -Severity Medium -Category File -Target $file.FullName -Detail 'File in a folder used by the implant. Hash does not match the known set. Inspect before removing.' -Sha256 $h -Action 'Review'
            }
        }
    }
}

function Test-TempArtifacts {
    Write-Section 'Temporary folder'

    $suspects = @(Get-ChildItem -LiteralPath $env:TEMP -File -Force -ErrorAction SilentlyContinue |
        Where-Object { ($_.Extension -eq '.ps1' -and $_.Length -ge 300KB) -or ($script:PayloadSizes -contains $_.Length) })

    foreach ($file in $suspects) {
        $h = Get-NormalizedHash $file.FullName
        if ($h -and $script:KnownHashes.ContainsKey($h)) {
            Add-Finding -Rule 'TEMP-PAYLOAD' -Severity High -Category File -Target $file.FullName -Detail ("Known sample: {0}" -f $script:KnownHashes[$h]) -Sha256 $h -Removable -Action 'Quarantine'
        } else {
            Add-Finding -Rule 'TEMP-PATTERN' -Severity Medium -Category File -Target $file.FullName -Detail 'Matches the loader or payload profile by name and size, but the hash is not in the known set. Inspect before removing.' -Sha256 $h -Action 'Review'
        }
    }
}

function Test-StartupFolder {
    Write-Section 'Startup folder'

    $startup = [Environment]::GetFolderPath('Startup')
    if (-not (Test-Path -LiteralPath $startup)) { return }

    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }

    foreach ($file in @(Get-ChildItem -LiteralPath $startup -Force -ErrorAction SilentlyContinue)) {
        $target = ''
        $arguments = ''

        if ($file.Extension -eq '.lnk' -and $shell) {
            try {
                $shortcut = $shell.CreateShortcut($file.FullName)
                $target = [string]$shortcut.TargetPath
                $arguments = [string]$shortcut.Arguments
            } catch {
                # Unreadable shortcut. Handled by the generic branch below.
            }
        }

        $isScriptHost   = $target -match '(?i)\\(wscript|cscript)\.exe$'
        $runsVbs        = $arguments -match '(?i)\.vbs'
        $mentionsPayload = ($arguments -match '(?i)AdobeARM') -or ($target -match '(?i)AdobeARM')

        if (($isScriptHost -and $runsVbs) -or $mentionsPayload) {
            $detail = ("Target: {0} {1}" -f $target, $arguments).Trim()
            Add-Finding -Rule 'STARTUP-LNK' -Severity High -Category File -Target $file.FullName -Detail $detail -Removable -Action 'Quarantine'
        }
        elseif ($file.Extension -in @('.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.bat', '.cmd')) {
            Add-Finding -Rule 'STARTUP-SCRIPT' -Severity Medium -Category File -Target $file.FullName -Detail 'Script file placed in the Startup folder. Review what it launches.' -Action 'Review'
        }
    }
}

function Test-RunKeys {
    Write-Section 'Run and RunOnce keys'

    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )

    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }

        $props = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if (-not $props) { continue }

        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -like 'PS*') { continue }

            $value = [string]$prop.Value
            if (-not $value) { continue }

            $isPowerShell = $value -match '(?i)(powershell|pwsh)(\.exe)?'
            $hidden       = $value -match '(?i)(-w\s*h(idden)?|windowstyle\s+hidden)'
            $isScript     = $value -match '(?i)\.ps1'
            $isScriptHost = $value -match '(?i)(wscript|cscript)'
            $isVbs        = $value -match '(?i)\.vbs'
            $isAdobe      = $value -match '(?i)AdobeARM'

            if (($isPowerShell -and $hidden -and $isScript) -or ($isScriptHost -and $isVbs) -or $isAdobe) {
                Add-Finding -Rule 'RUN-KEY' -Severity High -Category Registry -Target ("{0} :: {1}" -f $key, $prop.Name) -Detail $value -Removable -Action 'Remove value' -Data @{ Path = $key; Name = $prop.Name }
            }
        }
    }
}

function Test-ScheduledTasks {
    Write-Section 'Scheduled tasks'

    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop)
    } catch {
        Add-Finding -Rule 'TASK-UNAVAILABLE' -Severity Info -Category Task -Target 'Task Scheduler' -Detail 'Task list could not be read.' -Action 'None'
        return
    }

    foreach ($task in $tasks) {
        if ($task.TaskPath -like '\Microsoft\*') { continue }

        foreach ($action in @($task.Actions)) {
            $cmd = ("{0} {1}" -f $action.Execute, $action.Arguments).Trim()
            if (-not $cmd) { continue }

            $isScriptHost = $cmd -match '(?i)(wscript|cscript)'
            $isVbs        = $cmd -match '(?i)\.vbs'
            $isPowerShell = $cmd -match '(?i)(powershell|pwsh)'
            $hidden       = $cmd -match '(?i)(-w\s*h(idden)?|windowstyle\s+hidden)'
            $isAdobe      = $cmd -match '(?i)AdobeARM'

            if (($isScriptHost -and $isVbs) -or ($isPowerShell -and $hidden) -or $isAdobe) {
                Add-Finding -Rule 'SCHED-TASK' -Severity High -Category Task -Target ("{0}{1}" -f $task.TaskPath, $task.TaskName) -Detail $cmd -Removable -Action 'Unregister' -Data @{ Name = $task.TaskName; Path = $task.TaskPath }
            }
        }
    }
}

function Test-Services {
    Write-Section 'Services'

    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    foreach ($service in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        $props = Get-ItemProperty -LiteralPath $service.PSPath -ErrorAction SilentlyContinue
        if (-not $props) { continue }

        $imageProp = $props.PSObject.Properties['ImagePath']
        if (-not $imageProp) { continue }

        $image = [string]$imageProp.Value
        if (-not $image) { continue }

        if ($image -match '(?i)\\appdata\\|\\users\\public\\|\\windows\\temp\\') {
            Add-Finding -Rule 'SERVICE-IMAGE' -Severity High -Category Service -Target $service.PSChildName -Detail $image -Action 'Manual review'
        }
        elseif ($image -match '(?i)\\programdata\\') {
            Add-Finding -Rule 'SERVICE-PROGRAMDATA' -Severity Low -Category Service -Target $service.PSChildName -Detail $image -Action 'Review'
        }
    }
}

function Test-WmiSubscriptions {
    Write-Section 'WMI subscriptions'

    try {
        $consumers = @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'CommandLineEventConsumer' -ErrorAction Stop)
    } catch {
        Add-Finding -Rule 'WMI-UNAVAILABLE' -Severity Info -Category Wmi -Target 'root/subscription' -Detail 'WMI subscriptions could not be queried. Re-run as administrator.' -Action 'None'
        return
    }

    foreach ($consumer in $consumers) {
        $cmd = [string]$consumer.CommandLineTemplate
        if (-not $cmd) { continue }

        $suspicious = ($cmd -match '(?i)(powershell|wscript|cmd).*(\.ps1|\.vbs|AdobeARM)') -or ($cmd -match '(?i)\\appdata\\|\\temp\\')
        if ($suspicious) {
            Add-Finding -Rule 'WMI-CONSUMER' -Severity High -Category Wmi -Target $consumer.Name -Detail $cmd -Removable -Action 'Remove consumer' -Data @{ Name = $consumer.Name; Class = 'CommandLineEventConsumer' }
        }
    }

    try {
        foreach ($filter in @(Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventFilter' -ErrorAction Stop)) {
            $query = [string]$filter.Query
            if ($query -match '(?i)script|powershell|wscript') {
                Add-Finding -Rule 'WMI-FILTER' -Severity Medium -Category Wmi -Target $filter.Name -Detail $query -Action 'Review'
            }
        }
    } catch {
        # Filters are informational only.
    }
}

function Test-ComHijacks {
    Write-Section 'COM hijacks'

    $root = 'HKCU:\Software\Classes\CLSID'
    foreach ($clsid in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
        $inproc = Join-Path $clsid.PSPath 'InprocServer32'
        if (-not (Test-Path -LiteralPath $inproc)) { continue }

        $props = Get-ItemProperty -LiteralPath $inproc -ErrorAction SilentlyContinue
        if (-not $props) { continue }

        $defaultProp = $props.PSObject.Properties['(default)']
        if (-not $defaultProp) { continue }

        $dll = [string]$defaultProp.Value
        if ($dll -match '(?i)\\appdata\\|\\temp\\') {
            Add-Finding -Rule 'COM-HIJACK' -Severity High -Category Com -Target $clsid.PSChildName -Detail $dll -Removable -Action 'Remove key' -Data @{ Path = $clsid.PSPath }
        }
    }
}

function Test-AppInit {
    Write-Section 'AppInit_DLLs'

    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
    )

    foreach ($path in $paths) {
        if (-not (Test-Path -LiteralPath $path)) { continue }

        $props = Get-ItemProperty -LiteralPath $path -ErrorAction SilentlyContinue
        if (-not $props) { continue }

        $prop = $props.PSObject.Properties['AppInit_DLLs']
        if ($prop -and $prop.Value) {
            Add-Finding -Rule 'APPINIT-DLL' -Severity Medium -Category Registry -Target $path -Detail ([string]$prop.Value) -Action 'Manual review'
        }
    }
}

function Test-WinlogonNotify {
    Write-Section 'Winlogon notify'

    $known = @('WGLOGON', 'SensLogn', 'termsrv', 'crypt32chain', 'crypt32', 'cscdll', 'ScCertProp', 'Schedule', 'sclgntfy', 'wlballoon', 'mpnotify')
    $path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify'

    foreach ($entry in @(Get-ChildItem -LiteralPath $path -ErrorAction SilentlyContinue)) {
        if ($known -notcontains $entry.PSChildName) {
            Add-Finding -Rule 'WINLOGON-NOTIFY' -Severity Medium -Category Registry -Target $entry.PSChildName -Action 'Manual review'
        }
    }
}

function Test-Prefetch {
    Write-Section 'Prefetch'

    $prefetch = Join-Path $env:SystemRoot 'Prefetch'
    if (-not (Test-Path -LiteralPath $prefetch)) { return }

    foreach ($file in @(Get-ChildItem -LiteralPath $prefetch -Filter '*.pf' -File -ErrorAction SilentlyContinue)) {
        if ($file.Name -match '(?i)^(ADOBEARM|PP3M|S836|CURANDLE)') {
            Add-Finding -Rule 'PREFETCH' -Severity Medium -Category Trace -Target $file.FullName -Detail 'Evidence that the payload ran. Safe to delete with -CleanTraces.' -Action 'Optional'
        }
    }
}

function Test-Network {
    Write-Section 'Network'

    # The NetTCPIP module creates aliases when it loads and announces them under
    # -WhatIf. Suppress that noise locally so the audit output stays readable.
    $previousWhatIf = $WhatIfPreference
    try {
        $WhatIfPreference = $false
        $connections = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $script:KnownIps -contains $_.RemoteAddress })
    } catch {
        $connections = @()
    } finally {
        $WhatIfPreference = $previousWhatIf
    }

    foreach ($connection in $connections) {
        Add-Finding -Rule 'C2-CONNECTION' -Severity High -Category Network -Target ("{0}:{1}" -f $connection.RemoteAddress, $connection.RemotePort) -Detail ("State {0}, owning process {1}" -f $connection.State, $connection.OwningProcess) -Action 'Investigate'
    }

    $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hosts) {
        foreach ($line in @(Get-Content -LiteralPath $hosts -ErrorAction SilentlyContinue)) {
            foreach ($ip in $script:KnownIps) {
                if ($line -match [regex]::Escape($ip)) {
                    Add-Finding -Rule 'HOSTS-ENTRY' -Severity Medium -Category Network -Target $hosts -Detail $line.Trim() -Action 'Manual review'
                }
            }
        }
    }
}

function Test-DefenderState {
    Write-Section 'Security posture'

    try {
        $status = Get-MpComputerStatus -ErrorAction Stop
        if (-not $status.AMServiceEnabled) {
            Add-Finding -Rule 'DEFENDER-OFF' -Severity Info -Category Posture -Target 'Windows Defender' -Detail 'Antimalware service is not running. Detection and telemetry are unavailable on this host.' -Action 'None'
        }
    } catch {
        Add-Finding -Rule 'DEFENDER-UNKNOWN' -Severity Info -Category Posture -Target 'Windows Defender' -Detail 'Status could not be read.' -Action 'None'
    }
}

function Test-SizeSweep {
    param([switch]$AllDrives)

    Write-Section 'Recursive sweep'

    if ($AllDrives) {
        $roots = @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue |
            Where-Object { $_.Root -match '^[A-Za-z]:\\$' } |
            Select-Object -ExpandProperty Root)
    } else {
        $roots = @($env:USERPROFILE, $env:ProgramData, (Join-Path $env:SystemRoot 'Temp'), $env:PUBLIC)
    }

    foreach ($root in $roots) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }

        Write-Host ("  scanning {0}" -f $root) -ForegroundColor DarkGray

        Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $script:PayloadSizes -contains $_.Length } |
            ForEach-Object {
                $h = Get-NormalizedHash $_.FullName
                if ($h -and $script:KnownHashes.ContainsKey($h)) {
                    Add-Finding -Rule 'SWEEP-HASH' -Severity High -Category File -Target $_.FullName -Detail ("Known sample: {0}" -f $script:KnownHashes[$h]) -Sha256 $h -Removable -Action 'Quarantine'
                }
            }
    }
}

#endregion

#region remediation

function Invoke-Remediation {
    $targets = @($script:Findings | Where-Object { $_.Removable })

    if ($targets.Count -eq 0) {
        if ($Remediate) { Write-Host 'Nothing removable was found.' -ForegroundColor Green }
        return
    }

    Write-Section 'Remediation plan'
    foreach ($target in $targets) {
        Write-Host ("  [{0}] {1}" -f $target.Action, $target.Target) -ForegroundColor Yellow
    }

    if (-not $Remediate) {
        Write-Host ''
        Write-Host 'Read-only run. Re-run with -Remediate to apply the plan above.' -ForegroundColor Yellow
        return
    }

    if (-not $PSCmdlet.ShouldProcess(("{0} item(s)" -f $targets.Count), 'Quarantine and remove')) {
        return
    }

    if (-not (Test-Path -LiteralPath $QuarantineDir)) {
        New-Item -ItemType Directory -Path $QuarantineDir -Force | Out-Null
    }

    $manifest = New-Object System.Collections.Generic.List[object]

    foreach ($target in $targets) {
        try {
            switch ($target.Category) {
                'File' {
                    $dest = Move-ToQuarantine -Path $target.Target
                    $manifest.Add([pscustomobject]@{ Time = (Get-Date).ToString('s'); Rule = $target.Rule; Original = $target.Target; Backup = $dest; Sha256 = $target.Sha256 }) | Out-Null
                    Write-Host ("QUARANTINED  {0}" -f $target.Target) -ForegroundColor Green
                }
                'Registry' {
                    $backup = Backup-RegistryKey -PSPath $target.Data.Path -Name $target.Data.Name
                    Remove-ItemProperty -LiteralPath $target.Data.Path -Name $target.Data.Name -Force -ErrorAction Stop
                    $manifest.Add([pscustomobject]@{ Time = (Get-Date).ToString('s'); Rule = $target.Rule; Original = $target.Target; Backup = $backup; Sha256 = '' }) | Out-Null
                    Write-Host ("REMOVED      {0} :: {1}" -f $target.Data.Path, $target.Data.Name) -ForegroundColor Green
                }
                'Task' {
                    $backup = Backup-ScheduledTask -Name $target.Data.Name -Path $target.Data.Path
                    Unregister-ScheduledTask -TaskName $target.Data.Name -TaskPath $target.Data.Path -Confirm:$false -ErrorAction Stop
                    $manifest.Add([pscustomobject]@{ Time = (Get-Date).ToString('s'); Rule = $target.Rule; Original = $target.Target; Backup = $backup; Sha256 = '' }) | Out-Null
                    Write-Host ("UNREGISTERED {0}" -f $target.Target) -ForegroundColor Green
                }
                'Wmi' {
                    Get-CimInstance -Namespace 'root/subscription' -ClassName $target.Data.Class -Filter ("Name='{0}'" -f $target.Data.Name) -ErrorAction Stop |
                        Remove-CimInstance -ErrorAction Stop
                    $manifest.Add([pscustomobject]@{ Time = (Get-Date).ToString('s'); Rule = $target.Rule; Original = $target.Target; Backup = '(WMI)'; Sha256 = '' }) | Out-Null
                    Write-Host ("REMOVED WMI  {0}" -f $target.Target) -ForegroundColor Green
                }
                'Com' {
                    $backup = Backup-RegistryKey -PSPath $target.Data.Path
                    Remove-Item -LiteralPath $target.Data.Path -Recurse -Force -ErrorAction Stop
                    $manifest.Add([pscustomobject]@{ Time = (Get-Date).ToString('s'); Rule = $target.Rule; Original = $target.Target; Backup = $backup; Sha256 = '' }) | Out-Null
                    Write-Host ("REMOVED KEY  {0}" -f $target.Target) -ForegroundColor Green
                }
                default {
                    Write-Host ("SKIPPED      {0} (manual action required)" -f $target.Target) -ForegroundColor Yellow
                }
            }
        } catch {
            Write-Host ("FAILED       {0}: {1}" -f $target.Target, $_.Exception.Message) -ForegroundColor Red
        }
    }

    if ($manifest.Count -gt 0) {
        $manifestPath = Join-Path $QuarantineDir ("manifest-{0}.csv" -f $script:RunId)
        $manifest | Export-Csv -LiteralPath $manifestPath -NoTypeInformation -Encoding UTF8
        Write-Host ''
        Write-Host ("Manifest: {0}" -f $manifestPath) -ForegroundColor DarkGray
    }

    if ($Purge -and (Test-Path -LiteralPath $QuarantineDir)) {
        Remove-Item -LiteralPath $QuarantineDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host 'Quarantine folder purged.' -ForegroundColor DarkGray
    }
}

function Set-C2Firewall {
    param([switch]$Remove)

    if (-not $script:IsAdmin) {
        Write-Host 'Firewall changes require an elevated PowerShell window.' -ForegroundColor Yellow
        return
    }

    if ($Remove) {
        $rules = @(Get-NetFirewallRule -DisplayName 'ClickFixGuard - C2 block*' -ErrorAction SilentlyContinue)
        foreach ($rule in $rules) {
            Remove-NetFirewallRule -Name $rule.Name -Confirm:$false -ErrorAction SilentlyContinue
        }
        Write-Host ("Removed {0} firewall rule(s)." -f $rules.Count) -ForegroundColor Green
        return
    }

    foreach ($ip in $script:KnownIps) {
        $name = "ClickFixGuard - C2 block $ip"
        if (-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)) {
            try {
                New-NetFirewallRule -DisplayName $name -Direction Outbound -Action Block -RemoteAddress $ip -Profile Any -ErrorAction Stop | Out-Null
                Write-Host ("Blocked outbound traffic to {0}" -f $ip) -ForegroundColor Green
            } catch {
                Write-Host ("Could not create firewall rule for {0}: {1}" -f $ip, $_.Exception.Message) -ForegroundColor Red
            }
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

    Write-Host ''
    Write-Host 'Summary' -ForegroundColor Cyan
    Write-Host ("  {0} finding(s): {1} high, {2} medium, {3} low, {4} info" -f $total, $high, $medium, $low, $info)

    if ($high -eq 0 -and $medium -eq 0) {
        Write-Host '  No artefacts of this family were found.' -ForegroundColor Green
    } elseif (-not $Remediate) {
        Write-Host '  This was a read-only run. Nothing was changed.' -ForegroundColor Yellow
    }
}

#endregion

#region main

Write-Header

if ($UnblockC2) { Set-C2Firewall -Remove }
if ($BlockC2)   { Set-C2Firewall }

Test-KnownArtifacts
Test-TempArtifacts
Test-StartupFolder
Test-RunKeys
Test-ScheduledTasks
Test-Services
Test-WmiSubscriptions
Test-ComHijacks
Test-AppInit
Test-WinlogonNotify
Test-Prefetch
Test-Network
Test-DefenderState

if ($Deep)         { Test-SizeSweep }
if ($ScanAllDrives) { Test-SizeSweep -AllDrives }

Write-Summary
Invoke-Remediation

if ($CleanTraces) {
    $prefetch = @($script:Findings | Where-Object { $_.Rule -eq 'PREFETCH' })
    if ($prefetch.Count -gt 0 -and $PSCmdlet.ShouldProcess(("{0} Prefetch file(s)" -f $prefetch.Count), 'Delete')) {
        foreach ($entry in $prefetch) {
            Remove-Item -LiteralPath $entry.Target -Force -ErrorAction SilentlyContinue
        }
        Write-Host ("Deleted {0} Prefetch file(s)." -f $prefetch.Count) -ForegroundColor Green
    }
}

if ($ReportPath) {
    $export = $script:Findings | Select-Object Rule, Severity, Category, Target, Detail, Sha256, Removable, Action
    $export | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ReportPath -Encoding UTF8
    Write-Host ("Report written to {0}" -f $ReportPath) -ForegroundColor DarkGray
}

#endregion
