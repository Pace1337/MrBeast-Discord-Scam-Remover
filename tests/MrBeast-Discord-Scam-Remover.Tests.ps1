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

Describe 'Quarantine and restore' {

    BeforeEach {
        $script:QuarantineRoot = Join-Path $TestDrive ('q-' + [guid]::NewGuid().ToString('N'))
        $script:QuarantineDir  = Join-Path $script:QuarantineRoot 'run'
        $script:RunId          = 'run'
        $script:Actions        = New-Object System.Collections.Generic.List[object]
        $script:Findings       = New-Object System.Collections.Generic.List[object]
        $script:Targets        = @{}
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
