#Requires -Version 5.1

<#
    Sanity tests for MrBeastScamRemover.

    They never remediate anything. The functional tests check that the engine
    parses, that the safety switches exist, and that the launcher points at the
    engine. The live scan is exercised by CI as a separate step.
#>

BeforeAll {
    $root       = Split-Path -Parent $PSScriptRoot
    $scriptPath = Join-Path $root 'src\MrBeast-Discord-Scam-Remover.ps1'
    $launcher   = Join-Path $root 'MrBeast-Discord-Scam-Remover.cmd'

    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $scriptPath,
        [ref]$null,
        [ref]$null
    )

    $parameterNames = @()
    if ($ast.ParamBlock) {
        $parameterNames = $ast.ParamBlock.Parameters |
            ForEach-Object { $_.Name.VariablePath.UserPath }
    }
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

    It 'declares comment-based help' {
        (Get-Help -Full -Name $scriptPath -ErrorAction SilentlyContinue).Synopsis |
            Should -Not -BeNullOrEmpty
    }

    It 'requires PowerShell 5.1' {
        (Get-Content -LiteralPath $scriptPath -TotalCount 1) | Should -Be '#Requires -Version 5.1'
    }

    It 'exposes the safety switches' {
        $parameterNames | Should -Contain 'Remediate'
        $parameterNames | Should -Contain 'WhatIf'
        $parameterNames | Should -Contain 'Restore'
        $parameterNames | Should -Contain 'QuarantineDir'
        $parameterNames | Should -Contain 'ReportPath'
    }

    It 'contains the self-identification marker' {
        Select-String -LiteralPath $scriptPath -Pattern 'MrBeastScamRemover-Engine-Marker' -Quiet |
            Should -BeTrue
    }

    It 'contains every known hash from the analysis' {
        $content = Get-Content -LiteralPath $scriptPath -Raw

        $content | Should -Match 'BF90FD5B423AF3520413B5D6683839D98445535D15045E9C8966C858B8060B12'
        $content | Should -Match '732CB4ED71E84810C4EFFC9AD84734B67AF0D590E217EDE06C710E7B79200F46'
        $content | Should -Match '17EE0D0015B14D44F2220E7C47F1198DF199F4A40C3CB62B9CE4803221505AB7'
        $content | Should -Match '98750C970207C7E1AB191DB617A13CEF6FE6685B94F241BDC20108F3B78280F6'
    }

    It 'does not contain placeholder repository links' {
        (Get-Content -LiteralPath $scriptPath -Raw) | Should -Not -Match '<your-user>'
    }
}

Describe 'Launcher' {

    It 'exists' {
        Test-Path -LiteralPath $launcher | Should -BeTrue
    }

    It 'starts the engine with a per-process execution policy bypass' {
        $content = Get-Content -LiteralPath $launcher -Raw
        $content | Should -Match 'ExecutionPolicy Bypass'
        $content | Should -Match 'MrBeast-Discord-Scam-Remover\.ps1'
    }

    It 'looks for the engine next to itself and under src' {
        $content = Get-Content -LiteralPath $launcher -Raw
        $content | Should -Match '%~dp0MrBeast-Discord-Scam-Remover\.ps1'
        $content | Should -Match '%~dp0src\\MrBeast-Discord-Scam-Remover\.ps1'
    }
}

Describe 'Repository files' {

    It 'has a valid IOC file' {
        $json = Get-Content -LiteralPath (Join-Path $root 'iocs\mrbeast-discord-scam-iocs.json') -Raw | ConvertFrom-Json
        $json.hashes.Count | Should -BeGreaterThan 0
        $json.hashes[0].sha256.Length | Should -Be 64
    }

    It 'has a build script' {
        Test-Path -LiteralPath (Join-Path $root 'tools\Build-Release.ps1') | Should -BeTrue
    }
}
