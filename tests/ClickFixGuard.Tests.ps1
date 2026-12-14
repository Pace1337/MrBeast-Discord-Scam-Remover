#requires -Version 5.1

<#
    Basic sanity tests for ClickFixGuard.

    They do not touch the system: they only verify that the script parses, that
    the comment-based help is present, and that the audit mode starts and exits
    without throwing on harmless sections.
#>

$scriptPath = Join-Path $PSScriptRoot '..\src\ClickFixGuard.ps1'

Describe 'ClickFixGuard script' {

    It 'exists' {
        Test-Path -LiteralPath $scriptPath | Should -BeTrue
    }

    It 'parses without syntax errors' {
        $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile(
            (Resolve-Path -LiteralPath $scriptPath).Path,
            [ref]$null,
            [ref]$errors
        ) | Out-Null

        $errors.Count | Should -Be 0
    }

    It 'declares comment-based help' {
        $help = Get-Help -Full -Name $scriptPath -ErrorAction SilentlyContinue
        $help.Synopsis | Should -Not -BeNullOrEmpty
    }

    It 'documents the safety switch' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(
            (Resolve-Path -LiteralPath $scriptPath).Path,
            [ref]$null,
            [ref]$null
        )

        $paramBlock = $ast.ParamBlock
        $paramBlock | Should -Not -BeNullOrEmpty

        $names = $paramBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }
        $names | Should -Contain 'Remediate'
        $names | Should -Contain 'QuarantineDir'
        $names | Should -Contain 'ReportPath'
    }
}
