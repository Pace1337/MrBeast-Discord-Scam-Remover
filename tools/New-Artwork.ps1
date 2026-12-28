<#
    Builds the pictures in docs\img from the drawings in tools\artwork.

    The drawings use normal <text>. A browser without the font would show a
    different one, so every letter becomes an outline here, stored once per
    picture. Runs in Windows PowerShell on Windows 10 or 11, which have both
    fonts.
#>
param(
    [string]$Source = (Join-Path $PSScriptRoot 'artwork'),
    [string]$Output = (Join-Path (Split-Path -Parent $PSScriptRoot) 'docs\img')
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationCore, WindowsBase
$plain = [Globalization.CultureInfo]::InvariantCulture
$space = 'http://www.w3.org/2000/svg'

function Get-Line {
    param([string]$Text, [string]$Font)

    $family = 'Segoe UI'
    $weight = [Windows.FontWeights]::Normal
    $width  = [Windows.FontStretches]::Normal
    switch ($Font) {
        'sign'   { $family = 'Bahnschrift'; $weight = [Windows.FontWeights]::Bold; $width = [Windows.FontStretches]::Condensed }
        'label'  { $family = 'Bahnschrift'; $weight = [Windows.FontWeights]::Bold }
        'strong' { $weight = [Windows.FontWeights]::SemiBold }
    }
    $face = [Windows.Media.Typeface]::new([Windows.Media.FontFamily]::new($family), [Windows.FontStyles]::Normal, $weight, $width)
    return [Windows.Media.FormattedText]::new($Text, $plain, 'LeftToRight', $face, 1000, [Windows.Media.Brushes]::Black, 1.0)
}

function Get-LetterPath {
    param([string]$Letter, [string]$Font)

    $line = Get-Line $Letter $Font
    $shape = [Windows.Media.PathGeometry]::CreateFromGeometry($line.BuildGeometry([Windows.Point]::new(0, 0 - $line.Baseline)))
    $data = $shape.Figures.ToString($plain)
    return [regex]::Replace($data, '-?\d+\.\d+', { param($number) [Math]::Round([double]::Parse($number.Value, $plain)).ToString($plain) })
}

New-Item -ItemType Directory -Path $Output -Force | Out-Null
foreach ($file in Get-ChildItem -LiteralPath $Source -Filter '*.svg') {
    $drawing = New-Object Xml.XmlDocument
    $drawing.PreserveWhitespace = $true
    $drawing.Load($file.FullName)
    $letters = [ordered]@{}
    $defs = $drawing.CreateElement('defs', $space)

    foreach ($text in @($drawing.GetElementsByTagName('text'))) {
        $font = $text.GetAttribute('data-font')
        $size = [double]::Parse($text.GetAttribute('font-size'), $plain)
        $left = [double]::Parse($text.GetAttribute('x'), $plain)
        $line = Get-Line $text.InnerText $font
        if ($text.GetAttribute('text-anchor') -eq 'middle') { $left -= $line.WidthIncludingTrailingWhitespace * $size / 2000 }

        $group = $drawing.CreateElement('g', $space)
        $group.SetAttribute('fill', $text.GetAttribute('fill'))
        $group.SetAttribute('transform', [string]::Format($plain, 'translate({0:0.##} {1}) scale({2})', $left, $text.GetAttribute('y'), ($size / 1000)))
        for ($index = 0; $index -lt $text.InnerText.Length; $index++) {
            $letter = $text.InnerText.Substring($index, 1)
            if ($letter -eq ' ') { continue }
            $key = $font + [int][char]$letter
            if (-not $letters.Contains($key)) {
                $letters[$key] = 'l' + $letters.Count
                $path = $drawing.CreateElement('path', $space)
                $path.SetAttribute('id', $letters[$key])
                $path.SetAttribute('d', (Get-LetterPath $letter $font))
                [void]$defs.AppendChild($path)
            }
            # The position comes from the whole line, so kerning is kept.
            $offset = $line.BuildHighlightGeometry([Windows.Point]::new(0, 0), $index, 1).Bounds.X
            $use = $drawing.CreateElement('use', $space)
            $use.SetAttribute('href', '#' + $letters[$key])
            $use.SetAttribute('x', [Math]::Round($offset).ToString($plain))
            [void]$group.AppendChild($use)
        }
        [void]$text.ParentNode.ReplaceChild($group, $text)
    }

    if ($letters.Count -gt 0) { [void]$drawing.DocumentElement.InsertAfter($defs, $drawing.DocumentElement.FirstChild) }
    $target = Join-Path $Output $file.Name
    [IO.File]::WriteAllText($target, ($drawing.OuterXml -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding($false)))
    Write-Host ('{0,-14} {1,6:N1} KB' -f $file.Name, ((Get-Item -LiteralPath $target).Length / 1KB))
}
