<#
.SYNOPSIS
  Exposes the canonical .claude/skills packages to Codex and Copilot.

.DESCRIPTION
  Generates small SKILL.md entry points in .agents/skills and .github/skills.
  The complete skill, including scripts and references, stays under .claude/skills.
  Ignored source skills get locally ignored entry points; their names and contents
  are never added to tracked repository files.
#>
[CmdletBinding()]
param([switch]$Check)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$sourceRoot = Join-Path $repoRoot '.claude/skills'
$destinations = @('.agents/skills', '.github/skills')
$utf8 = New-Object System.Text.UTF8Encoding($false)
$missing = 0
$count = 0
$excludePath = (& git -C $repoRoot rev-parse --git-path info/exclude).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Could not locate the local Git exclude file' }
if (-not [IO.Path]::IsPathRooted($excludePath)) { $excludePath = Join-Path $repoRoot $excludePath }

function Is-Ignored([string]$relativePath) {
    & git -C $repoRoot check-ignore -q -- $relativePath
    if ($LASTEXITCODE -gt 1) { throw "Could not check ignore status: $relativePath" }
    return $LASTEXITCODE -eq 0
}

function Add-LocalExclusion([string]$relativePath) {
    $rule = '/' + $relativePath.Replace('\', '/')
    $lines = if (Test-Path -LiteralPath $excludePath) { [IO.File]::ReadAllLines($excludePath) } else { @() }
    if ($lines -contains $rule) { return }
    [IO.Directory]::CreateDirectory((Split-Path $excludePath -Parent)) | Out-Null
    [IO.File]::AppendAllText($excludePath, "`n$rule`n", $utf8)
}

foreach ($sourceDir in Get-ChildItem -LiteralPath $sourceRoot -Directory) {
    $sourceFile = Join-Path $sourceDir.FullName 'SKILL.md'
    if (-not (Test-Path -LiteralPath $sourceFile)) { continue }
    $name = $sourceDir.Name
    $sourceRelative = ".claude/skills/$name/SKILL.md"
    $content = [IO.File]::ReadAllText($sourceFile)
    if ($content -notmatch '(?s)\A---\r?\n(.*?)\r?\n---\r?\n') {
        throw "Missing YAML frontmatter: $sourceRelative"
    }
    $frontmatter = $Matches[1] -replace "`r`n", "`n"
    if ($frontmatter -notmatch "(?m)^name: $([regex]::Escape($name))$") {
        throw "Skill name does not match directory: $sourceRelative"
    }
    $entry = "---`n$frontmatter`n---`n`n# $name`n`nRead the complete canonical skill at ``.claude/skills/$name/SKILL.md`` before acting. Follow its instructions and resolve its relative links, scripts, references, and assets from that canonical directory.`n"
    $ignored = Is-Ignored $sourceRelative
    foreach ($destination in $destinations) {
        $relative = "$destination/$name/SKILL.md"
        $target = Join-Path $repoRoot $relative
        if ($Check) {
            if (-not (Test-Path -LiteralPath $target) -or
                [IO.File]::ReadAllText($target) -cne $entry) {
                Write-Output "MISSING OR STALE: $relative"
                $missing++
            }
            if ($ignored -and -not (Is-Ignored $relative)) {
                Write-Output "PRIVATE ENTRY NOT IGNORED: $relative"
                $missing++
            }
        } else {
            if ($ignored) { Add-LocalExclusion $relative }
            $parent = Split-Path $target -Parent
            [IO.Directory]::CreateDirectory($parent) | Out-Null
            [IO.File]::WriteAllText($target, $entry, $utf8)
        }
    }
    $count++
}

if ($Check -and $missing -gt 0) { throw "$missing skill entry point checks failed" }
$verb = if ($Check) { 'Checked' } else { 'Synchronized' }
Write-Output "$verb $count canonical skills across $($destinations.Count) agent skill locations."
exit 0
