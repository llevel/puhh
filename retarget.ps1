[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Exe = "",
    [string]$Profile = "",
    [string]$Live = "",
    [int]$Level = 19,
    [switch]$SkipBuild,
    [switch]$NoTest
)

$ErrorActionPreference = "Stop"

$root = $PSScriptRoot
$toolsDir = Join-Path $PSScriptRoot "tools"

if ([string]::IsNullOrWhiteSpace($Exe)) {
    $Exe = (Read-Host "Path to decrypted Roblox EXE or payload.bin (file or folder)").Trim().Trim('"')
} else {
    $Exe = $Exe.Trim().Trim('"')
}

if ([string]::IsNullOrWhiteSpace($Exe) -or -not (Test-Path $Exe)) {
    throw "Path not found: $Exe"
}

$resolved = (Resolve-Path $Exe).Path
if (Test-Path $resolved -PathType Container) {
    $candidates = Get-ChildItem $resolved -Filter "*decrypted*.exe" | Sort-Object LastWriteTime -Descending
    if ($candidates.Count -eq 0) {
        $candidates = Get-ChildItem $resolved -Filter "*.exe" | Sort-Object LastWriteTime -Descending
    }
    if ($candidates.Count -eq 0) {
        $candidates = Get-ChildItem $resolved -Filter "*.bin" | Sort-Object LastWriteTime -Descending
    }
    if ($candidates.Count -eq 0) {
        throw "No .exe or .bin files found in folder: $resolved"
    }
    $exePath = $candidates[0].FullName
    Write-Host "info   using $exePath" -ForegroundColor DarkCyan
} else {
    $exePath = $resolved
}

Write-Host "==> [1/4] make_payload.py" -ForegroundColor Cyan
python (Join-Path $toolsDir "make_payload.py") $exePath --level $Level
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> [2/4] gen_profile_cpp.py" -ForegroundColor Cyan
$isBin = [System.IO.Path]::GetExtension($exePath).Equals(".bin", [System.StringComparison]::OrdinalIgnoreCase)
if ($isBin -and [string]::IsNullOrWhiteSpace($Profile)) {
    Write-Host "info   skipping gen_profile_cpp.py (raw .bin input; keeping existing profile.hpp)" -ForegroundColor DarkCyan
} else {
    $genArgs = @()
    if (-not [string]::IsNullOrWhiteSpace($Profile)) {
        $genArgs += (Resolve-Path $Profile.Trim().Trim('"')).Path
        if (-not $isBin) {
            $genArgs += "--exe"
            $genArgs += $exePath
        }
    } else {
        $genArgs += $exePath
    }
    if (-not [string]::IsNullOrWhiteSpace($Live)) {
        $liveResolved = (Resolve-Path $Live.Trim().Trim('"')).Path
        if (Test-Path $liveResolved -PathType Container) {
            $liveResolved = Join-Path $liveResolved "RobloxPlayerBeta.exe"
        }
        $genArgs += "--live"
        $genArgs += $liveResolved
    }
    python (Join-Path $toolsDir "gen_profile_cpp.py") @genArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "==> [3/4] validate.py (pre-build)" -ForegroundColor Cyan
python (Join-Path $toolsDir "validate.py")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $SkipBuild) {
    Write-Host "==> [4/4] build.ps1" -ForegroundColor Cyan
    $buildScript = Join-Path $root "build.ps1"
    & $buildScript -Clean
    if ($NoTest) {
        & $buildScript
    } else {
        & $buildScript -Test
    }

    Write-Host "==> validate.py (post-build)" -ForegroundColor Cyan
    python (Join-Path $toolsDir "validate.py")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "ok     retarget complete" -ForegroundColor Green
