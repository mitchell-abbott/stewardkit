<#
.SYNOPSIS
    StewardKit zero-tap Windows installer (amd64 and arm64).

.DESCRIPTION
    Downloads the StewardKit Windows release archive and checksums.txt over
    TLS 1.2+, verifies the SHA-256 digest fail-closed, extracts stewardkit.exe,
    installs it atomically into InstallDir, and optionally updates User PATH.

.PARAMETER Version
    Release version to install (e.g. v1.0.0 or 1.0.0). Defaults to latest
    (or $env:STEWARDKIT_VERSION if set).

.PARAMETER InstallDir
    Destination directory for stewardkit.exe. Defaults to
    "$env:LOCALAPPDATA\Programs\stewardkit\bin" (or $env:STEWARDKIT_INSTALL_DIR).

.PARAMETER Repo
    GitHub repository in owner/name format. Defaults to "mitchell-abbott/stewardkit".

.PARAMETER NoPathUpdate
    Skip adding InstallDir to the User PATH environment variable.

.PARAMETER DryRun
    Resolve platform, version, and URLs without downloading or modifying disk.
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$InstallDir = "",
    [string]$Repo = "mitchell-abbott/stewardkit",
    [switch]$NoPathUpdate,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Enforce TLS 1.2+ on Windows PowerShell 5.1 and PowerShell 7+.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$RepoPattern = '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'
$SemVerPattern = '^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
$Sha256Pattern = '^[0-9a-fA-F]{64}$'

function Assert-ValidRepo {
    param([Parameter(Mandatory = $true)][string]$Value)
    if ($Value -notmatch $RepoPattern) {
        throw "Invalid -Repo value '$Value'. Expected owner/name using [A-Za-z0-9._-]."
    }
    $parts = $Value.Split('/')
    if ($parts.Length -ne 2 -or $parts[0] -eq '.' -or $parts[0] -eq '..' -or $parts[1] -eq '.' -or $parts[1] -eq '..') {
        throw "Invalid -Repo value '$Value'. Repository segments cannot be '.' or '..'."
    }
}

function Assert-ValidSemVer {
    param([Parameter(Mandatory = $true)][string]$Value)
    if ($Value -notmatch $SemVerPattern) {
        throw "Invalid release version '$Value'. Expected SemVer vX.Y.Z or X.Y.Z."
    }
}

function Get-WindowsArch {
    $osArch = $null
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        $osArch = $null
    }

    if (-not [string]::IsNullOrWhiteSpace($osArch)) {
        switch ($osArch.ToUpperInvariant()) {
            'ARM64' { return 'arm64' }
            'X64'   { return 'amd64' }
        }
    }

    $procArch = $env:PROCESSOR_ARCHITEW6432
    if ([string]::IsNullOrWhiteSpace($procArch)) {
        $procArch = $env:PROCESSOR_ARCHITECTURE
    }
    if (-not [string]::IsNullOrWhiteSpace($procArch)) {
        switch ($procArch.ToUpperInvariant()) {
            'ARM64' { return 'arm64' }
            'AMD64' { return 'amd64' }
        }
    }

    throw "Unsupported Windows architecture (OSArchitecture='$osArch', PROCESSOR_ARCHITECTURE='$procArch'). Supported: amd64, arm64."
}

function Resolve-LatestTag {
    param([Parameter(Mandatory = $true)][string]$Repository)
    $apiUrl = "https://api.github.com/repos/$Repository/releases/latest"
    $headers = @{
        'Accept'     = 'application/vnd.github+json'
        'User-Agent' = 'stewardkit-installer'
    }
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -UseBasicParsing
    if ($null -eq $release -or [string]::IsNullOrWhiteSpace($release.tag_name)) {
        throw "Failed to resolve latest release tag from $apiUrl."
    }
    return [string]$release.tag_name
}

function Get-ExpectedChecksum {
    param(
        [Parameter(Mandatory = $true)][string]$ChecksumsPath,
        [Parameter(Mandatory = $true)][string]$ArchiveName
    )
    $matchesFound = New-Object 'System.Collections.Generic.List[string]'
    foreach ($rawLine in (Get-Content -LiteralPath $ChecksumsPath -Encoding UTF8)) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        $tokens = $line -split '\s+', 2
        if ($tokens.Length -ne 2) {
            continue
        }
        $digest = $tokens[0].Trim()
        $fileName = $tokens[1].Trim()
        if ($fileName.StartsWith('*')) {
            $fileName = $fileName.Substring(1)
        }
        if ([string]::Equals($fileName, $ArchiveName, [StringComparison]::Ordinal)) {
            [void]$matchesFound.Add($digest)
        }
    }

    if ($matchesFound.Count -ne 1) {
        throw "Expected exactly 1 SHA-256 entry for '$ArchiveName' in checksums.txt, found $($matchesFound.Count)."
    }

    $expected = $matchesFound[0].ToLowerInvariant()
    if ($expected -notmatch $Sha256Pattern) {
        throw "Invalid SHA-256 digest format in checksums.txt for '$ArchiveName'."
    }
    return $expected
}

function Add-ToUserPath {
    param([Parameter(Mandatory = $true)][string]$Dir)
    $normalizedTarget = $Dir.Trim().TrimEnd('\')
    $currentUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @()
    if (-not [string]::IsNullOrEmpty($currentUserPath)) {
        $entries = $currentUserPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }

    $alreadyPresent = $false
    foreach ($entry in $entries) {
        if ([string]::Equals($entry.Trim().TrimEnd('\'), $normalizedTarget, [StringComparison]::OrdinalIgnoreCase)) {
            $alreadyPresent = $true
            break
        }
    }

    if (-not $alreadyPresent) {
        $newUserPath = if ([string]::IsNullOrEmpty($currentUserPath)) {
            $Dir
        } else {
            "$currentUserPath;$Dir"
        }
        [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
        Write-Host "Added '$Dir' to User PATH (restart your terminal for new shells)."
    }

    $procEntries = @()
    if (-not [string]::IsNullOrEmpty($env:PATH)) {
        $procEntries = $env:PATH.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }
    $inCurrentSession = $false
    foreach ($entry in $procEntries) {
        if ([string]::Equals($entry.Trim().TrimEnd('\'), $normalizedTarget, [StringComparison]::OrdinalIgnoreCase)) {
            $inCurrentSession = $true
            break
        }
    }
    if (-not $inCurrentSession) {
        $env:PATH = if ([string]::IsNullOrEmpty($env:PATH)) { $Dir } else { "$Dir;$env:PATH" }
    }
}

Assert-ValidRepo -Value $Repo

if ([string]::IsNullOrWhiteSpace($Version) -and -not [string]::IsNullOrWhiteSpace($env:STEWARDKIT_VERSION)) {
    $Version = $env:STEWARDKIT_VERSION
}
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:STEWARDKIT_INSTALL_DIR)) {
        $InstallDir = $env:STEWARDKIT_INSTALL_DIR
    } else {
        if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            throw "LOCALAPPDATA is unset; specify -InstallDir."
        }
        $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\stewardkit\bin"
    }
}

$Arch = Get-WindowsArch

$rawTag = if ([string]::IsNullOrWhiteSpace($Version) -or $Version.Equals('latest', [StringComparison]::OrdinalIgnoreCase)) {
    Resolve-LatestTag -Repository $Repo
} else {
    $Version.Trim()
}

Assert-ValidSemVer -Value $rawTag

$Ver = if ($rawTag.StartsWith('v')) { $rawTag.Substring(1) } else { $rawTag }
$Tag = "v$Ver"
$Archive = "stewardkit_${Ver}_windows_${Arch}.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$ArchiveUrl = "$BaseUrl/$Archive"
$ChecksumsUrl = "$BaseUrl/checksums.txt"
$DestPath = Join-Path $InstallDir "stewardkit.exe"

if ($DryRun) {
    Write-Host "dry-run: stewardkit installer plan"
    Write-Host "  repo:        $Repo"
    Write-Host "  platform:    windows/$Arch"
    Write-Host "  version:     $Tag"
    Write-Host "  archive:     $ArchiveUrl"
    Write-Host "  checksums:   $ChecksumsUrl"
    Write-Host "  install_dir: $InstallDir"
    Write-Host "  target:      $DestPath"
    return
}

$tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("stewardkit-install-" + [Guid]::NewGuid().ToString("N"))
$stagePath = $null

try {
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

    $archivePath = Join-Path $tmpDir $Archive
    $checksumsPath = Join-Path $tmpDir "checksums.txt"
    $extractDir = Join-Path $tmpDir "extract"

    $dlHeaders = @{ 'User-Agent' = 'stewardkit-installer' }
    Write-Host "Downloading stewardkit $Tag (windows/$Arch)..."
    Invoke-WebRequest -Uri $ArchiveUrl -OutFile $archivePath -Headers $dlHeaders -UseBasicParsing
    Invoke-WebRequest -Uri $ChecksumsUrl -OutFile $checksumsPath -Headers $dlHeaders -UseBasicParsing

    $expectedSha = Get-ExpectedChecksum -ChecksumsPath $checksumsPath -ArchiveName $Archive
    $actualSha = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not [string]::Equals($actualSha, $expectedSha, [StringComparison]::Ordinal)) {
        throw "SHA-256 verification failed for '$Archive' (expected $expectedSha, got $actualSha)."
    }
    Write-Host "SHA-256 verified: $Archive"

    Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force

    $extractedBin = Join-Path $extractDir "stewardkit.exe"
    if (-not (Test-Path -LiteralPath $extractedBin)) {
        throw "Archive '$Archive' did not contain top-level stewardkit.exe."
    }
    $binItem = Get-Item -LiteralPath $extractedBin -Force
    if ($binItem.PSIsContainer) {
        throw "Extracted stewardkit.exe is a directory; refusing to install."
    }
    if (($binItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Extracted stewardkit.exe is a symlink or reparse point; refusing to install."
    }

    if (-not (Test-Path -LiteralPath $InstallDir)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }
    $installDirItem = Get-Item -LiteralPath $InstallDir -Force
    if (-not $installDirItem.PSIsContainer) {
        throw "InstallDir '$InstallDir' exists and is not a directory."
    }
    if (Test-Path -LiteralPath $DestPath) {
        $existingDest = Get-Item -LiteralPath $DestPath -Force
        if ($existingDest.PSIsContainer) {
            throw "Destination path '$DestPath' is a directory; refusing to overwrite."
        }
    }

    $stagePath = Join-Path $InstallDir (".stewardkit.exe.tmp." + [Guid]::NewGuid().ToString("N"))
    Copy-Item -LiteralPath $extractedBin -Destination $stagePath -Force
    Move-Item -LiteralPath $stagePath -Destination $DestPath -Force
    $stagePath = $null

    if (-not $NoPathUpdate) {
        Add-ToUserPath -Dir $InstallDir
    }

    $installedVersion = & $DestPath --version
    if ($LASTEXITCODE -ne 0) {
        throw "Installed binary failed verification ('$DestPath --version' exited with $LASTEXITCODE)."
    }
    Write-Host "Installed $installedVersion to $DestPath"
} finally {
    if ($stagePath -and (Test-Path -LiteralPath $stagePath)) {
        Remove-Item -LiteralPath $stagePath -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
