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

# Enforce TLS 1.2+ strictly on Windows PowerShell 5.1 (never OR with legacy protocols).
$tlsProtocol = [Net.SecurityProtocolType]::Tls12
if ([Enum]::IsDefined([Net.SecurityProtocolType], 'Tls13')) {
    $tlsProtocol = $tlsProtocol -bor [Net.SecurityProtocolType]::Tls13
}
[Net.ServicePointManager]::SecurityProtocol = $tlsProtocol

$RepoPattern = '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\z'
$SemVerPattern = '^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z'
$Sha256Pattern = '^[0-9a-f]{64}\z'
$MaxTextResponseBytes = 1048576

function Assert-ValidRepo {
    param([Parameter(Mandatory = $true)][string]$Value)
    if ($Value -cnotmatch $RepoPattern) {
        throw "Invalid -Repo value '$Value'. Expected owner/name using [A-Za-z0-9._-]."
    }
    $parts = $Value.Split('/')
    if ($parts.Length -ne 2 -or $parts[0] -eq '.' -or $parts[0] -eq '..' -or $parts[1] -eq '.' -or $parts[1] -eq '..') {
        throw "Invalid -Repo value '$Value'. Repository segments cannot be '.' or '..'."
    }
}

function Assert-ValidSemVer {
    param([Parameter(Mandatory = $true)][string]$Value)
    if ($Value -cnotmatch $SemVerPattern) {
        throw "Invalid release version '$Value'. Expected SemVer vX.Y.Z or X.Y.Z."
    }
}

function Assert-HttpsUri {
    param([Parameter(Mandatory = $true)][string]$Url)
    $parsed = $null
    if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$parsed)) {
        throw "Invalid URL '$Url'."
    }
    if ($parsed.Scheme -cne 'https') {
        throw "Refusing non-HTTPS URL '$($parsed.AbsoluteUri)'."
    }
    return $parsed
}

function Resolve-HttpsRedirectUri {
    param(
        [Parameter(Mandatory = $true)][System.Uri]$BaseUri,
        [Parameter(Mandatory = $false)]$LocationHeader
    )
    if ($null -eq $LocationHeader) {
        return @{ Outcome = 'Fatal'; Error = "HTTP redirect missing Location header from '$($BaseUri.AbsoluteUri)'." }
    }
    $locStr = if ($LocationHeader -is [System.Uri]) {
        $LocationHeader.OriginalString
    } else {
        [string]$LocationHeader
    }
    if ([string]::IsNullOrWhiteSpace($locStr)) {
        return @{ Outcome = 'Fatal'; Error = "HTTP redirect contained an empty Location header from '$($BaseUri.AbsoluteUri)'." }
    }
    $nextUri = $null
    if (-not [System.Uri]::TryCreate($BaseUri, $locStr, [ref]$nextUri)) {
        return @{ Outcome = 'Fatal'; Error = "HTTP redirect contained an invalid Location '$locStr' from '$($BaseUri.AbsoluteUri)'." }
    }
    if ($nextUri.Scheme -cne 'https') {
        return @{ Outcome = 'Fatal'; Error = "Refusing non-HTTPS redirect from '$($BaseUri.AbsoluteUri)' to '$($nextUri.AbsoluteUri)'." }
    }
    return @{ Outcome = 'OK'; Uri = $nextUri }
}

function Get-UnwrappedException {
    param([Parameter(Mandatory = $true)][System.Exception]$Exception)
    $cur = $Exception
    $depth = 0
    while ($null -ne $cur.InnerException -and $depth -lt 16 -and (
        $cur -is [System.Management.Automation.MethodInvocationException] -or
        $cur -is [System.Reflection.TargetInvocationException] -or
        $cur -is [System.AggregateException]
    )) {
        $cur = $cur.InnerException
        $depth++
    }
    return $cur
}

function Test-TransientHttpException {
    param([Parameter(Mandatory = $true)][System.Exception]$Exception)
    $queue = New-Object 'System.Collections.Generic.Queue[System.Exception]'
    $queue.Enqueue($Exception)
    $visited = 0
    while ($queue.Count -gt 0 -and $visited -lt 32) {
        $cur = $queue.Dequeue()
        $visited++
        if ($null -eq $cur) {
            continue
        }
        $typeName = $cur.GetType().FullName
        if ($typeName -eq 'System.Net.Http.HttpRequestException' -or
            $typeName -eq 'System.Threading.Tasks.TaskCanceledException' -or
            $typeName -eq 'System.OperationCanceledException' -or
            $typeName -eq 'System.TimeoutException' -or
            ($cur -is [System.Net.WebException]) -or
            ($cur -is [System.IO.IOException])) {
            return $true
        }
        if ($cur -is [System.AggregateException] -and $null -ne $cur.InnerExceptions -and $cur.InnerExceptions.Count -gt 0) {
            foreach ($inner in $cur.InnerExceptions) {
                if ($null -ne $inner) {
                    $queue.Enqueue($inner)
                }
            }
        } elseif ($null -ne $cur.InnerException) {
            $queue.Enqueue($cur.InnerException)
        }
    }
    return $false
}

function Invoke-HttpsRequestOnce {
    param(
        [Parameter(Mandatory = $true)][System.Uri]$InitialUri,
        [string]$Method = 'GET',
        [hashtable]$Headers = @{},
        [string]$OutFile = "",
        [int]$TimeoutSec = 30,
        [int]$MaxRedirects = 5,
        [int]$MaxTextBytes = $MaxTextResponseBytes,
        [string]$MatchRedirectPrefix = ""
    )

    if ($Method -cne 'GET' -and $Method -cne 'HEAD') {
        throw "Unsupported HTTP method '$Method'."
    }

    $currentUri = $InitialUri

    if ($PSVersionTable.PSVersion.Major -ge 7) {
        $handler = $null
        $client = $null
        $cts = $null
        try {
            $handler = New-Object System.Net.Http.HttpClientHandler
            $handler.AllowAutoRedirect = $false
            $sslProtocols = [System.Security.Authentication.SslProtocols]::Tls12
            if ([Enum]::IsDefined([System.Security.Authentication.SslProtocols], 'Tls13')) {
                $sslProtocols = $sslProtocols -bor [System.Security.Authentication.SslProtocols]::Tls13
            }
            $handler.SslProtocols = $sslProtocols

            $client = New-Object System.Net.Http.HttpClient($handler)
            $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
            $cts = New-Object System.Threading.CancellationTokenSource([TimeSpan]::FromSeconds($TimeoutSec))

            $httpMethod = New-Object System.Net.Http.HttpMethod($Method)
            $headersReadOption = [Enum]::Parse(('System.Net.Http.HttpCompletionOption' -as [type]), 'ResponseHeadersRead')

            for ($hop = 0; $hop -le $MaxRedirects; $hop++) {
                $request = $null
                $response = $null
                try {
                    $request = New-Object System.Net.Http.HttpRequestMessage($httpMethod, $currentUri)
                    foreach ($kv in $Headers.GetEnumerator()) {
                        [void]$request.Headers.TryAddWithoutValidation([string]$kv.Key, [string]$kv.Value)
                    }

                    $response = $client.SendAsync(
                        $request,
                        $headersReadOption,
                        $cts.Token
                    ).GetAwaiter().GetResult()
                    $statusCode = [int]$response.StatusCode

                    if ($statusCode -eq 301 -or $statusCode -eq 302 -or $statusCode -eq 303 -or $statusCode -eq 307 -or $statusCode -eq 308) {
                        $resolved = Resolve-HttpsRedirectUri -BaseUri $currentUri -LocationHeader $response.Headers.Location
                        if ($resolved.Outcome -ne 'OK') {
                            return $resolved
                        }
                        if (-not [string]::IsNullOrEmpty($MatchRedirectPrefix) -and
                            $resolved.Uri.AbsoluteUri.StartsWith($MatchRedirectPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                            return @{ Outcome = 'OK'; Text = ''; FinalUri = $resolved.Uri }
                        }
                        if ($hop -ge $MaxRedirects) {
                            return @{ Outcome = 'Fatal'; Error = "Exceeded maximum redirect limit ($MaxRedirects) for '$($InitialUri.AbsoluteUri)'." }
                        }
                        $currentUri = $resolved.Uri
                        continue
                    }

                    if ($statusCode -ge 200 -and $statusCode -lt 300) {
                        if ($Method -ceq 'HEAD') {
                            return @{ Outcome = 'OK'; Text = ''; FinalUri = $currentUri }
                        }
                        if (-not [string]::IsNullOrEmpty($OutFile)) {
                            $inStream = $null
                            $outStream = $null
                            try {
                                $inStream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                                $outStream = [System.IO.File]::Open(
                                    $OutFile,
                                    [System.IO.FileMode]::Create,
                                    [System.IO.FileAccess]::Write,
                                    [System.IO.FileShare]::None
                                )
                                $inStream.CopyToAsync($outStream, 81920, $cts.Token).GetAwaiter().GetResult()
                                $outStream.Flush()
                            } finally {
                                if ($null -ne $outStream) { $outStream.Dispose() }
                                if ($null -ne $inStream) { $inStream.Dispose() }
                            }
                            return @{ Outcome = 'OK'; Text = ''; FinalUri = $currentUri }
                        }
                        if ($null -ne $response.Content -and
                            $null -ne $response.Content.Headers -and
                            $null -ne $response.Content.Headers.ContentLength -and
                            $response.Content.Headers.ContentLength -gt $MaxTextBytes) {
                            return @{ Outcome = 'Fatal'; Error = "HTTP text response from '$($currentUri.AbsoluteUri)' exceeded maximum allowed size ($MaxTextBytes bytes)." }
                        }
                        $inStream = $null
                        $memStream = $null
                        $reader = $null
                        try {
                            $inStream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                            $memStream = New-Object System.IO.MemoryStream
                            $buffer = New-Object byte[] 16384
                            [long]$totalRead = 0
                            while ($true) {
                                $bytesRead = $inStream.ReadAsync($buffer, 0, $buffer.Length, $cts.Token).GetAwaiter().GetResult()
                                if ($bytesRead -le 0) {
                                    break
                                }
                                $totalRead = $totalRead + $bytesRead
                                if ($totalRead -gt $MaxTextBytes) {
                                    return @{ Outcome = 'Fatal'; Error = "HTTP text response from '$($currentUri.AbsoluteUri)' exceeded maximum allowed size ($MaxTextBytes bytes)." }
                                }
                                $memStream.Write($buffer, 0, $bytesRead)
                            }
                            $memStream.Position = 0
                            $reader = New-Object System.IO.StreamReader($memStream, [System.Text.Encoding]::UTF8, $true, 1024, $true)
                            $text = $reader.ReadToEnd()
                            return @{ Outcome = 'OK'; Text = $text; FinalUri = $currentUri }
                        } finally {
                            if ($null -ne $reader) { $reader.Dispose() }
                            if ($null -ne $memStream) { $memStream.Dispose() }
                            if ($null -ne $inStream) { $inStream.Dispose() }
                        }
                    }

                    if ($statusCode -ge 500 -and $statusCode -le 599) {
                        return @{ Outcome = 'Retry'; Error = "HTTP $statusCode from '$($currentUri.AbsoluteUri)'." }
                    }
                    return @{ Outcome = 'Fatal'; Error = "HTTP $statusCode from '$($currentUri.AbsoluteUri)'." }
                } catch {
                    if (Test-TransientHttpException -Exception $_.Exception) {
                        $unwrapped = Get-UnwrappedException -Exception $_.Exception
                        return @{ Outcome = 'Retry'; Error = "Network error requesting '$($currentUri.AbsoluteUri)': $($unwrapped.Message)" }
                    }
                    throw
                } finally {
                    if ($null -ne $response) { $response.Dispose() }
                    if ($null -ne $request) { $request.Dispose() }
                }
            }
        } finally {
            if ($null -ne $cts) { $cts.Dispose() }
            if ($null -ne $client) { $client.Dispose() }
            if ($null -ne $handler) { $handler.Dispose() }
        }
        return @{ Outcome = 'Fatal'; Error = "Exceeded maximum redirect limit ($MaxRedirects) for '$($InitialUri.AbsoluteUri)'." }
    }

    # Windows PowerShell 5.1 (.NET Framework HttpWebRequest with explicit TLS 1.2+ and manual HTTPS redirects).
    for ($hop = 0; $hop -le $MaxRedirects; $hop++) {
        $resp = $null
        try {
            $req = [System.Net.HttpWebRequest]([System.Net.WebRequest]::Create($currentUri))
            $req.Method = $Method
            $req.AllowAutoRedirect = $false
            $req.Timeout = $TimeoutSec * 1000
            $req.ReadWriteTimeout = $TimeoutSec * 1000
            foreach ($kv in $Headers.GetEnumerator()) {
                $hdrName = [string]$kv.Key
                $hdrValue = [string]$kv.Value
                if ($hdrName -ieq 'User-Agent') {
                    $req.UserAgent = $hdrValue
                } elseif ($hdrName -ieq 'Accept') {
                    $req.Accept = $hdrValue
                } else {
                    [void]$req.Headers.Add($hdrName, $hdrValue)
                }
            }

            try {
                $resp = [System.Net.HttpWebResponse]$req.GetResponse()
            } catch [System.Net.WebException] {
                $webEx = Get-UnwrappedException -Exception $_.Exception
                if ($webEx -is [System.Net.WebException] -and $null -ne $webEx.Response -and $webEx.Response -is [System.Net.HttpWebResponse]) {
                    $resp = [System.Net.HttpWebResponse]$webEx.Response
                } else {
                    return @{ Outcome = 'Retry'; Error = "Network error requesting '$($currentUri.AbsoluteUri)': $($webEx.Message)" }
                }
            }

            $statusCode = [int]$resp.StatusCode
            if ($statusCode -eq 301 -or $statusCode -eq 302 -or $statusCode -eq 303 -or $statusCode -eq 307 -or $statusCode -eq 308) {
                $resolved = Resolve-HttpsRedirectUri -BaseUri $currentUri -LocationHeader $resp.Headers['Location']
                if ($resolved.Outcome -ne 'OK') {
                    return $resolved
                }
                if (-not [string]::IsNullOrEmpty($MatchRedirectPrefix) -and
                    $resolved.Uri.AbsoluteUri.StartsWith($MatchRedirectPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                    return @{ Outcome = 'OK'; Text = ''; FinalUri = $resolved.Uri }
                }
                if ($hop -ge $MaxRedirects) {
                    return @{ Outcome = 'Fatal'; Error = "Exceeded maximum redirect limit ($MaxRedirects) for '$($InitialUri.AbsoluteUri)'." }
                }
                $currentUri = $resolved.Uri
                continue
            }

            if ($statusCode -ge 200 -and $statusCode -lt 300) {
                if ($Method -ceq 'HEAD') {
                    return @{ Outcome = 'OK'; Text = ''; FinalUri = $currentUri }
                }
                $respStream = $null
                try {
                    $respStream = $resp.GetResponseStream()
                    if (-not [string]::IsNullOrEmpty($OutFile)) {
                        $outStream = $null
                        try {
                            $outStream = [System.IO.File]::Open(
                                $OutFile,
                                [System.IO.FileMode]::Create,
                                [System.IO.FileAccess]::Write,
                                [System.IO.FileShare]::None
                            )
                            $respStream.CopyTo($outStream)
                            $outStream.Flush()
                        } finally {
                            if ($null -ne $outStream) { $outStream.Dispose() }
                        }
                        return @{ Outcome = 'OK'; Text = ''; FinalUri = $currentUri }
                    }
                    if ($resp.ContentLength -gt $MaxTextBytes) {
                        return @{ Outcome = 'Fatal'; Error = "HTTP text response from '$($currentUri.AbsoluteUri)' exceeded maximum allowed size ($MaxTextBytes bytes)." }
                    }
                    $memStream = $null
                    $reader = $null
                    try {
                        $memStream = New-Object System.IO.MemoryStream
                        $buffer = New-Object byte[] 16384
                        [long]$totalRead = 0
                        while ($true) {
                            $bytesRead = $respStream.Read($buffer, 0, $buffer.Length)
                            if ($bytesRead -le 0) {
                                break
                            }
                            $totalRead = $totalRead + $bytesRead
                            if ($totalRead -gt $MaxTextBytes) {
                                return @{ Outcome = 'Fatal'; Error = "HTTP text response from '$($currentUri.AbsoluteUri)' exceeded maximum allowed size ($MaxTextBytes bytes)." }
                            }
                            $memStream.Write($buffer, 0, $bytesRead)
                        }
                        $memStream.Position = 0
                        $reader = New-Object System.IO.StreamReader($memStream, [System.Text.Encoding]::UTF8, $true, 1024, $true)
                        $text = $reader.ReadToEnd()
                        return @{ Outcome = 'OK'; Text = $text; FinalUri = $currentUri }
                    } finally {
                        if ($null -ne $reader) { $reader.Dispose() }
                        if ($null -ne $memStream) { $memStream.Dispose() }
                    }
                } finally {
                    if ($null -ne $respStream) { $respStream.Dispose() }
                }
            }

            if ($statusCode -ge 500 -and $statusCode -le 599) {
                return @{ Outcome = 'Retry'; Error = "HTTP $statusCode from '$($currentUri.AbsoluteUri)'." }
            }
            return @{ Outcome = 'Fatal'; Error = "HTTP $statusCode from '$($currentUri.AbsoluteUri)'." }
        } catch [System.IO.IOException], [System.Net.WebException], [System.TimeoutException] {
            $unwrapped = Get-UnwrappedException -Exception $_.Exception
            return @{ Outcome = 'Retry'; Error = "Network error requesting '$($currentUri.AbsoluteUri)': $($unwrapped.Message)" }
        } finally {
            if ($null -ne $resp) { $resp.Dispose() }
        }
    }

    return @{ Outcome = 'Fatal'; Error = "Exceeded maximum redirect limit ($MaxRedirects) for '$($InitialUri.AbsoluteUri)'." }
}

function Invoke-HttpsRequest {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [string]$Method = 'GET',
        [hashtable]$Headers = @{},
        [string]$OutFile = "",
        [int]$TimeoutSec = 30,
        [int]$MaxAttempts = 3,
        [int]$RetryDelaySec = 2,
        [string]$MatchRedirectPrefix = "",
        [switch]$ReturnFinalUri
    )

    $initialUri = Assert-HttpsUri -Url $Uri
    $lastError = "Request to '$Uri' failed."

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $result = Invoke-HttpsRequestOnce `
            -InitialUri $initialUri `
            -Method $Method `
            -Headers $Headers `
            -OutFile $OutFile `
            -TimeoutSec $TimeoutSec `
            -MatchRedirectPrefix $MatchRedirectPrefix
        if ($result.Outcome -ceq 'OK') {
            if ($ReturnFinalUri) {
                return $result.FinalUri
            }
            return $result.Text
        }

        if (-not [string]::IsNullOrEmpty($OutFile) -and (Test-Path -LiteralPath $OutFile)) {
            Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
        }

        $lastError = $result.Error
        if ($result.Outcome -ceq 'Fatal' -or $attempt -ge $MaxAttempts) {
            throw $lastError
        }
        Start-Sleep -Seconds $RetryDelaySec
    }

    throw $lastError
}

function Invoke-HttpsHeadRedirectUri {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [hashtable]$Headers = @{},
        [string]$MatchRedirectPrefix = "",
        [int]$TimeoutSec = 30,
        [int]$MaxAttempts = 3,
        [int]$RetryDelaySec = 2
    )
    return Invoke-HttpsRequest `
        -Uri $Uri `
        -Method 'HEAD' `
        -Headers $Headers `
        -MatchRedirectPrefix $MatchRedirectPrefix `
        -ReturnFinalUri `
        -TimeoutSec $TimeoutSec `
        -MaxAttempts $MaxAttempts `
        -RetryDelaySec $RetryDelaySec
}

function Invoke-HttpsGetText {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [hashtable]$Headers = @{},
        [int]$TimeoutSec = 30,
        [int]$MaxAttempts = 3,
        [int]$RetryDelaySec = 2
    )
    return Invoke-HttpsRequest -Uri $Uri -Headers $Headers -TimeoutSec $TimeoutSec -MaxAttempts $MaxAttempts -RetryDelaySec $RetryDelaySec
}

function Invoke-HttpsDownloadFile {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [hashtable]$Headers = @{},
        [int]$TimeoutSec = 120,
        [int]$MaxAttempts = 3,
        [int]$RetryDelaySec = 2
    )
    [void](Invoke-HttpsRequest -Uri $Uri -Headers $Headers -OutFile $OutFile -TimeoutSec $TimeoutSec -MaxAttempts $MaxAttempts -RetryDelaySec $RetryDelaySec)
}

function Expand-StewardKitBinary {
    param(
        [Parameter(Mandatory = $true)][string]$ArchivePath,
        [Parameter(Mandatory = $true)][string]$DestinationPath
    )

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
        $matchedEntries = New-Object 'System.Collections.Generic.List[System.IO.Compression.ZipArchiveEntry]'

        foreach ($entry in $zip.Entries) {
            $fullName = $entry.FullName
            if ([string]::IsNullOrEmpty($fullName) -or $fullName.IndexOf([char]0) -ge 0) {
                throw "Archive contains an entry with an invalid empty or NUL path; refusing to extract."
            }
            if ($fullName.Contains('..') -or $fullName.StartsWith('/') -or $fullName.StartsWith('\') -or $fullName.Contains(':')) {
                throw "Archive contains unsafe entry path '$fullName'; refusing to extract."
            }

            $isDir = $fullName.EndsWith('/') -or $fullName.EndsWith('\') -or [string]::IsNullOrEmpty($entry.Name)
            if ($fullName -ceq 'stewardkit.exe') {
                if ($isDir -or $entry.Length -le 0) {
                    throw "Archive entry 'stewardkit.exe' is a directory or empty; refusing to install."
                }
                [void]$matchedEntries.Add($entry)
            }
        }

        if ($matchedEntries.Count -ne 1) {
            throw "Expected exactly 1 top-level 'stewardkit.exe' entry in archive, found $($matchedEntries.Count)."
        }

        $targetEntry = $matchedEntries[0]
        $inStream = $null
        $outStream = $null
        try {
            $inStream = $targetEntry.Open()
            $outStream = [System.IO.File]::Open(
                $DestinationPath,
                [System.IO.FileMode]::CreateNew,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::None
            )
            $inStream.CopyTo($outStream)
            $outStream.Flush()
        } finally {
            if ($null -ne $outStream) { $outStream.Dispose() }
            if ($null -ne $inStream) { $inStream.Dispose() }
        }
    } finally {
        if ($null -ne $zip) { $zip.Dispose() }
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
    $apiHeaders = @{
        'Accept'     = 'application/vnd.github+json'
        'User-Agent' = 'stewardkit-installer'
    }
    $apiError = $null
    try {
        $body = Invoke-HttpsGetText -Uri $apiUrl -Headers $apiHeaders -TimeoutSec 30
        $release = $body | ConvertFrom-Json
        if ($null -ne $release) {
            $tagProp = $release.PSObject.Properties['tag_name']
            if ($null -ne $tagProp -and -not [string]::IsNullOrWhiteSpace([string]$tagProp.Value)) {
                return ([string]$tagProp.Value).Trim()
            }
        }
    } catch {
        $apiError = $_.Exception.Message
    }

    # Fallback to HEAD redirect resolution on github.com when GitHub API is rate-limited or unavailable.
    $latestUrl = "https://github.com/$Repository/releases/latest"
    $tagPrefix = "https://github.com/$Repository/releases/tag/"
    $expectedPathPrefix = "/$Repository/releases/tag/"
    $headHeaders = @{ 'User-Agent' = 'stewardkit-installer' }
    try {
        $resolvedUri = Invoke-HttpsHeadRedirectUri `
            -Uri $latestUrl `
            -Headers $headHeaders `
            -MatchRedirectPrefix $tagPrefix `
            -TimeoutSec 30
        if ($null -ne $resolvedUri -and
            $resolvedUri.Scheme -ceq 'https' -and
            $resolvedUri.Host -ieq 'github.com' -and
            $resolvedUri.IsDefaultPort -and
            $resolvedUri.AbsolutePath.StartsWith($expectedPathPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            $candidate = $resolvedUri.AbsolutePath.Substring($expectedPathPrefix.Length)
            if (-not [string]::IsNullOrWhiteSpace($candidate) -and ($candidate -cmatch $SemVerPattern)) {
                return $candidate
            }
        }
    } catch {
        if ([string]::IsNullOrWhiteSpace($apiError)) {
            $apiError = $_.Exception.Message
        } else {
            $apiError = "$apiError; redirect fallback failed: $($_.Exception.Message)"
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($apiError)) {
        throw "Failed to resolve latest release tag from $Repository ($apiError)."
    }
    throw "Failed to resolve latest release tag from $Repository."
}

function Get-ExpectedChecksum {
    param(
        [Parameter(Mandatory = $true)][string]$ChecksumsPath,
        [Parameter(Mandatory = $true)][string]$ArchiveName
    )
    $matchesFound = New-Object 'System.Collections.Generic.List[string]'
    $rawLines = Get-Content -LiteralPath $ChecksumsPath -Encoding UTF8
    if ($null -ne $rawLines) {
        foreach ($rawLine in $rawLines) {
            if ([string]::IsNullOrWhiteSpace($rawLine)) {
                continue
            }
            $line = $rawLine.Trim()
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
    }

    if ($matchesFound.Count -ne 1) {
        throw "Expected exactly 1 SHA-256 entry for '$ArchiveName' in checksums.txt, found $($matchesFound.Count)."
    }

    $expected = $matchesFound[0].ToLowerInvariant()
    if ($expected -cnotmatch $Sha256Pattern) {
        throw "Invalid SHA-256 digest format in checksums.txt for '$ArchiveName'."
    }
    return $expected
}

function Resolve-InstallDir {
    param([Parameter(Mandatory = $true)][AllowNull()][AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "Invalid -InstallDir value: path must not be empty or whitespace."
    }
    if ($Value.IndexOf([char]0) -ge 0 -or $Value -match '[\x00-\x1F;]') {
        throw "Invalid -InstallDir value: path must not contain NUL, control characters, or ';'."
    }
    $trimmed = $Value.Trim()
    $basePath = $null
    if ($null -ne $ExecutionContext -and $null -ne $ExecutionContext.SessionState -and $null -ne $ExecutionContext.SessionState.Path) {
        $fsLoc = $ExecutionContext.SessionState.Path.CurrentFileSystemLocation
        if ($null -ne $fsLoc -and -not [string]::IsNullOrWhiteSpace($fsLoc.ProviderPath)) {
            $basePath = $fsLoc.ProviderPath
        }
    }
    try {
        $candidate = if (-not [System.IO.Path]::IsPathRooted($trimmed) -and -not [string]::IsNullOrWhiteSpace($basePath)) {
            [System.IO.Path]::Combine($basePath, $trimmed)
        } else {
            $trimmed
        }
        $canonical = [System.IO.Path]::GetFullPath($candidate)
    } catch {
        throw "Invalid -InstallDir value '$trimmed': $($_.Exception.Message)"
    }
    if ([string]::IsNullOrWhiteSpace($canonical) -or $canonical.IndexOf([char]0) -ge 0 -or $canonical -match '[\x00-\x1F;]' -or -not [System.IO.Path]::IsPathRooted($canonical)) {
        throw "Invalid resolved -InstallDir path: '$canonical'."
    }
    return $canonical
}

function Add-ToUserPath {
    param([Parameter(Mandatory = $true)][AllowNull()][AllowEmptyString()][string]$Dir)
    if ([string]::IsNullOrWhiteSpace($Dir)) {
        throw "Refusing to update PATH: target directory must not be empty or whitespace."
    }
    if ($Dir.IndexOf([char]0) -ge 0 -or $Dir -match '[\x00-\x1F;]') {
        throw "Refusing to update PATH: target directory must not contain NUL, control characters, or ';'."
    }
    $Dir = $Dir.Trim()
    if (-not [System.IO.Path]::IsPathRooted($Dir)) {
        throw "Refusing to update PATH: target directory '$Dir' must be a rooted path."
    }
    $normalizedTarget = $Dir.TrimEnd('\')
    $currentUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $alreadyPresent = $false
    if (-not [string]::IsNullOrEmpty($currentUserPath)) {
        $entries = $currentUserPath.Split([char[]]@(';'), [System.StringSplitOptions]::RemoveEmptyEntries)
        foreach ($entry in $entries) {
            if ([string]::IsNullOrWhiteSpace($entry)) {
                continue
            }
            if ([string]::Equals($entry.Trim().TrimEnd('\'), $normalizedTarget, [StringComparison]::OrdinalIgnoreCase)) {
                $alreadyPresent = $true
                break
            }
        }
    }

    if (-not $alreadyPresent) {
        $trimmedUserPath = if ([string]::IsNullOrWhiteSpace($currentUserPath)) {
            ""
        } else {
            $currentUserPath.TrimEnd(';')
        }
        $newUserPath = if ([string]::IsNullOrEmpty($trimmedUserPath)) {
            $Dir
        } else {
            "$trimmedUserPath;$Dir"
        }
        [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
        Write-Host "Added '$Dir' to User PATH (restart your terminal for new shells)."
    }

    $inCurrentSession = $false
    if (-not [string]::IsNullOrEmpty($env:PATH)) {
        $procEntries = $env:PATH.Split([char[]]@(';'), [System.StringSplitOptions]::RemoveEmptyEntries)
        foreach ($entry in $procEntries) {
            if ([string]::IsNullOrWhiteSpace($entry)) {
                continue
            }
            if ([string]::Equals($entry.Trim().TrimEnd('\'), $normalizedTarget, [StringComparison]::OrdinalIgnoreCase)) {
                $inCurrentSession = $true
                break
            }
        }
    }
    if (-not $inCurrentSession) {
        $trimmedProcPath = if ([string]::IsNullOrWhiteSpace($env:PATH)) {
            ""
        } else {
            $env:PATH.TrimEnd(';')
        }
        $env:PATH = if ([string]::IsNullOrEmpty($trimmedProcPath)) { $Dir } else { "$trimmedProcPath;$Dir" }
    }
}

$prevProgress = $ProgressPreference
$tmpDir = $null
$stagePath = $null

try {
    $ProgressPreference = 'SilentlyContinue'

    Assert-ValidRepo -Value $Repo

    if ([string]::IsNullOrWhiteSpace($Version) -and -not [string]::IsNullOrWhiteSpace($env:STEWARDKIT_VERSION)) {
        $Version = $env:STEWARDKIT_VERSION
    }
    if ([string]::IsNullOrEmpty($InstallDir) -and -not $PSBoundParameters.ContainsKey('InstallDir')) {
        if (-not [string]::IsNullOrEmpty($env:STEWARDKIT_INSTALL_DIR)) {
            $InstallDir = $env:STEWARDKIT_INSTALL_DIR
        } else {
            if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
                throw "LOCALAPPDATA is unset; specify -InstallDir."
            }
            $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\stewardkit\bin"
        }
    }
    $InstallDir = Resolve-InstallDir -Value $InstallDir

    $Arch = Get-WindowsArch

    $rawTag = if ([string]::IsNullOrWhiteSpace($Version) -or $Version.Equals('latest', [StringComparison]::OrdinalIgnoreCase)) {
        Resolve-LatestTag -Repository $Repo
    } else {
        $Version.Trim()
    }

    Assert-ValidSemVer -Value $rawTag

    $Ver = if ($rawTag.StartsWith('v', [StringComparison]::Ordinal)) { $rawTag.Substring(1) } else { $rawTag }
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
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

    $archivePath = Join-Path $tmpDir $Archive
    $checksumsPath = Join-Path $tmpDir "checksums.txt"
    $extractDir = Join-Path $tmpDir "extract"

    $dlHeaders = @{ 'User-Agent' = 'stewardkit-installer' }
    Write-Host "Downloading stewardkit $Tag (windows/$Arch)..."
    Invoke-HttpsDownloadFile -Uri $ArchiveUrl -OutFile $archivePath -Headers $dlHeaders -TimeoutSec 120
    Invoke-HttpsDownloadFile -Uri $ChecksumsUrl -OutFile $checksumsPath -Headers $dlHeaders -TimeoutSec 30

    $expectedSha = Get-ExpectedChecksum -ChecksumsPath $checksumsPath -ArchiveName $Archive
    $actualSha = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not [string]::Equals($actualSha, $expectedSha, [StringComparison]::Ordinal)) {
        throw "SHA-256 verification failed for '$Archive' (expected $expectedSha, got $actualSha)."
    }
    Write-Host "SHA-256 verified: $Archive"

    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    $extractedBin = Join-Path $extractDir "stewardkit.exe"
    Expand-StewardKitBinary -ArchivePath $archivePath -DestinationPath $extractedBin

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
    $ProgressPreference = $prevProgress
    if ($stagePath -and (Test-Path -LiteralPath $stagePath)) {
        Remove-Item -LiteralPath $stagePath -Force -ErrorAction SilentlyContinue
    }
    if ($tmpDir -and (Test-Path -LiteralPath $tmpDir)) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
