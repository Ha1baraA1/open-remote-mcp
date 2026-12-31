[CmdletBinding()]
param(
    [string]$Config,
    [string]$InstallDir,
    [string]$ReleaseBaseUrl,
    [string]$Version,
    [string]$PackagePath,
    [string]$ReleaseManifest,
    [string]$Variant = 'standard',
    [string[]]$VerifyKey,
    [string]$ExpectedSha256,
    [switch]$NonInteractive,
    [switch]$CreateWorkspace,
    [switch]$TokenStdin,
    [string]$TokenFile,
    [switch]$Replace,
    [switch]$SetToken,
    [switch]$Uninstall,
    [switch]$Purge,
    [string]$WaitTimeout = '15s',
    [switch]$RequireConnected,
    [ValidateRange(1, 2147483647)][int]$ExpectedTunnelProto
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest

$agentName = 'ha1bara-remote-mcp-agent.exe'
$recoveryName = 'ha1bara-remote-mcp-agent-recovery.exe'
$legacyTaskName = 'ha1bara-remote-mcp-agent'
$packageFiles = @($agentName, $recoveryName, 'Start-Agent.ps1', 'SupervisorJob.cs', 'Install-AgentTask.ps1')
$tokenName = 'REMOTE_MCP_AGENT_TOKEN'
$maxAssetSize = 128MB
$defaultReleaseBase64 = '' # RMCP_INSTALL_SOURCE
$defaultVerifyKeys = '' # RMCP_INSTALL_KEYS
$releaseSchema = 1 # RMCP_INSTALL_RELEASE_SCHEMA
$tunnelProto = 1 # RMCP_INSTALL_PROTO
$versionPattern = '\Av(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-(?:(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\z'

function Get-LocalPath([string]$Path) {
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Get-HashHex([byte[]]$Bytes) {
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Assert-OrdinaryPath([string]$Path, [bool]$IsDirectory = $false) {
    $flags = [IO.File]::GetAttributes($Path)
    if (($flags -band [IO.FileAttributes]::ReparsePoint) -or
        ([bool]($flags -band [IO.FileAttributes]::Directory) -ne $IsDirectory)) {
        throw "Expected a regular file or directory without reparse points: $Path"
    }
}

function Assert-PrivateAccess([string]$Path, [bool]$IsDirectory = $false) {
    Assert-OrdinaryPath $Path $IsDirectory
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $userSid) {
        throw "The current user must own $Path."
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            $rule.IdentityReference.Value -notin @($userSid, 'S-1-5-18', 'S-1-5-32-544')) {
            throw "The file or directory must have a private ACL: $Path"
        }
    }
}

function Protect-Directory([string]$Path) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($userSid))
    foreach ($sid in @($userSid, 'S-1-5-18', 'S-1-5-32-544')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Copy-Bounded($InputStream, $OutputStream, [long]$MaxBytes, [Threading.CancellationToken]$Cancellation = [Threading.CancellationToken]::None) {
    $buffer = [byte[]]::new(65536)
    $length = 0L
    while ($true) {
        $count = $InputStream.ReadAsync($buffer, 0, $buffer.Length, $Cancellation).GetAwaiter().GetResult()
        if ($count -eq 0) { break }
        $length += $count
        if ($length -gt $MaxBytes) { throw 'Release file exceeds the permitted size.' }
        $OutputStream.Write($buffer, 0, $count)
    }
    return $length
}

function Copy-BoundedFile([string]$Path, [string]$Destination, [long]$MaxBytes) {
    Assert-OrdinaryPath $Path
    $source = [IO.File]::OpenRead($Path)
    try {
        $target = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { [void](Copy-Bounded $source $target $MaxBytes) } finally { $target.Dispose() }
    } finally { $source.Dispose() }
}

function Receive-ReleaseFile([uri]$Url, [string]$Destination, [long]$MaxBytes, [int]$TimeoutSeconds) {
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    $client.Timeout = [Threading.Timeout]::InfiniteTimeSpan
    $client.DefaultRequestHeaders.AcceptEncoding.ParseAdd('gzip')
    $cancellation = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($TimeoutSeconds))
    $wire = $Destination + '.wire'
    try {
        $reply = $client.GetAsync($Url, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cancellation.Token).GetAwaiter().GetResult()
        try {
            if ($reply.StatusCode -ne [Net.HttpStatusCode]::OK) { throw "Release source returned HTTP $([int]$reply.StatusCode)." }
            $encoding = @($reply.Content.Headers.ContentEncoding)
            if ($encoding.Count -gt 1 -or ($encoding.Count -eq 1 -and $encoding[0] -notin @('gzip', 'identity'))) {
                throw 'Unexpected release Content-Encoding.'
            }
            $gzip = $encoding.Count -eq 1 -and $encoding[0] -eq 'gzip'
            $transportLimit = if ($gzip) { $MaxBytes + 64KB } else { $MaxBytes }
            if ($reply.Content.Headers.ContentLength -gt $transportLimit) { throw 'Release response is too large.' }
            $inputStream = $reply.Content.ReadAsStream()
            $outputPath = if ($gzip) { $wire } else { $Destination }
            $outputStream = [IO.File]::Open($outputPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { [void](Copy-Bounded $inputStream $outputStream $transportLimit $cancellation.Token) } finally { $outputStream.Dispose() }
        } finally { $reply.Dispose() }
        if ($gzip) {
            Expand-ResponseGzip $wire $Destination $MaxBytes $cancellation.Token
        }
    } finally {
        [IO.File]::Delete($wire)
        $cancellation.Dispose()
        $client.Dispose()
    }
}

function Assert-ExactPayload([string]$Path, [long]$ExpectedSize, [string]$ExpectedHash) {
    if ([IO.FileInfo]::new($Path).Length -ne $ExpectedSize -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $ExpectedHash) {
        throw 'Release file size or SHA-256 does not match its manifest.'
    }
}

function Convert-JsonValue([Text.Json.JsonElement]$Node) {
    switch ($Node.ValueKind) {
        Object {
            $map = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
            $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($property in $Node.EnumerateObject()) {
                if (!$names.Add($property.Name)) { throw 'JSON contains a duplicate property.' }
                $map.Add($property.Name, (Convert-JsonValue $property.Value))
            }
            return $map
        }
        Array {
            $items = [object[]]::new($Node.GetArrayLength())
            for ($i = 0; $i -lt $items.Length; $i++) { $items[$i] = Convert-JsonValue $Node[$i] }
            return ,$items
        }
        Number {
            $value = 0L
            if ($Node.TryGetInt64([ref]$value)) { return $value }
            return $Node.GetDouble()
        }
        String { return $Node.GetString() }
        True { return $true }
        False { return $false }
        Null { return $null }
        default { throw 'Invalid JSON value.' }
    }
}

function Read-JsonMap([string]$Path, [long]$MaxBytes = 1MB) {
    Assert-OrdinaryPath $Path
    $stream = [IO.File]::OpenRead($Path)
    try {
        if ($stream.Length -gt $MaxBytes) { throw "JSON file exceeds its size limit: $Path" }
        $document = [Text.Json.JsonDocument]::Parse($stream)
        try {
            if ($document.RootElement.ValueKind -ne [Text.Json.JsonValueKind]::Object) { throw 'Expected a JSON object.' }
            return Convert-JsonValue $document.RootElement
        } finally { $document.Dispose() }
    } finally { $stream.Dispose() }
}

function Assert-JsonFields($Map, [string[]]$Required, [string[]]$Optional = @()) {
    if ($Map -isnot [Collections.IDictionary]) { throw 'Release metadata must be a JSON object.' }
    foreach ($key in $Map.Keys) {
        if ($key -cnotin $Required -and $key -cnotin $Optional) { throw "Unknown release metadata field: $key" }
    }
    foreach ($key in $Required) {
        if (!$Map.Contains($key) -or $null -eq $Map[$key]) { throw "Missing release metadata field: $key" }
    }
}

function Test-Integer($Value, [long]$Min, [long]$Max = [long]::MaxValue) {
    return ($Value -is [int] -or $Value -is [long]) -and $Value -ge $Min -and $Value -le $Max
}

function Test-ReleaseTimestamp($Value) {
    if ($Value -isnot [string] -or $Value -cnotmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\z') {
        return $false
    }
    $date = [DateTimeOffset]::MinValue
    return [DateTimeOffset]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$date) -and $date.Year -gt 1
}

function Compare-StableReleaseVersion([string]$Left, [string]$Right) {
    $leftParts = $Left.Split('+')[0].Split('.')
    $rightParts = $Right.Split('+')[0].Split('.')
    for ($i = 0; $i -lt 3; $i++) {
        $order = $leftParts[$i].Length.CompareTo($rightParts[$i].Length)
        if (!$order) { $order = [string]::CompareOrdinal($leftParts[$i], $rightParts[$i]) }
        if ($order) { return $order }
    }
    # Equal SemVer precedence uses the first tag in the Hub's ordinal order.
    return [string]::CompareOrdinal($Right, $Left)
}

function Get-ReleaseEntry($Index) {
    Assert-JsonFields $Index @('schema', 'generated_at', 'releases')
    if (!(Test-Integer $Index.schema $releaseSchema $releaseSchema) -or !(Test-ReleaseTimestamp $Index.generated_at) -or $Index.releases -isnot [array]) {
        throw "Invalid schema v$releaseSchema release index."
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $selected = $null
    foreach ($entry in $Index.releases) {
        Assert-JsonFields $entry @('version', 'published_at', 'prerelease', 'tunnel_proto', 'manifest_path', 'manifest_sha256', 'manifest_size', 'targets')
        if ($entry.version -isnot [string] -or $entry.version.Length -gt 64 -or $entry.version -cnotmatch $versionPattern -or
            !$seen.Add($entry.version) -or !(Test-ReleaseTimestamp $entry.published_at) -or
            $entry.prerelease -isnot [bool] -or
            !(Test-Integer $entry.tunnel_proto 1) -or $entry.manifest_path -cne ($entry.version + '/release.json') -or
            $entry.manifest_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or !(Test-Integer $entry.manifest_size 1 64KB) -or
            $entry.targets -isnot [array] -or !$entry.targets.Count) {
            throw 'Invalid or repeated entry in release index.'
        }
        $targets = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($target in $entry.targets) {
            if ($target -isnot [string] -or $target -cnotmatch '\A(?:windows|linux|android)/(?:amd64|arm64)/[a-z0-9][a-z0-9-]{0,31}\z' -or !$targets.Add($target)) {
                throw 'Invalid or repeated build target in release index.'
            }
        }
        if ($entry.tunnel_proto -ne $tunnelProto -or "windows/$arch/$Variant" -cnotin $entry.targets) { continue }
        if ($Version) {
            if ($entry.version -ceq $Version) { $selected = $entry }
        } elseif (!$entry.prerelease -and !$entry.version.Split('+')[0].Contains('-') -and
                  (!$selected -or (Compare-StableReleaseVersion $entry.version $selected.version) -gt 0)) {
            $selected = $entry
        }
    }
    if (!$selected) {
        if (!$Version) { throw 'No compatible stable release was found for this installer.' }
        throw 'The requested version is absent or incompatible with this installer.'
    }
    return $selected
}

function Get-InstallerEntry($Manifest) {
    Assert-JsonFields $Manifest @('schema', 'version', 'commit', 'published_at', 'tunnel_proto', 'assets', 'installers')
    if (!(Test-Integer $Manifest.schema $releaseSchema $releaseSchema) -or $Manifest.version -cne $Version -or
        $Manifest.commit -cnotmatch '\A[0-9a-f]{40}\z' -or !(Test-ReleaseTimestamp $Manifest.published_at) -or
        !(Test-Integer $Manifest.tunnel_proto $tunnelProto $tunnelProto) -or
        $Manifest.assets -isnot [array] -or !$Manifest.assets.Count -or $Manifest.installers -isnot [array]) {
        throw "Invalid schema v$releaseSchema release manifest."
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($item in $Manifest.assets) {
        Assert-JsonFields $item @('os', 'arch', 'variant', 'path', 'size', 'sha256') @('signatures')
        $target = "$($item.os)/$($item.arch)/$($item.variant)"
        $name = if ($item.variant -ceq 'standard') { 'agent' } else { "agent-$($item.variant)" }
        if ($item.os -ceq 'windows') { $name += '.exe' }
        if ($target -cnotmatch '\A(?:linux|android|windows)/(?:amd64|arm64)/[a-z0-9][a-z0-9-]{0,31}\z' -or
            !$seen.Add($target) -or $item.path -cne "$($item.os)/$($item.arch)/$name") {
            throw 'Invalid or repeated asset in release manifest.'
        }
        Assert-ReleaseFileMetadata $item
    }
    $selected = $null
    foreach ($item in $Manifest.installers) {
        Assert-JsonFields $item @('os', 'arch', 'variant', 'format', 'path', 'size', 'sha256') @('signatures')
        $target = "$($item.os)/$($item.arch)/$($item.variant)/$($item.format)"
        $name = if ($item.variant -ceq 'standard') { 'agent.zip' } else { "agent-$($item.variant).zip" }
        if ($target -cnotmatch '\Awindows/(?:amd64|arm64)/[a-z0-9][a-z0-9-]{0,31}/zip\z' -or !$seen.Add($target) -or
            $item.path -cne "windows/$($item.arch)/$name") {
            throw 'Invalid or repeated installer in release manifest.'
        }
        Assert-ReleaseFileMetadata $item
        if ($target -ceq "windows/$arch/$Variant/zip") { $selected = $item }
    }
    if (!$selected) { throw 'No installer for the requested version, architecture and variant.' }
    return $selected
}

function Assert-ReleaseFileMetadata($Item) {
    if (!(Test-Integer $Item.size 1 $maxAssetSize) -or $Item.sha256 -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'Invalid release asset size or SHA-256.'
    }
    if (!$Item.Contains('signatures')) { return }
    if ($Item.signatures -isnot [array] -or $Item.signatures.Count -gt 4) { throw 'Invalid release asset signatures.' }
    $kids = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($signature in $Item.signatures) {
        Assert-JsonFields $signature @('kid', 'sig')
        if ($signature.kid -cnotmatch '\A[A-Za-z0-9_-]{8}\z' -or !$kids.Add($signature.kid)) {
            throw 'Invalid or repeated release signature key ID.'
        }
        [void](Convert-Base64Url $signature.sig 64)
    }
}

function Convert-Base64Url([string]$Text, [int]$Size) {
    if ($Text -cnotmatch '\A[A-Za-z0-9_-]+\z' -or $Text.Length % 4 -eq 1) { throw 'Invalid release signature or key encoding.' }
    $padded = $Text.Replace('-', '+').Replace('_', '/') + ('=' * ((4 - $Text.Length % 4) % 4))
    $bytes = [Convert]::FromBase64String($padded)
    if ($bytes.Length -ne $Size -or (ConvertTo-Base64Url $bytes) -cne $Text) {
        throw 'Invalid release signature or key encoding.'
    }
    return ,$bytes
}

function ConvertTo-Base64Url([byte[]]$Bytes) {
    return [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Assert-VerificationKeys([string[]]$Keys) {
    if ($Keys.Count -gt 4) { throw 'Supply at most four release verification keys.' }
    foreach ($key in $Keys) {
        if (!$key.StartsWith('ed25519:', [StringComparison]::Ordinal)) { throw 'Use ed25519:base64url for verification keys.' }
        [void](Convert-Base64Url $key.Substring(8) 32)
    }
}

function Assert-InstallerSignature($Item, [string]$ManifestPath, [string]$Stage) {
    if ($ExpectedSha256 -and !$verifyKeys.Count) { return }
    $keys = $verifyKeys
    if ([IO.File]::Exists($agent)) {
        Assert-PrivateAccess $agent
        if (!$keys.Count -and [IO.File]::Exists($configPath)) {
            Assert-PrivateAccess $configPath
            $savedConfig = Read-JsonMap $configPath
            if ($savedConfig['release_verify_keys']) {
                $keys = @($savedConfig['release_verify_keys'])
                Assert-VerificationKeys $keys
            }
        }
        $probe = $null
        try { $probe = Invoke-Program $agent @('release', 'verify', '-h') } catch { }
        if ($probe -and $probe.Code -eq 0) {
            $arguments = @('release', 'verify', '-kind', 'installer', '-version', $Version, '-manifest', $ManifestPath, '-arch', $arch, '-variant', $Variant)
            foreach ($key in $keys) { $arguments += @('-verify-key', $key) }
            $result = Invoke-Program $agent $arguments
            if ($result.Code -eq 0) { return }
            if ($result.Code -ne 4) { throw 'The installed Agent rejected the release manifest or its signature.' }
        }
    }
    if (!$keys.Count) { throw 'Install with a trusted -VerifyKey or -ExpectedSha256.' }
    $openssl = Get-Command openssl -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (!$openssl -or (Invoke-Program $openssl.Source @('version')).Out -notmatch '\AOpenSSL 3\.') {
        throw 'Ed25519 verification requires a trusted installed Agent or OpenSSL 3.x. A trusted -ExpectedSha256 can be used without -VerifyKey.'
    }
    $claim = @("ha1bara-remote-mcp-installer-v$releaseSchema", "version=$Version", 'os=windows', "arch=$arch", "variant=$Variant",
        'format=zip', ('size=' + $Item.size.ToString([Globalization.CultureInfo]::InvariantCulture)), "sha256=$($Item.sha256)", '') -join "`n"
    $claimFile = Join-Path $Stage 'installer.claim'
    $keyFile = Join-Path $Stage 'installer-key.der'
    $sigFile = Join-Path $Stage 'installer.sig'
    [IO.File]::WriteAllText($claimFile, $claim, [Text.Encoding]::ASCII)
    foreach ($key in $keys) {
        $publicKey = Convert-Base64Url $key.Substring(8) 32
        $kid = ConvertTo-Base64Url ([Security.Cryptography.SHA256]::HashData($publicKey)[0..5])
        foreach ($signature in $Item['signatures']) {
            if ($signature.kid -cne $kid) { continue }
            $der = [Convert]::FromHexString('302a300506032b6570032100') + $publicKey
            [IO.File]::WriteAllBytes($keyFile, $der)
            [IO.File]::WriteAllBytes($sigFile, (Convert-Base64Url $signature.sig 64))
            $result = Invoke-Program $openssl.Source @('pkeyutl', '-verify', '-rawin', '-pubin', '-keyform', 'DER',
                '-inkey', $keyFile, '-sigfile', $sigFile, '-in', $claimFile)
            if ($result.Code -eq 0) { return }
        }
    }
    throw 'The installer has no valid Ed25519 signature from a trusted key.'
}

function Expand-InstallerPackage([string]$ArchivePath, [string]$Stage) {
    $zip = [IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        $total = 0L
        if ($zip.Entries.Count -ne $packageFiles.Count) { throw 'Installer zip must contain the expected program files.' }
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $zip.Entries) {
            $unixType = ($entry.ExternalAttributes -shr 16) -band 61440
            if ($entry.FullName -cnotin $packageFiles -or !$seen.Add($entry.FullName) -or
                $unixType -notin @(0, 32768) -or ($entry.ExternalAttributes -band 1040)) {
                throw 'Installer zip contains an unexpected or non-regular entry.'
            }
            $total += $entry.Length
            if ($entry.Length -lt 1 -or $total -gt $maxAssetSize) { throw 'Installer zip exceeds the extraction size limit.' }
            $inputStream = $entry.Open()
            try {
                $outputStream = [IO.File]::Open((Join-Path $Stage $entry.FullName), [IO.FileMode]::CreateNew)
                try {
                    if ((Copy-Bounded $inputStream $outputStream $entry.Length) -ne $entry.Length) { throw 'Truncated installer zip entry.' }
                } finally { $outputStream.Dispose() }
            } finally { $inputStream.Dispose() }
        }
    } finally { $zip.Dispose() }
}

function Stage-InstallerPackage([string]$Stage) {
    $archive = Join-Path $Stage 'agent.zip'
    $manifestPath = Join-Path $Stage 'release.json'
    if ($ReleaseBaseUrl) {
        $baseUri = [uri]$ReleaseBaseUrl
        if (!$baseUri.IsAbsoluteUri -or ($baseUri.Scheme -ne 'https' -and !($baseUri.Scheme -eq 'http' -and $baseUri.IsLoopback)) -or
            $baseUri.UserInfo -or $baseUri.Query -or $baseUri.Fragment) {
            throw '-ReleaseBaseUrl must be HTTPS, or HTTP on loopback, without credentials, a query, or a fragment.'
        }
        $base = $baseUri.AbsoluteUri.TrimEnd('/')
        $indexPath = Join-Path $Stage 'index.json'
        Receive-ReleaseFile "$base/index.json" $indexPath 1MB 30
        $index = Get-ReleaseEntry (Read-JsonMap $indexPath)
        $Version = $index.version
        Receive-ReleaseFile "$base/$($index.manifest_path)" $manifestPath $index.manifest_size 30
        Assert-ExactPayload $manifestPath $index.manifest_size $index.manifest_sha256
        $item = Get-InstallerEntry (Read-JsonMap $manifestPath 64KB)
        Assert-InstallerSignature $item $manifestPath $Stage
        Receive-ReleaseFile "$base/$Version/$($item.path)" $archive $item.size 300
        Assert-ExactPayload $archive $item.size $item.sha256
    } else {
        if ($ReleaseManifest) {
            Copy-BoundedFile (Get-LocalPath $ReleaseManifest) $manifestPath 64KB
            $item = Get-InstallerEntry (Read-JsonMap $manifestPath 64KB)
            Assert-InstallerSignature $item $manifestPath $Stage
        } elseif (!$ExpectedSha256) {
            throw 'An offline zip requires a trusted -ExpectedSha256 or a signed -ReleaseManifest.'
        }
        Copy-BoundedFile (Get-LocalPath $PackagePath) $archive $maxAssetSize
        if ($ReleaseManifest) { Assert-ExactPayload $archive $item.size $item.sha256 }
    }
    if ($ExpectedSha256 -and (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine $ExpectedSha256) {
        throw 'Installer SHA-256 does not match -ExpectedSha256.'
    }
    Expand-InstallerPackage $archive $Stage
    return $Version
}

function Expand-ResponseGzip([string]$Wire, [string]$Destination, [long]$MaxBytes, [Threading.CancellationToken]$Cancellation) {
    # GZipStream validates the trailer but can consume concatenated members.
    # DeflateStream with exact input at the tail verifies the first member ends at that trailer.
    if (!$('RemoteMcpInstall.SingleGzip' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.IO.Compression;
using System.Threading;

namespace RemoteMcpInstall {
    public sealed class SingleGzip : Stream {
        private readonly Stream file;
        private readonly long end;

        private SingleGzip(Stream file) {
            this.file = file;
            this.end = file.Length - 8;
        }

        public static void Check(Stream file, CancellationToken cancel) {
            file.Position = 0;
            var data = new SingleGzip(file);
            if (data.Next() != 0x1f || data.Next() != 0x8b || data.Next() != 8)
                throw new InvalidDataException("Invalid gzip header.");
            int flags = data.Next();
            if ((flags & 0xe0) != 0) throw new InvalidDataException("Invalid gzip flags.");
            for (int i = 0; i < 6; i++) data.Next();
            if ((flags & 4) != 0) {
                int size = data.Next() | (data.Next() << 8);
                for (int i = 0; i < size; i++) data.Next();
            }
            for (int flag = 8; flag <= 16; flag <<= 1)
                if ((flags & flag) != 0) {
                    while (data.Next() != 0) cancel.ThrowIfCancellationRequested();
                }
            if ((flags & 2) != 0) { data.Next(); data.Next(); }

            using (var deflate = new DeflateStream(data, CompressionMode.Decompress)) {
                var buffer = new byte[65536];
                while (deflate.Read(buffer, 0, buffer.Length) != 0) cancel.ThrowIfCancellationRequested();
            }
            if (file.Position != data.end) throw new InvalidDataException("Unexpected trailing gzip data.");
        }

        private int Next() {
            if (file.Position >= end) throw new InvalidDataException("Truncated gzip header.");
            return file.ReadByte();
        }

        public override int Read(byte[] buffer, int offset, int count) {
            long remaining = end - file.Position;
            // Near the trailer, never let DeflateStream read ahead past the end of its member.
            if (count == 0) return 0;
            if (remaining <= 0) throw new InvalidDataException("Truncated gzip deflate data.");
            int available = remaining > 8192 ? (int)(remaining - 8192) : 1;
            return file.Read(buffer, offset, Math.Min(count, available));
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long length) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
'@
    }
    $inputStream = [IO.File]::OpenRead($Wire)
    try {
        $gzip = [IO.Compression.GZipStream]::new($inputStream, [IO.Compression.CompressionMode]::Decompress, $true)
        try {
            $outputStream = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { [void](Copy-Bounded $gzip $outputStream $MaxBytes $Cancellation) } finally { $outputStream.Dispose() }
        } finally { $gzip.Dispose() }
        [RemoteMcpInstall.SingleGzip]::Check($inputStream, $Cancellation)
    } finally { $inputStream.Dispose() }
}

function Invoke-Program([string]$Executable, [string[]]$Arguments, [byte[]]$Token, [int]$TimeoutMs = 10000) {
    $info = [Diagnostics.ProcessStartInfo]::new($Executable)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    foreach ($name in @($info.Environment.Keys)) {
        if ($name.StartsWith('REMOTE_MCP_', [StringComparison]::OrdinalIgnoreCase) -or
            $name.StartsWith('AGENT_RELEASE_SIGNING_', [StringComparison]::OrdinalIgnoreCase)) {
            [void]$info.Environment.Remove($name)
        }
    }
    if ($Token) { $info.Environment[$tokenName] = [Text.Encoding]::ASCII.GetString($Token) }
    $process = $null
    try {
        $process = [Diagnostics.Process]::Start($info)
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit($TimeoutMs)) {
            if (!$process.HasExited) { $process.Kill($true) }
            throw "Timed out running $([IO.Path]::GetFileName($Executable))."
        }
        return [pscustomobject]@{ Code = $process.ExitCode; Out = $stdout.GetAwaiter().GetResult(); Err = $stderr.GetAwaiter().GetResult() }
    } finally {
        [void]$info.Environment.Remove($tokenName)
        if ($process) { $process.Dispose() }
    }
}

function Read-Token([string]$Credential, [bool]$NeedNew) {
    if (!$NeedNew) {
        Assert-PrivateAccess $Credential
        try {
            return ,([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($Credential), $null,
                [Security.Cryptography.DataProtectionScope]::CurrentUser))
        } catch {
            throw 'The current Agent credential is unreadable with DPAPI CurrentUser. Use -SetToken to replace it.'
        }
    }
    if ($TokenFile) {
        $path = Get-LocalPath $TokenFile
        if ($path -ieq $Credential) { throw '-TokenFile must refer to a separate plaintext file.' }
        Assert-PrivateAccess $path
        $stream = [IO.File]::OpenRead($path)
        try {
            if ($stream.Length -gt 4098) { throw 'The token file exceeds 4098 bytes.' }
            $buffer = [IO.MemoryStream]::new()
            try {
                [void](Copy-Bounded $stream $buffer 4098)
                $raw = $buffer.ToArray()
            } finally { $buffer.Dispose() }
        } finally { $stream.Dispose() }
        $length = $raw.Length
        if ($length -and $raw[$length - 1] -eq 10) {
            $length--
            if ($length -and $raw[$length - 1] -eq 13) { $length-- }
        }
        $value = [byte[]]::new($length)
        [Array]::Copy($raw, $value, $length)
        [Array]::Clear($raw, 0, $raw.Length)
        return ,$value
    }
    if ($TokenStdin) {
        $builder = [Text.StringBuilder]::new()
        while (($character = [Console]::In.Read()) -ne -1 -and $character -ne 10) {
            if ($builder.Length -ge 4097) { throw 'Standard input token is too long.' }
            [void]$builder.Append([char]$character)
        }
        if ($builder.Length -and $builder[$builder.Length - 1] -eq [char]13) { $builder.Length-- }
        return ,([Text.Encoding]::UTF8.GetBytes($builder.ToString()))
    }
    $value = [Environment]::GetEnvironmentVariable($tokenName, 'Process')
    if ($null -ne $value) {
        [Environment]::SetEnvironmentVariable($tokenName, $null, 'Process')
        return ,([Text.Encoding]::UTF8.GetBytes($value))
    }
    if ($unattended) { throw 'Supply the device token through -TokenStdin, -TokenFile or REMOTE_MCP_AGENT_TOKEN.' }
    $secure = Read-Host 'Paste this device token' -AsSecureString
    $pointer = [IntPtr]::Zero
    $characters = $null
    try {
        if (!$secure -or $secure.Length -gt 4096) { throw 'The device token is empty or too long.' }
        $characters = [char[]]::new($secure.Length)
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($secure)
        [Runtime.InteropServices.Marshal]::Copy($pointer, $characters, 0, $characters.Length)
        return ,([Text.Encoding]::UTF8.GetBytes($characters))
    } finally {
        if ($characters) { [Array]::Clear($characters, 0, $characters.Length) }
        if ($pointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($pointer) }
        if ($secure) { $secure.Dispose() }
    }
}

function Assert-TokenFormat([byte[]]$Bytes) {
    if ($Bytes.Length -lt 32 -or $Bytes.Length -gt 4096) { throw 'The device token must contain 32 to 4096 printable ASCII characters without spaces.' }
    foreach ($b in $Bytes) {
        if ($b -lt 33 -or $b -gt 126) { throw 'The device token must contain printable ASCII characters without spaces.' }
    }
}

function Write-EncryptedToken([string]$Path, [byte[]]$Bytes) {
    $protected = [Security.Cryptography.ProtectedData]::Protect($Bytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $stream.Write($protected, 0, $protected.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
}

function Test-Placeholder($Value) {
    return $Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value) -or $Value -match 'CHANGE_ME'
}

function Get-ProposedConfig([string]$InputPath, [bool]$FirstInstall) {
    $proposed = if ($InputPath) { Read-JsonMap $InputPath } else { [ordered]@{} }
    foreach ($field in @('hub_ws_url', 'device_id', 'workspace')) {
        if (Test-Placeholder $proposed[$field]) {
            if ($unattended) { throw "Provide a valid $field in agent.json." }
            $proposed[$field] = Read-Host "Enter $field"
            if (Test-Placeholder $proposed[$field]) { throw "Provide a valid $field in agent.json." }
        }
    }
    if (!$proposed.Contains('token_env') -and !$unattended) { $proposed['token_env'] = $tokenName }
    if ($proposed['token_env'] -cne $tokenName) { throw "agent.json must set token_env to $tokenName." }
    if ($proposed.Contains('files') -and $proposed.files -isnot [Collections.IDictionary]) { throw 'agent.json files must be an object.' }
    $roots = if ($proposed.Contains('files')) { $proposed.files['allowed_roots'] } else { $null }
    $missingRoots = $roots -and @($roots | Where-Object { Test-Placeholder $_ }).Count -gt 0
    if ($missingRoots -or ($FirstInstall -and !$roots -and !$unattended)) {
        if ($unattended) { throw 'Replace placeholder files.allowed_roots in agent.json.' }
        $answer = Read-Host 'Additional absolute allowed roots separated by semicolons (empty uses the workspace)'
        if (!$proposed.Contains('files')) { $proposed['files'] = [ordered]@{} }
        $proposed.files['allowed_roots'] = @($answer.Split(';') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
    if (![IO.Path]::IsPathFullyQualified($proposed.workspace)) { throw 'The workspace must be an absolute Windows path.' }
    if (![IO.Directory]::Exists($proposed.workspace)) {
        $create = $CreateWorkspace -or (!$unattended -and (Read-Host 'Create the workspace directory? [y/N]') -ieq 'y')
        if (!$create) { throw 'The workspace does not exist. Use -CreateWorkspace to create it.' }
        [void][IO.Directory]::CreateDirectory($proposed.workspace)
    }
    return $proposed
}

function Test-JsonEqual($Left, $Right) {
    if ($null -eq $Left -or $null -eq $Right) { return $null -eq $Left -and $null -eq $Right }
    if ($Left -is [Collections.IDictionary] -and $Right -is [Collections.IDictionary]) {
        if ($Left.Count -ne $Right.Count) { return $false }
        foreach ($key in $Left.Keys) {
            if (!$Right.Contains($key) -or !(Test-JsonEqual $Left[$key] $Right[$key])) { return $false }
        }
        return $true
    }
    if ($Left -is [array] -and $Right -is [array]) {
        if ($Left.Count -ne $Right.Count) { return $false }
        for ($i = 0; $i -lt $Left.Count; $i++) {
            if (!(Test-JsonEqual $Left[$i] $Right[$i])) { return $false }
        }
        return $true
    }
    return $Left.GetType() -eq $Right.GetType() -and $Left -ceq $Right
}

function Get-AgentTask([switch]$IncludeLegacy) {
    $legacyTask = $null
    foreach ($task in $folder.GetTasks(1)) {
        if ($task.Name -ieq $taskName) { return $task }
        if ($IncludeLegacy -and $task.Name -ieq $legacyTaskName) { $legacyTask = $task }
    }
    if ($legacyTask) {
        try {
            if ((Get-TaskOwnerSID $legacyTask.Definition) -eq $userSid) { return $legacyTask }
        } catch {
            # Legacy tasks outside this user's scope are not managed here.
        }
    }
    return $null
}

function Get-TaskOwnerSID($Definition) {
    $name = [string]$Definition.Principal.UserId
    if ($name.StartsWith('S-1-', [StringComparison]::OrdinalIgnoreCase)) { return $name }
    if ($name.StartsWith('.\')) { $name = $env:COMPUTERNAME + '\' + $name.Substring(2) }
    return ([Security.Principal.NTAccount]::new($name)).Translate([Security.Principal.SecurityIdentifier]).Value
}

function Get-TaskDirectory($Task) {
    $definition = $Task.Definition
    try {
        $sid = Get-TaskOwnerSID $definition
    } catch { throw "Cannot verify the owner of the existing task '$taskName'." }
    if ($sid -ne $userSid -or $definition.Principal.LogonType -ne 3 -or $definition.Principal.RunLevel -ne 0 -or
        $definition.Actions.Count -ne 1) { throw "The existing task '$taskName' is not this user's interactive Agent." }
    $action = $definition.Actions.Item(1)
    $taskShell = [IO.Path]::GetFileName([Environment]::ExpandEnvironmentVariables([string]$action.Path).Trim('"'))
    $options = '(?:(?:-NoLogo|-NoProfile|-NonInteractive)\s+|(?:-ExecutionPolicy)\s+(?:Bypass|Unrestricted|RemoteSigned|AllSigned|Restricted|Default)\s+|(?:-WindowStyle)\s+(?:Hidden|Normal|Minimized|Maximized)\s+)*'
    $arguments = '\A\s*' + $options + '-File\s+(?:"(?<launcher>[^"]+)"|(?<launcher>[^\s"]+))\s*\z'
    if ($action.Type -ne 0 -or $taskShell -ine 'pwsh.exe' -or [string]$action.Arguments -notmatch $arguments) {
        throw "The existing task '$taskName' does not launch a standard Agent supervisor."
    }
    $launcherPath = $Matches['launcher']
    if (![IO.Path]::IsPathFullyQualified($launcherPath) -or [IO.Path]::GetFileName($launcherPath) -ine 'Start-Agent.ps1') {
        throw "The existing task '$taskName' does not launch an absolute Start-Agent.ps1 path."
    }
    $taskDirectory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($launcherPath))
    if ($action.WorkingDirectory -and (Get-LocalPath ([string]$action.WorkingDirectory)).TrimEnd('\') -ine $taskDirectory.TrimEnd('\')) {
        throw "The existing task '$taskName' has an unexpected working directory."
    }
    return $taskDirectory
}

function Test-LocalProcesses([string]$Directory) {
    $binary = Join-Path $Directory $agentName
    $recovery = Join-Path $Directory $recoveryName
    $launcher = [regex]::Escape((Join-Path $Directory 'Start-Agent.ps1'))
    $pattern = '(?:^|\s)-File\s+(?:"' + $launcher + '"|' + $launcher + ')(?:$|\s)'
    foreach ($process in (Get-CimInstance Win32_Process -Filter "Name = '$agentName' OR Name = '$recoveryName' OR Name = 'pwsh.exe'")) {
        if (($process.Name -ieq $agentName -and $process.ExecutablePath -ieq $binary) -or
            ($process.Name -ieq $recoveryName -and $process.ExecutablePath -ieq $recovery) -or
            ($process.Name -ieq 'pwsh.exe' -and $process.CommandLine -match $pattern)) { return $true }
    }
    return $false
}

function Stop-ExistingTask($Task, [string]$TaskDirectory) {
    if (!$Task) { return }
    $wasRunning = $Task.State -in @(2, 4)
    if (!$wasRunning -and (Test-LocalProcesses $TaskDirectory)) {
        throw 'An Agent from the existing install is running outside its task. Stop it before retrying.'
    }
    $Task.Enabled = $false
    if ($wasRunning) {
        try { $Task.Stop(0) } catch {
            if ($Task.State -in @(2, 4)) { throw }
        }
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $current = Get-AgentTask
        if (!$current -or (Get-TaskDirectory $current) -ine $TaskDirectory -or $current.Enabled) {
            throw 'The Agent task changed while stopping.'
        }
        if ($current.State -notin @(2, 4) -and !(Test-LocalProcesses $TaskDirectory)) { return }
        Start-Sleep -Milliseconds 300
    } while ($clock.Elapsed.TotalSeconds -lt 20)
    throw 'Timed out waiting for the Agent task and its processes to stop.'
}

function Register-AgentTask([string]$Directory, [bool]$Update) {
    $definition = $scheduler.NewTask(0)
    $definition.Principal.UserId = $userSid
    $definition.Principal.LogonType = 3
    $definition.Principal.RunLevel = 0
    $definition.Settings.ExecutionTimeLimit = 'PT0S'
    $definition.Settings.MultipleInstances = 2
    $definition.Settings.DisallowStartIfOnBatteries = $false
    $definition.Settings.StopIfGoingOnBatteries = $false
    $definition.Settings.RestartInterval = 'PT1M'
    $definition.Settings.RestartCount = 3
    $trigger = $definition.Triggers.Create(9)
    $trigger.UserId = $userSid
    $action = $definition.Actions.Create(0)
    $action.Path = $shell
    $launcher = Join-Path $Directory 'Start-Agent.ps1'
    $action.Arguments = '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $launcher + '"'
    $action.WorkingDirectory = $Directory
    $flags = if ($Update) { 4 } else { 2 }
    return $folder.RegisterTaskDefinition($taskName, $definition, $flags, $userSid, $null, 3, $null)
}

function Get-WaitSeconds([string]$Duration) {
    if ($Duration -notmatch '\A([0-9]+(?:\.[0-9]+)?)(ms|s|m)?\z') { throw '-WaitTimeout expects a duration such as 15s, 500ms or 0.' }
    $unit = $Matches[2]
    $seconds = [double]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture)
    if ($unit -ieq 'ms') { $seconds /= 1000 }
    if ($unit -ieq 'm') { $seconds *= 60 }
    if (![double]::IsFinite($seconds)) { throw '-WaitTimeout is too large.' }
    return $seconds
}

function Get-AgentStatus([int]$TimeoutMs = 5000) {
    $result = Invoke-Program $agent @('status', '-config', $configPath, '--json') -TimeoutMs $TimeoutMs
    if ($result.Code -eq 0) { return ConvertFrom-Json -InputObject $result.Out -AsHashtable }
    return $null
}

function Wait-AgentConnection([string]$PreviousBoot, [string]$TokenHash, [DateTimeOffset]$StartedAt) {
    if ($waitSeconds -eq 0) {
        Write-Host 'Agent task started. Connection check skipped.'
        return 0
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $lastError = $null
    $lastState = 'no current receipt'
    while ($clock.Elapsed.TotalSeconds -lt $waitSeconds) {
        $remaining = ($waitSeconds - $clock.Elapsed.TotalSeconds) * 1000
        $statusOutput = $null
        try { $statusOutput = Get-AgentStatus ([Math]::Max(1, [Math]::Min(2000, $remaining))) } catch {
            $lastError = 'Agent status could not be read.'
        }
        if ($statusOutput -and $statusOutput['running'] -and $statusOutput['status']) {
            $status = $statusOutput['status']
            if ($status['boot_id'] -and $status['boot_id'] -cne $PreviousBoot -and $status['token_hash'] -ceq $TokenHash -and
                [DateTimeOffset]$status['updated_at'] -ge $StartedAt) {
                $lastState = $status['state']
                $lastError = $status['last_error']
                switch -CaseSensitive ($lastState) {
                    'connected' {
                        if ($status['conn_id'] -gt 0) {
                            Write-Host 'Agent connected to the Hub.'
                            return 0
                        }
                    }
                    'auth_rejected' {
                        [Console]::Error.WriteLine('The Hub rejected the Agent credential. Check the device token and whether the device is enabled.')
                        return 1
                    }
                    'proto_mismatch' {
                        [Console]::Error.WriteLine('The Agent and Hub tunnel protocols are incompatible. Install an Agent release compatible with this Hub.')
                        return 1
                    }
                }
            }
        }
        $remaining = ($waitSeconds - $clock.Elapsed.TotalSeconds) * 1000
        if ($remaining -gt 0) { Start-Sleep -Milliseconds ([Math]::Min(250, $remaining)) }
    }
    $detail = if ($lastError) { " ($lastError)" } else { '' }
    Write-Warning "Agent installed and task started. Connection pending: $lastState$detail."
    if ($RequireConnected) { return 3 }
    return 0
}

function Remove-InstalledAgent {
    param($Task, [string]$TaskDirectory)
    if (Test-Path -LiteralPath $directory) { Assert-PrivateAccess $directory $true }
    $wasEnabled = $Task -and $Task.Enabled
    try { Stop-ExistingTask $Task $TaskDirectory } catch {
        $current = Get-AgentTask
        if ($wasEnabled -and $current -and (Get-TaskDirectory $current) -ieq $TaskDirectory) { $current.Enabled = $true }
        throw
    }
    if (Test-LocalProcesses $directory) { throw 'An Agent from this install is still running outside the planned task.' }
    if ($Task) { $folder.DeleteTask($taskName, 0) }
    if ([IO.Directory]::Exists($directory)) {
        foreach ($name in $packageFiles) {
            $path = Join-Path $directory $name
            if (Test-Path -LiteralPath $path) {
                Assert-OrdinaryPath $path
                [IO.File]::Delete($path)
            }
        }
        if ($Purge) {
            $states = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            if ([IO.File]::Exists($configPath)) {
                try {
                    $savedConfig = Read-JsonMap $configPath
                    if ($savedConfig['device_id'] -is [string]) {
                        $stateKey = $configPath.ToLowerInvariant() + [char]0 + $savedConfig['device_id']
                        $hash = Get-HashHex ([Text.Encoding]::UTF8.GetBytes($stateKey))
                        [void]$states.Add(".remote-mcp-state-$hash")
                    }
                } catch { Write-Warning 'Could not identify a run lock from agent.json. Removing the local state directories and their locks.' }
            }
            foreach ($file in (Get-ChildItem -LiteralPath $directory -Force)) {
                if ($file.Name -match '\A(\.remote-mcp-state-[0-9a-f]{64})(?:\.(?:run|reset))?\z') {
                    $stateName = $Matches[1]
                    [void]$states.Add($stateName)
                    Assert-OrdinaryPath $file.FullName $file.PSIsContainer
                    if ($file.PSIsContainer) { [IO.Directory]::Delete($file.FullName, $true) }
                    else { [IO.File]::Delete($file.FullName) }
                }
            }
            foreach ($name in $states) {
                $statePath = (Join-Path (Join-Path $directory $name) 'config.json').ToLowerInvariant()
                $key = Get-HashHex ([Text.Encoding]::UTF8.GetBytes($statePath))
                $lock = Join-Path (Join-Path $localData 'ha1bara-remote-mcp-run') ($key + '.lock')
                if (Test-Path -LiteralPath $lock) {
                    Assert-PrivateAccess (Split-Path -Parent $lock) $true
                    Assert-PrivateAccess $lock
                    [IO.File]::Delete($lock)
                }
            }
            foreach ($path in @($configPath, $credential)) {
                if (Test-Path -LiteralPath $path) {
                    Assert-OrdinaryPath $path
                    [IO.File]::Delete($path)
                }
            }
            $updateState = Join-Path $directory ('.' + $agentName + '.update')
            if (Test-Path -LiteralPath $updateState) {
                Assert-PrivateAccess $updateState $true
                [IO.Directory]::Delete($updateState, $true)
            }
        }
    }
    Write-Host 'Agent task and program files removed.'
}

function Install-Agent([string]$Stage, $Task, [string]$TaskDirectory) {
    $incoming = [ordered]@{}
    if ($ReleaseBaseUrl -or $PackagePath) {
        $Version = Stage-InstallerPackage $Stage
        foreach ($file in $packageFiles) { $incoming[$file] = Join-Path $Stage $file }
    } else {
        foreach ($file in $packageFiles) {
            if ($SetToken -and $file -ceq $recoveryName) { continue }
            $installed = Join-Path $directory $file
            if ([IO.File]::Exists($installed)) {
                Assert-PrivateAccess $installed
                continue
            }
            $bundled = Join-Path $PSScriptRoot $file
            if (!$SetToken -and [IO.File]::Exists($bundled)) {
                $output = Join-Path $Stage $file
                Copy-BoundedFile $bundled $output $maxAssetSize
                $incoming[$file] = $output
            } else { throw "Missing $file. Supply a release or offline package to install it." }
        }
    }
    if ($incoming.Contains($agentName)) {
        $info = Invoke-Program $incoming[$agentName] @('-build-info')
        if ($info.Code -ne 0) { throw 'The staged executable failed -build-info.' }
        $build = ConvertFrom-Json -InputObject $info.Out -AsHashtable
        if ($build['version'] -isnot [string] -or $build['version'].Length -gt 64 -or $build['version'] -cnotmatch $versionPattern -or
            $build['os'] -cne 'windows' -or $build['arch'] -cne $arch -or $build['variant'] -cne $Variant -or
            $build['tunnel_proto'] -ne $tunnelProto -or ($Version -and $build['version'] -cne $Version)) {
            throw 'The staged executable does not match the requested release and build target.'
        }
    }

    $oldConfig = if ([IO.File]::Exists($configPath)) {
        Assert-PrivateAccess $configPath
        Read-JsonMap $configPath
    } else { $null }
    $sourceConfig = if ($Config) { Get-LocalPath $Config } elseif ($oldConfig) { $configPath } elseif (
        [IO.File]::Exists((Join-Path $PSScriptRoot 'agent.json'))) { Join-Path $PSScriptRoot 'agent.json' } else { $null }
    $proposed = Get-ProposedConfig $sourceConfig ($null -eq $oldConfig)
    $previousConfigPath = if ($Task) { Join-Path $TaskDirectory 'agent.json' } else { $configPath }
    $previousConfig = if ($previousConfigPath -ine $configPath -and [IO.File]::Exists($previousConfigPath)) {
        Read-JsonMap $previousConfigPath
    } else { $oldConfig }
    $changedDevice = $previousConfig -and $proposed['device_id'] -cne $previousConfig['device_id']
    $changedTargetDevice = $oldConfig -and $proposed['device_id'] -cne $oldConfig['device_id']
    if (($changedDevice -or $changedTargetDevice) -and !$Replace) { throw 'A different device_id is already installed. Use -Replace to migrate it.' }
    if ($SetToken -and (!$oldConfig -or !(Test-JsonEqual $oldConfig $proposed))) { throw '-SetToken requires an existing, valid agent.json.' }

    if (!(Test-JsonEqual $oldConfig $proposed)) {
        $incoming['agent.json'] = Join-Path $Stage 'agent.json'
        [IO.File]::WriteAllText($incoming['agent.json'], (ConvertTo-Json -InputObject $proposed -Depth 100), [Text.UTF8Encoding]::new($false))
    }
    if (Test-Path -LiteralPath $credential) { Assert-PrivateAccess $credential }
    $newToken = $SetToken -or $changedDevice -or $changedTargetDevice -or ![IO.File]::Exists($credential)
    if (!$newToken -and ($TokenStdin -or $TokenFile)) { throw 'Use -SetToken to change an existing Agent credential.' }
    $token = Read-Token $credential $newToken
    $journal = [Collections.Generic.List[object]]::new()
    $taskSuspended = $false
    $taskChanged = $false
    $startAttempted = $false
    $wasEnabled = $Task -and $Task.Enabled
    $wasRunning = $Task -and $Task.State -in @(2, 4)
    $oldDefinition = if ($Task) { $Task.Definition } else { $null }
    try {
        Assert-TokenFormat $token
        $tokenHash = Get-HashHex $token
        if ($newToken) {
            $incoming['agent.token.dpapi'] = Join-Path $Stage 'agent.token.dpapi'
            Write-EncryptedToken $incoming['agent.token.dpapi'] $token
        }
        $current = Get-AgentTask
        if ([bool]$current -ne [bool]$Task -or ($current -and (Get-TaskDirectory $current) -ine $TaskDirectory)) {
            throw 'The Agent task changed during installation. Run the installer again.'
        }
        if ($current) {
            $taskSuspended = $true
            Stop-ExistingTask $current $TaskDirectory
        }
        if (Test-LocalProcesses $directory) { throw 'An Agent from the target directory is already running outside the scheduled task.' }

        foreach ($name in $incoming.Keys) {
            $destination = Join-Path $directory $name
            $backup = $null
            if (Test-Path -LiteralPath $destination) {
                Assert-PrivateAccess $destination
                $backup = Join-Path $Stage "$name.previous"
                [IO.File]::Replace($incoming[$name], $destination, $backup)
            } else { [IO.File]::Move($incoming[$name], $destination) }
            $journal.Add([pscustomobject]@{ Path = $destination; Backup = $backup })
        }
        if (!$SetToken) { Assert-PrivateAccess (Join-Path $directory $recoveryName) }
        $checkResult = Invoke-Program $agent @('config', 'check', '-config', $configPath, '--json') $token -TimeoutMs 45000
        $check = ConvertFrom-Json -InputObject $checkResult.Out -AsHashtable
        foreach ($warning in $check['warnings']) { Write-Warning $warning }
        if ($checkResult.Code -ne 0 -or !$check['ok']) {
            throw ('Agent configuration check failed: ' + ($check['errors'] -join '; '))
        }
        Write-Host 'Agent configuration check passed.'
        if ($oldConfig -and $check['has_managed_config']) {
            foreach ($field in @('workspace', 'files', 'search', 'terminal')) {
                if (!(Test-JsonEqual $oldConfig[$field] $proposed[$field])) {
                    Write-Warning 'Hub-managed configuration stays active. Local changes appear as startup_config drift until published in the Console or agent config reset is run.'
                    break
                }
            }
        }
        $previousStatus = Get-AgentStatus
        if ($previousStatus -and $previousStatus['running']) { throw 'An Agent already holds the run lock for this configuration.' }
        $previousBoot = if ($previousStatus -and $previousStatus['status']) { $previousStatus['status']['boot_id'] } else { '' }
        if (!$current -or $TaskDirectory -ine $directory) {
            $current = Register-AgentTask $directory ([bool]$Task)
            $taskChanged = $true
        }
        $startedAt = [DateTimeOffset]::UtcNow
        $current.Enabled = $true
        $startAttempted = $true
        [void]$current.Run($null)
    } catch {
        $safeToRestore = $true
        if ($startAttempted) {
            try {
                $current = Get-AgentTask
                if (!$current -or (Get-TaskDirectory $current) -ine $directory) { throw 'The task changed during start.' }
                Stop-ExistingTask $current $directory
            } catch {
                Write-Warning 'Could not verify the new task has stopped. Replacement files were left in place.'
                $safeToRestore = $false
            }
        }
        $restoreFailed = !$safeToRestore
        for ($i = $journal.Count - 1; $safeToRestore -and $i -ge 0; $i--) {
            try {
                $change = $journal[$i]
                if ($change.Backup) { [IO.File]::Move($change.Backup, $change.Path, $true) }
                else { [IO.File]::Delete($change.Path) }
            } catch {
                $restoreFailed = $true
                Write-Warning "Could not restore $($journal[$i].Path)."
            }
        }
        if ($restoreFailed) {
            [IO.File]::WriteAllText((Join-Path $Stage 'keep-backups'), '')
            Write-Warning "Recovery files were retained in $Stage."
        } elseif ($taskSuspended -or $taskChanged) {
            try {
                $current = Get-AgentTask
                if ($taskChanged) {
                    if (!$current -or (Get-TaskDirectory $current) -ine $directory) { throw 'The registered task changed.' }
                    if ($Task) {
                        $current = $folder.RegisterTaskDefinition($taskName, $oldDefinition, 4, $userSid, $null, 3, $null)
                    } else { $folder.DeleteTask($taskName, 0) }
                }
                if ($Task) {
                    if (!$current -or (Get-TaskDirectory $current) -ine $TaskDirectory) { throw 'The original task changed.' }
                    $current.Enabled = $wasEnabled
                    if ($wasEnabled -and $wasRunning -and !(Test-LocalProcesses $TaskDirectory)) { [void]$current.Run($null) }
                }
            } catch { Write-Warning 'Could not restore the previous Agent task.' }
        }
        throw
    } finally {
        [Array]::Clear($token, 0, $token.Length)
    }
    return Wait-AgentConnection $previousBoot $tokenHash $startedAt
}

if ($PSVersionTable.PSVersion.Major -lt 7 -or !$IsWindows) { throw 'Run this script in PowerShell 7 on Windows.' }
if ($Purge -and !$Uninstall) { throw '-Purge requires -Uninstall.' }
if (!$ReleaseBaseUrl -and !$PackagePath -and !$SetToken -and !$Uninstall -and $defaultReleaseBase64) {
    $ReleaseBaseUrl = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($defaultReleaseBase64))
}
if ($ExpectedTunnelProto) { $tunnelProto = $ExpectedTunnelProto }
if (($TokenFile -and $TokenStdin) -or ($PackagePath -and $ReleaseBaseUrl) -or ($ReleaseManifest -and !$PackagePath) -or
    ($ReleaseManifest -and !$Version) -or
    ($Version -and ($Version.Length -gt 64 -or $Version -cnotmatch $versionPattern)) -or
    $Variant -cnotmatch '\A[a-z0-9][a-z0-9-]{0,31}\z' -or
    ($ExpectedSha256 -and ($ExpectedSha256 -notmatch '\A[0-9a-f]{64}\z' -or (!$PackagePath -and !$ReleaseBaseUrl))) -or
    ($VerifyKey -and !$ReleaseBaseUrl -and !$ReleaseManifest)) {
    throw 'Invalid or conflicting package, version, trust or token arguments.'
}
if (($Uninstall -and ($SetToken -or $Config -or $ReleaseBaseUrl -or $PackagePath -or $TokenFile -or $TokenStdin)) -or
    ($SetToken -and ($Config -or $ReleaseBaseUrl -or $PackagePath -or $Replace))) {
    throw '-Uninstall and -SetToken are separate from package installation.'
}
$verifyKeys = @($VerifyKey | Where-Object { $_ } | ForEach-Object { $_.Split(',') })
if (!$verifyKeys.Count -and ($ReleaseBaseUrl -or $ReleaseManifest) -and $defaultVerifyKeys) {
    $verifyKeys = @($defaultVerifyKeys.Split(','))
}
Assert-VerificationKeys $verifyKeys
$waitSeconds = Get-WaitSeconds $WaitTimeout
$unattended = $NonInteractive -or $Config -or [Console]::IsInputRedirected
$arch = switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
    X64 { 'amd64' }
    Arm64 { 'arm64' }
    default { throw 'Windows Agent installation requires an AMD64 or ARM64 OS.' }
}
$localData = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if (!$localData -or ![IO.Directory]::Exists($localData)) { throw 'Run under the target Windows user with a loaded profile.' }
$directory = if ($InstallDir) { Get-LocalPath $InstallDir } else { Join-Path $localData 'ha1bara-remote-mcp' }
$directory = [IO.Path]::TrimEndingDirectorySeparator($directory)
if (![IO.Path]::IsPathFullyQualified($directory) -or $directory -eq [IO.Path]::GetPathRoot($directory)) { throw 'Use an absolute non-root installation directory.' }
$configPath = Join-Path $directory 'agent.json'
$credential = Join-Path $directory 'agent.token.dpapi'
$agent = Join-Path $directory $agentName
$shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $userSid = $identity.User.Value
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($userSid -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20') -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run the installer as the intended non-elevated Windows user.'
    }
} finally { $identity.Dispose() }
$taskName = "$legacyTaskName-$userSid"
Add-Type -AssemblyName System.Security.Cryptography.ProtectedData

$mutex = [Threading.Mutex]::new($false, "Global\ha1bara-remote-mcp-install-$userSid")
$locked = $false
$stage = $null
$exitCode = 0
try {
    try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (!$locked) { throw 'Another Agent installation is in progress for this user.' }
    $scheduler = New-Object -ComObject 'Schedule.Service'
    $scheduler.Connect()
    $folder = $scheduler.GetFolder('\')
    $task = Get-AgentTask -IncludeLegacy
    if ($task) { $taskName = [string]$task.Name }
    $taskDirectory = if ($task) { Get-TaskDirectory $task } else { $directory }
    if ($taskDirectory -ine $directory -and (!$Replace -or $Uninstall)) {
        throw "The existing task uses $taskDirectory. Use the matching -InstallDir or -Replace to migrate."
    }
    if ($Uninstall) { Remove-InstalledAgent $task $taskDirectory }
    else {
        if ($SetToken -and (![IO.File]::Exists($agent) -or ![IO.File]::Exists($configPath))) {
            throw '-SetToken requires an existing Agent installation. Use -PackagePath or the Console installer for a first install.'
        }
        if (!$task -and !$unattended -and !$SetToken) {
            $answer = Read-Host 'Start the Agent when you sign in by registering a task for this user? [Y/n]'
            if ($answer -and $answer -notin @('y', 'yes')) { throw 'Installation cancelled.' }
        }
        if (!(Test-Path -LiteralPath $directory)) {
            [void][IO.Directory]::CreateDirectory($directory)
            Protect-Directory $directory
        }
        Assert-PrivateAccess $directory $true
        $stage = Join-Path $directory ('.agent-install-' + [Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($stage)
        Protect-Directory $stage
        $exitCode = Install-Agent $stage $task $taskDirectory
    }
} finally {
    if ($stage -and [IO.Directory]::Exists($stage) -and ![IO.File]::Exists((Join-Path $stage 'keep-backups'))) {
        [IO.Directory]::Delete($stage, $true)
    }
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
exit $exitCode
