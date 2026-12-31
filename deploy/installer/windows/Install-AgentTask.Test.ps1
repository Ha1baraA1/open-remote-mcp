$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# These fixtures exercise the real installer's staging and Task Scheduler
# selection logic without registering tasks or touching the host installation.
$installer = Join-Path $PSScriptRoot 'Install-AgentTask.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [Management.Automation.Language.FunctionDefinitionAst] -or
        ($statement -is [Management.Automation.Language.AssignmentStatementAst] -and
         $statement.Left.Extent.Text -in @('$agentName', '$recoveryName', '$packageFiles', '$maxAssetSize', '$tokenName',
                                         '$versionPattern', '$legacyTaskName', '$releaseSchema', '$tunnelProto'))) {
        . ([ScriptBlock]::Create($statement.Extent.Text))
    }
}

function Assert-Equal($Actual, $Expected, [string]$Reason) {
    if ($Actual -cne $Expected) { throw "${Reason}: got '$Actual', expected '$Expected'." }
}

function Assert-Error([scriptblock]$Action, [string]$Pattern) {
    try { & $Action } catch {
        if ($_.Exception.Message -match $Pattern) { return }
        throw
    }
    throw "Expected an error matching $Pattern."
}

function New-IndexEntry([string]$Tag, [int]$Proto = $tunnelProto, [string]$Target = 'windows/amd64/standard') {
    return [ordered]@{
        version = $Tag; published_at = '2026-12-09T10:00:00Z'; prerelease = $Tag.Split('+')[0].Contains('-')
        tunnel_proto = $Proto; manifest_path = "$Tag/release.json"; manifest_sha256 = 'a' * 64; manifest_size = 123
        targets = @($Target)
    }
}

function New-TaskFixture([string]$Name, [string]$SID) {
    return [pscustomobject]@{ Name = $Name; Definition = @{ Principal = @{ UserId = $SID } } }
}

function Invoke-TestOpenSSL([string[]]$Arguments) {
    $output = Invoke-Program $openssl.Source $Arguments
    if ($output.Code -ne 0) { throw $output.Err }
}

$arch = 'amd64'
$Variant = 'standard'
$Version = ''
$index = [ordered]@{
    schema = $releaseSchema; generated_at = '2026-12-09T10:00:00Z'; releases = @(
        (New-IndexEntry 'v1.9.5'),
        (New-IndexEntry 'v1.10.1+windows-build'),
        (New-IndexEntry 'v5.0.0-rc.1'),
        (New-IndexEntry 'v6.0.0' -Proto ($tunnelProto + 1)),
        (New-IndexEntry 'v2.0.0' -Target 'windows/arm64/standard'),
        (New-IndexEntry 'v3.0.0' -Target 'windows/amd64/noimage')
    )
}

Assert-Equal (Get-ReleaseEntry $index).version 'v1.10.1+windows-build' 'default install selects highest eligible stable release'
$index.schema = $releaseSchema + 1
Assert-Error { Get-ReleaseEntry $index } 'Invalid schema'
$index.schema = $releaseSchema
$index.releases += New-IndexEntry 'v1.10.1+alternate'
Assert-Equal (Get-ReleaseEntry $index).version 'v1.10.1+alternate' 'equal SemVer precedence follows Hub ordinal order'
$Version = 'v5.0.0-rc.1'
Assert-Equal (Get-ReleaseEntry $index).version $Version 'explicit install accepts a compatible prerelease'
$Version = ''
$arch = 'arm64'
Assert-Equal (Get-ReleaseEntry $index).version 'v2.0.0' 'arm64 selects its own target'
$Variant = 'custom'
Assert-Error { Get-ReleaseEntry $index } 'compatible stable release'
$Variant = 'standard'
$arch = 'amd64'
$index.releases[2].prerelease = $false
Assert-Equal (Get-ReleaseEntry $index).version 'v1.10.1+alternate' 'a prerelease tag cannot be marked stable'

$folder = [pscustomobject]@{ Tasks = @() }
$folder | Add-Member -MemberType ScriptMethod -Name GetTasks -Value { param($Flags) return $this.Tasks }
$userSid = 'S-1-5-21-1-2-3-1001'
$otherSid = 'S-1-5-21-1-2-3-1002'
$taskName = "$legacyTaskName-$userSid"
$folder.Tasks = @((New-TaskFixture $legacyTaskName $otherSid), (New-TaskFixture "$legacyTaskName-$otherSid" $otherSid))
Assert-Equal (Get-AgentTask -IncludeLegacy) $null 'another Windows account cannot occupy the current account task'
$folder.Tasks = @((New-TaskFixture $legacyTaskName $userSid), (New-TaskFixture "$legacyTaskName-$otherSid" $otherSid))
Assert-Equal (Get-AgentTask -IncludeLegacy).Name $legacyTaskName 'the existing current-user task is reusable'
Assert-Equal (Get-AgentTask) $null 'normal operations stay within the task name already selected'
$folder.Tasks += New-TaskFixture $taskName $userSid
Assert-Equal (Get-AgentTask -IncludeLegacy).Name $taskName 'the SID-scoped task takes precedence'

$temp = Join-Path ([IO.Path]::GetTempPath()) ('rmcp-installer-test-' + [Guid]::NewGuid().ToString('N'))
$listener = $null
$server = $null
try {
    [void][IO.Directory]::CreateDirectory($temp)
    $archive = Join-Path $temp 'fixture.zip'
    $zip = [IO.Compression.ZipFile]::Open($archive, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($name in $packageFiles) {
            $stream = $zip.CreateEntry($name).Open()
            try { $stream.WriteByte(1) } finally { $stream.Dispose() }
        }
    } finally { $zip.Dispose() }

    $arch = 'amd64'
    $tag = 'v2.10.0'
    $openssl = Get-Command openssl -CommandType Application | Select-Object -First 1
    $key = Join-Path $temp 'test-private.pem'
    $pub = Join-Path $temp 'test-public.der'
    $claimPath = Join-Path $temp 'test.claim'
    $sigPath = Join-Path $temp 'test.sig'
    $sha = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    $size = [IO.FileInfo]::new($archive).Length
    $claim = @("ha1bara-remote-mcp-installer-v$releaseSchema", "version=$tag", 'os=windows', 'arch=amd64', 'variant=standard',
        'format=zip', "size=$size", "sha256=$sha", '') -join [char]10
    [IO.File]::WriteAllText($claimPath, $claim, [Text.Encoding]::ASCII)
    Invoke-TestOpenSSL @('genpkey', '-algorithm', 'ED25519', '-out', $key)
    Invoke-TestOpenSSL @('pkey', '-in', $key, '-pubout', '-outform', 'DER', '-out', $pub)
    Invoke-TestOpenSSL @('pkeyutl', '-sign', '-rawin', '-inkey', $key, '-in', $claimPath, '-out', $sigPath)
    $pubBytes = [IO.File]::ReadAllBytes($pub)[12..43]
    $kid = ConvertTo-Base64Url ([Security.Cryptography.SHA256]::HashData([byte[]]$pubBytes)[0..5])
    $verifyKeys = @('ed25519:' + (ConvertTo-Base64Url $pubBytes))

    $installerEntry = [ordered]@{
        os = 'windows'; arch = 'amd64'; variant = 'standard'; format = 'zip'
        path = 'windows/amd64/agent.zip'; size = $size; sha256 = $sha
        signatures = @(@{ kid = $kid; sig = ConvertTo-Base64Url ([IO.File]::ReadAllBytes($sigPath)) })
    }
    $manifest = [ordered]@{
        schema = $releaseSchema; version = $tag; commit = 'b' * 40; published_at = '2026-12-09T10:00:00Z'; tunnel_proto = $tunnelProto
        assets = @(@{ os = 'windows'; arch = 'amd64'; variant = 'standard'; path = 'windows/amd64/agent.exe'; size = 1; sha256 = 'c' * 64 })
        installers = @($installerEntry)
    }
    $manifest.schema = $releaseSchema + 1
    $Version = $tag
    Assert-Error { Get-InstallerEntry $manifest } 'Invalid schema'
    $manifest.schema = $releaseSchema
    $manifestPath = Join-Path $temp 'fixture-manifest.json'
    [IO.File]::WriteAllText($manifestPath, (ConvertTo-Json -InputObject $manifest -Depth 8))
    $published = New-IndexEntry $tag
    $published.manifest_sha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $published.manifest_size = [IO.FileInfo]::new($manifestPath).Length
    $onlineIndex = @{ schema = $releaseSchema; generated_at = $manifest.published_at; releases = @((New-IndexEntry 'v3.0.0-rc.1'), $published) }
    $indexPath = Join-Path $temp 'fixture-index.json'
    [IO.File]::WriteAllText($indexPath, (ConvertTo-Json -InputObject $onlineIndex -Depth 8))
    $routes = @{ '/index.json' = $indexPath; "/$tag/release.json" = $manifestPath; "/$tag/windows/amd64/agent.zip" = $archive }
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $server = Start-ThreadJob -ArgumentList $listener, $routes -ScriptBlock {
        param($Listener, $Routes)
        $crlf = [string][char]13 + [char]10
        while ($true) {
            try { $client = $Listener.AcceptTcpClient() } catch { return }
            try {
                $stream = $client.GetStream()
                $reader = [IO.StreamReader]::new($stream)
                $target = $reader.ReadLine().Split(' ')[1]
                while ($reader.ReadLine()) { }
                $payload = [byte[]]::new(0)
                if (!$Routes.ContainsKey($target)) {
                    $status = '404 Not Found'
                } else {
                    $status = '200 OK'
                    $payload = [IO.File]::ReadAllBytes($Routes[$target])
                }
                $headers = "HTTP/1.1 $status" + $crlf + "Content-Length: $($payload.Length)" + $crlf + 'Connection: close' + $crlf + $crlf
                $stream.Write([Text.Encoding]::ASCII.GetBytes($headers))
                if ($payload) { $stream.Write([byte[]]$payload) }
            } finally { $client.Dispose() }
        }
    }

    $agent = Join-Path $temp 'not-yet-installed.exe'
    $configPath = Join-Path $temp 'not-yet-installed.json'
    $ReleaseBaseUrl = "http://127.0.0.1:$($listener.LocalEndpoint.Port)"
    $ReleaseManifest = ''
    $PackagePath = ''
    $ExpectedSha256 = ''
    $Version = ''
    $onlineStage = Join-Path $temp 'online'
    [void][IO.Directory]::CreateDirectory($onlineStage)
    Assert-Equal (Stage-InstallerPackage $onlineStage) $tag 'online staging carries the selected exact version into the build check'
    Assert-Equal ([IO.File]::Exists((Join-Path $onlineStage 'ha1bara-remote-mcp-agent-recovery.exe'))) $true 'the verified package stages the recovery helper under its published name'

    $savedVerifyKeys = $verifyKeys
    $verifyKeys = @('ed25519:' + (ConvertTo-Base64Url ([byte[]]::new(32))))
    $wrongKeyStage = Join-Path $temp 'wrong-key'
    [void][IO.Directory]::CreateDirectory($wrongKeyStage)
    Assert-Error { Stage-InstallerPackage $wrongKeyStage } 'no valid Ed25519 signature'
    Assert-Equal ([IO.File]::Exists((Join-Path $wrongKeyStage 'agent.zip'))) $false 'signature failure precedes package download'
    $verifyKeys = $savedVerifyKeys

    $ReleaseBaseUrl = ''
    $PackagePath = $archive
    $ReleaseManifest = $manifestPath
    $Version = $tag
    $offlineStage = Join-Path $temp 'offline'
    [void][IO.Directory]::CreateDirectory($offlineStage)
    Assert-Equal (Stage-InstallerPackage $offlineStage) $tag 'offline staging accepts a separately supplied signed manifest'
    Assert-Equal ([IO.File]::Exists((Join-Path $offlineStage $agentName))) $true 'offline staging does not depend on preinstalled files'

    $ReleaseManifest = ''
    $ExpectedSha256 = '0' * 64
    $failedStage = Join-Path $temp 'failed'
    [void][IO.Directory]::CreateDirectory($failedStage)
    Assert-Error { Stage-InstallerPackage $failedStage } 'does not match'
    Assert-Equal ([IO.File]::Exists((Join-Path $failedStage $agentName))) $false 'a digest failure precedes extraction'

    $unattended = $false
    $CreateWorkspace = $false
    $answers = [Collections.Generic.Queue[string]]::new()
    $workspace = Join-Path $temp 'workspace'
    $extra = Join-Path $temp 'extra root'
    $answers.Enqueue($workspace)
    $answers.Enqueue($extra)
    $answers.Enqueue('y')
    function Read-Host([string]$Prompt) { return $answers.Dequeue() }
    $downloadedConfig = Join-Path $temp 'agent.json'
    [IO.File]::WriteAllText($downloadedConfig, (ConvertTo-Json -InputObject @{
        device_id = 'fixture'; hub_ws_url = 'wss://example.test/agent'; workspace = 'CHANGE_ME'; token_env = $tokenName
    }))
    $proposed = Get-ProposedConfig $downloadedConfig $true
    Assert-Equal $proposed.workspace $workspace 'the default configuration accepts a host-specific workspace'
    Assert-Equal $proposed.files.allowed_roots[0] $extra 'the initial wizard accepts an additional root'
    Assert-Equal ([IO.Directory]::Exists($workspace)) $true 'the installer creates a workspace only after confirmation'
    Assert-Equal $answers.Count 0 'the default wizard asked all expected questions'
} finally {
    if ($listener) { $listener.Stop() }
    if ($server) { $server | Remove-Job -Force }
    if ([IO.Directory]::Exists($temp)) { [IO.Directory]::Delete($temp, $true) }
}

Write-Host 'Windows installer release and task selection fixtures passed.'
