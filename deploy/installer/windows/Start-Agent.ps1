param([switch]$ProbeOnly)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest

$credential = Join-Path $PSScriptRoot 'agent.token.dpapi'
$agentExecutable = Join-Path $PSScriptRoot 'ha1bara-remote-mcp-agent.exe'
$forwardPath = Join-Path $PSScriptRoot 'forward.json'
$forward = if (Test-Path -LiteralPath $forwardPath -PathType Leaf) {
    Get-Content -LiteralPath $forwardPath -Raw | ConvertFrom-Json
} else { $null }
if ($ProbeOnly -and !$forward) { throw 'No SSH forwarding configuration is installed' }
if ($forward) {
    if ($forward.local_port -isnot [long] -and $forward.local_port -isnot [int] -or
        $forward.local_port -lt 1 -or $forward.local_port -gt 65535 -or
        $forward.host -isnot [string] -or $forward.host -notmatch '\A[^-\s\p{C}][^\s\p{C}]*\z' -or
        $forward.destination -isnot [string] -or
        $forward.destination -notmatch '\A(?:\[[0-9a-fA-F:]+\]|[^:\s\p{C}]+):([0-9]{1,5})\z' -or
        [int]$Matches[1] -lt 1 -or [int]$Matches[1] -gt 65535 -or
        $forward.ssh -isnot [string] -or [string]::IsNullOrWhiteSpace($forward.ssh)) {
        throw 'Invalid SSH configuration in forward.json'
    }
}
if (!$ProbeOnly -and !(Test-Path -LiteralPath $credential -PathType Leaf)) {
    throw 'Provision the Agent credential before starting its task'
}

Add-Type -Path (Join-Path $PSScriptRoot 'SupervisorJob.cs')
[RemoteMcpSupervisor.Job]::BindCurrentProcess()
if (!$ProbeOnly) { Add-Type -AssemblyName System.Security.Cryptography.ProtectedData }

function New-ChildStartInfo([string]$FileName, [string[]]$Arguments) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $FileName
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = $PSScriptRoot
    foreach ($item in $Arguments) { $info.ArgumentList.Add($item) }
    foreach ($name in @($info.Environment.Keys)) {
        if ($name.StartsWith('REMOTE_MCP_', [StringComparison]::OrdinalIgnoreCase) -or
            $name.StartsWith('AGENT_RELEASE_SIGNING_', [StringComparison]::OrdinalIgnoreCase)) {
            [void]$info.Environment.Remove($name)
        }
    }
    return $info
}

function Start-AgentChild {
    $config = Join-Path $PSScriptRoot 'agent.json'
    $settings = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json -AsHashtable
    if ($settings['token_env'] -cne 'REMOTE_MCP_AGENT_TOKEN') {
        throw 'agent.json must set token_env to REMOTE_MCP_AGENT_TOKEN'
    }
    $info = New-ChildStartInfo $agentExecutable @('-config', $config)
    $scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser
    $protected = [IO.File]::ReadAllBytes($credential)
    $plain = [System.Security.Cryptography.ProtectedData]::Unprotect($protected, $null, $scope)
    try {
        $info.Environment['REMOTE_MCP_AGENT_TOKEN'] = [Text.Encoding]::UTF8.GetString($plain)
        return [Diagnostics.Process]::Start($info)
    } finally {
        [void]$info.Environment.Remove('REMOTE_MCP_AGENT_TOKEN')
        [Array]::Clear($plain, 0, $plain.Length)
    }
}

function Start-ForwardChild([int]$LocalPort) {
    $bind = "127.0.0.1:$($localPort):$($forward.destination)"
    $arguments = @(
        '-N', '-T', '-L', $bind,
        '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=yes',
        '-o', 'ExitOnForwardFailure=yes',
        '-o', 'ServerAliveInterval=15',
        '-o', 'ServerAliveCountMax=3',
        '-o', 'ConnectTimeout=8'
    )
    if ($ProbeOnly) { $arguments += @('-o', 'UpdateHostKeys=no') }
    $arguments += $forward.host
    $info = New-ChildStartInfo $forward.ssh $arguments
    return [Diagnostics.Process]::Start($info)
}

function Stop-Child([Diagnostics.Process]$Child) {
    if (!$Child) { return }
    try {
        if (!$Child.HasExited) {
            try { $Child.Kill() } catch [InvalidOperationException] {
                if (!$Child.HasExited) { throw }
            }
            if (!$Child.WaitForExit(5000)) { throw 'Timed out waiting for a managed process to exit' }
        }
    } finally {
        $Child.Dispose()
    }
}

function Stop-RemainingAgents {
    # If the forward closed during a handoff, the old Agent might already have
    # spawned its replacement. Wait for the same Job to have no Agent left.
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    while ($true) {
        $agents = @([RemoteMcpSupervisor.Job]::FindAgents($agentExecutable))
        if ($agents.Count -eq 0) { return }
        if ([DateTime]::UtcNow -ge $deadline) {
            foreach ($child in $agents) { $child.Dispose() }
            throw 'Timed out clearing Agent processes after the SSH forward exited'
        }
        try {
            foreach ($child in $agents) { Stop-Child $child }
        } finally {
            foreach ($child in $agents) { $child.Dispose() }
        }
    }
}

function Restore-InterruptedUpdate {
    if (Test-Path -LiteralPath $agentExecutable -PathType Leaf) { return }
    $recoveryExecutable = Join-Path $PSScriptRoot 'ha1bara-remote-mcp-agent-recovery.exe'
    $pins = [RemoteMcpSupervisor.Job]::PinRecoveryExecutable($recoveryExecutable)
    try {
        $info = New-ChildStartInfo $recoveryExecutable @()
        $info.RedirectStandardError = $true
        $recovery = [Diagnostics.Process]::Start($info)
        try {
            $diagnostic = $recovery.StandardError.ReadToEndAsync()
            if (!$recovery.WaitForExit(15000)) { throw 'Timed out restoring the interrupted Agent update' }
            $details = $diagnostic.GetAwaiter().GetResult().Trim()
            if ($recovery.ExitCode -ne 0) {
                throw "Could not restore the interrupted Agent update (exit $($recovery.ExitCode)): $details"
            }
            if ($details) { [Console]::Error.WriteLine($details) }
        } finally { Stop-Child $recovery }
        return $pins
    } catch {
        $pins.Dispose()
        throw
    }
}

function Watch-Agent([Diagnostics.Process]$SshForward) {
    $recoveryPins = Restore-InterruptedUpdate
    try {
        $installedHash = (Get-FileHash -LiteralPath $agentExecutable -Algorithm SHA256).Hash
        $agent = Start-AgentChild
    } finally {
        if ($recoveryPins) { $recoveryPins.Dispose() }
    }
    try {
        while ($true) {
            if ($SshForward) {
                while (!$SshForward.HasExited -and !$agent.HasExited) { Start-Sleep -Milliseconds 500 }
                if (!$agent.HasExited) { return }
            } else {
                $agent.WaitForExit()
            }

            $exitCode = $agent.ExitCode
            if ($exitCode -ne 0) { return $exitCode }
            $replacementHash = (Get-FileHash -LiteralPath $agentExecutable -Algorithm SHA256).Hash
            if ($replacementHash -eq $installedHash) { return $exitCode }
            if ($SshForward -and $SshForward.HasExited) { return }

            # The installer launches the replacement before exiting. Watch the
            # existing child in this Job instead of closing the Job on exit 0.
            $replacements = @([RemoteMcpSupervisor.Job]::FindAgents($agentExecutable))
            if ($replacements.Count -gt 1) {
                foreach ($child in $replacements) { $child.Dispose() }
                throw 'Multiple Agent processes found after executable replacement'
            }
            $agent.Dispose()
            $agent = $null
            $agent = if ($replacements.Count -eq 1) { $replacements[0] } else { Start-AgentChild }
            $installedHash = $replacementHash
        }
    } finally {
        try { Stop-Child $agent } finally {
            if ($SshForward -and $SshForward.HasExited) { Stop-RemainingAgents }
        }
    }
}

function Wait-Forward([Diagnostics.Process]$Child, [int]$LocalPort) {
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseProxy = $false
    $client = [Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(2)
    $deadline = [DateTime]::UtcNow.AddSeconds(14)
    try {
        while (!$Child.HasExited -and [DateTime]::UtcNow -lt $deadline) {
            $ownedListener = Get-NetTCPConnection -State Listen -LocalAddress '127.0.0.1' -LocalPort $localPort -OwningProcess $Child.Id -ErrorAction SilentlyContinue
            if ($ownedListener) {
                try {
                    $reply = $client.GetAsync("http://127.0.0.1:$localPort/agent/connect", [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
                    try {
                        if ($reply.StatusCode -eq [Net.HttpStatusCode]::Unauthorized -and !$Child.HasExited) { return $true }
                    } finally {
                        $reply.Dispose()
                    }
                } catch {
                    # A listener can be ready before SSH can open the upstream TCP channel.
                }
            }
            Start-Sleep -Milliseconds 300
        }
        return $false
    } finally {
        $client.Dispose()
    }
}

if (!$forward) {
    exit (Watch-Agent)
}

$localPort = [int]$forward.local_port
if ($ProbeOnly) {
    # Leave the installed supervisor's listener available while probing the same upstream.
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    try {
        $listener.Start()
        $localPort = $listener.LocalEndpoint.Port
    } finally {
        $listener.Stop()
    }
}

while ($true) {
    $ssh = $null
    try {
        $ssh = Start-ForwardChild $localPort
        if (Wait-Forward $ssh $localPort) {
            if ($ProbeOnly) {
                'Agent endpoint over the owned SSH forward returned HTTP 401'
                exit 0
            }
            $exitCode = Watch-Agent $ssh
            if ($null -ne $exitCode) { exit $exitCode }
        } elseif ($ProbeOnly) {
            [Console]::Error.WriteLine('The owned SSH forward did not reach an Agent endpoint returning HTTP 401')
            exit 3
        }
    } finally {
        Stop-Child $ssh
    }
    Start-Sleep -Seconds 5
}
