# Fixed Windows PowerShell worker. No inbound text is evaluated locally.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# A Rust process launched from PowerShell 7 can inherit module paths that
# Windows PowerShell 5.1 cannot load. Resolve the fixed worker's local
# commands only from its own system modules, not inherited or user paths.
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
function Send-Response($kind, $value, $directory = '') {
    $packet = @{ kind = $kind; value = $value; directory = $directory } | ConvertTo-Json -Compress
    [Console]::WriteLine($packet)
}
# Classify structured WinRM/WinHTTP/SSPI errors without forwarding their
# messages, identities, hostnames, credential objects, or server payloads.
function Get-ConnectFailure($stage, $failure) {
    if ($stage -cne 'connect') { return $stage }
    $ids = @(([string]$failure.FullyQualifiedErrorId -split ',', 2)[0])
    $codes = @()
    # Windows PowerShell can wrap a transport exception in its stopping error.
    # Look through a bounded cause chain, never exception messages.
    $exception = $failure.Exception
    for ($depth = 0; $null -ne $exception -and $depth -lt 6; $depth++) {
        if ($exception -is [System.Management.Automation.IContainsErrorRecord]) {
            $ids += ([string]$exception.ErrorRecord.FullyQualifiedErrorId -split ',', 2)[0]
        }
        $codes += @($exception.ErrorCode, $exception.HResult)
        $exception = $exception.InnerException
    }
    # PowerShell remoting maps native status codes to these stable FQID prefixes.
    foreach ($id in $ids) {
        switch -CaseSensitive ($id) {
            { $_ -cin @('ServerNotTrusted', 'WorkgroupCannotUseKerberos', 'CannotUseIPAddress') } { return 'server_trust' }
            'TargetUnknown' { return 'kerberos_target' }
            { $_ -cin @('ClientKerberosDisabled', 'InvalidAuthentication') } { return 'auth_policy' }
            { $_ -cin @('AccessDenied', 'AuthenticationFailed', 'LogonFailure', 'ExplicitCredentialsRequired', 'RemoteSessionDisallowed', 'RemoteConnectionDisallowed') } { return 'access' }
            'InvalidResourceUri' { return 'powershell_endpoint' }
            { $_ -cin @('ComputerNotFound', 'NetworkPathNotFound', 'CannotConnect', 'CannotConnectWinRMService', 'URLNotAvailable', 'WinRMOperationTimeout', 'WinRMHttpError') } { return 'listener' }
        }
    }
    foreach ($candidate in ($ids + $codes)) {
        $code = 0L
        if (![Int64]::TryParse([string]$candidate, [ref]$code) -or $code -lt -2147483648 -or $code -gt 4294967295) {
            continue
        }
        if ($code -lt 0) { $code += 4294967296 }
        # Normalize raw Win32 errors to their HRESULT_FROM_WIN32 equivalent.
        if ($code -gt 0 -and $code -le 65535) { $code += 2147942400 }
        switch ('{0:X8}' -f $code) {
            # WinRM server not trusted, IP-address policy, or mutual-authentication failures.
            { $_ -in @('803380E4', '803381BB', '803381F0') } { return 'server_trust' }
            # SSPI unknown target or wrong service principal.
            { $_ -in @('80090303', '80090322') } { return 'kerberos_target' }
            # SSPI could not contact an authentication authority.
            '80090311' { return 'domain_unavailable' }
            # WinRM client has disabled Negotiate or Kerberos.
            { $_ -in @('803380E1', '803380E2') } { return 'auth_policy' }
            # WinHTTP certificate/security failures.
            { $_ -in @('80072F05', '80072F06', '80072F0D', '80072F19', '80072F7D', '80072F8F') } { return 'tls' }
            # Access denied, logon failure, SSPI credentials failures and WinHTTP login failure.
            { $_ -in @('80070005', '8007052E', '8009030C', '8009030D', '8009030E', '80072EEF') } { return 'access' }
            # WinHTTP timeout, DNS, connection errors; WSMan cannot connect / HTTP 400.
            { $_ -in @('80072EE2', '80072EE7', '80072EFD', '80072EFE', '80338012', '80338171', '803381B9') } { return 'listener' }
        }
    }
    if ($failure.CategoryInfo.Category -in @('PermissionDenied', 'AuthenticationError')) {
        return 'access'
    }
    return 'connect'
}

$session = $null
$secret = $null
try {
    try {
        $stage = 'input'
        $request = [Console]::ReadLine() | ConvertFrom-Json
        $uri = [Uri]$request.uri
        $explicitHttp = ($request.http_message_encryption -is [bool]) -and ($request.http_message_encryption -eq $true)
        $isHttps = $uri.Scheme -ceq 'https'
        $isHttp = $uri.Scheme -ceq 'http'
        # Only an exact JSON boolean can opt one HTTPS connection out of certificate verification.
        $skipCertificateVerification = ($request.skip_certificate_verification -is [bool]) -and ($request.skip_certificate_verification -eq $true)
        if (!$uri.IsAbsoluteUri -or (!$isHttps -and !$isHttp) -or ($isHttp -ne $explicitHttp) -or
            ($isHttp -and $skipCertificateVerification) -or $uri.UserInfo -or $uri.Query -or
            $uri.Fragment -or $uri.AbsolutePath -cne '/wsman' -or !$request.user -or
            !$request.password) { throw 'Invalid session input' }
        $stage = 'credential_setup'
        $secret = ConvertTo-SecureString -String $request.password -AsPlainText -Force
        $credential = [PSCredential]::new($request.user, $secret)
        $request = $null
        $stage = 'options'
        $configuration = New-PSSessionOption -OpenTimeout 12000 -OperationTimeout 30000 -ProxyAccessType NoProxyServer -MaximumRedirection 0 -MaximumReceivedDataSizePerCommand 1048576 -MaximumReceivedObjectSize 262144
        # Negotiate must protect WS-Management messages, including when TLS is absent.
        $configuration.NoEncryption = $false
        $configuration.SkipCACheck = $skipCertificateVerification
        $configuration.SkipCNCheck = $skipCertificateVerification
        $configuration.SkipRevocationCheck = $skipCertificateVerification
        $stage = 'connect'
        $session = New-PSSession -ConnectionUri $uri -Authentication Negotiate -Credential $credential -SessionOption $configuration
        $credential = $null
        $secret.Dispose()
        $secret = $null
        if ($session.State -ne 'Opened') { throw 'Session not opened' }
    } catch {
        # Pre-auth errors may contain account or transport details. Do not forward them.
        Send-Response 'connect_error' (Get-ConnectFailure $stage $_)
        exit 1
    }
    function Get-RemoteDirectory($remoteSession) {
        # Run a fixed, read-only query in the authenticated remote runspace.
        # Never evaluate a server-supplied prompt on the client.
        try {
            $path = [string](Invoke-Command -Session $remoteSession -ScriptBlock {
                $ExecutionContext.SessionState.Path.CurrentLocation.Path
            } -HideComputerName -ErrorAction Stop)
            if ($path.Length -le 1024) { return $path }
        } catch {
            # A constrained endpoint may allow commands but not this query.
        }
        return ''
    }
    Send-Response 'ready' '' (Get-RemoteDirectory $session)
    while ($null -ne ($line = [Console]::ReadLine())) {
        if (!$line) { continue }
        try {
            $packet = $line | ConvertFrom-Json
            if ($packet.kind -ceq 'metrics') {
                try {
                    $sample = Invoke-Command -Session $session -ScriptBlock {
                        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
                        $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop |
                            Measure-Object -Property LoadPercentage -Average
                        if ($null -eq $cpu.Average -or !$os.TotalVisibleMemorySize) { throw 'Metrics unavailable' }
                        $received = $null
                        $sent = $null
                        try {
                            $active = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
                            if ($active.Length) {
                                $stats = @($active | Get-NetAdapterStatistics -ErrorAction Stop)
                                if ($stats.Length) {
                                    $received = [uint64]0
                                    $sent = [uint64]0
                                    foreach ($adapter in $stats) {
                                        $received += [uint64]$adapter.ReceivedBytes
                                        $sent += [uint64]$adapter.SentBytes
                                    }
                                }
                            }
                        } catch { $received = $null; $sent = $null }
                        [pscustomobject]@{
                            cpu_percent = [double]$cpu.Average
                            total_memory_bytes = [uint64]$os.TotalVisibleMemorySize * 1024
                            available_memory_bytes = [uint64]$os.FreePhysicalMemory * 1024
                            received_bytes = $received
                            sent_bytes = $sent
                        }
                    } -ErrorAction Stop
                    $json = @{
                        cpu_percent = $sample.cpu_percent
                        total_memory_bytes = $sample.total_memory_bytes
                        available_memory_bytes = $sample.available_memory_bytes
                        received_bytes = $sample.received_bytes
                        sent_bytes = $sample.sent_bytes
                    } | ConvertTo-Json -Compress
                    Send-Response 'metrics' $json
                } catch {
                    if ($session.State -ne 'Opened') {
                        Send-Response 'disconnected' ''
                        exit 1
                    }
                    Send-Response 'metrics_unavailable' ''
                }
                continue
            }
            if ($packet.kind -cne 'invoke' -or $packet.command -isnot [string]) {
                Send-Response 'command_error' ''
                continue
            }
            $command = [ScriptBlock]::Create($packet.command)
            $output = [System.Text.StringBuilder]::new()
            Invoke-Command -Session $session -ScriptBlock $command -ErrorAction Continue *>&1 |
                Out-String -Stream | ForEach-Object {
                    $remaining = 8192 - $output.Length
                    if ($remaining -gt 0) {
                        $limited = $_.Substring(0, [Math]::Min($_.Length, $remaining))
                        [void]$output.Append($limited)
                        if ($output.Length -lt 8192) { [void]$output.Append([char]10) }
                    }
                }
            if ($session.State -ne 'Opened') {
                Send-Response 'disconnected' ''
                exit 1
            }
            Send-Response 'output' ($output.ToString()) (Get-RemoteDirectory $session)
        } catch {
            if ($session.State -ne 'Opened') {
                Send-Response 'disconnected' ''
                exit 1
            }
            Send-Response 'command_error' ''
        }
    }
} finally {
    if ($secret) { $secret.Dispose() }
    if ($session) { Remove-PSSession -Session $session -ErrorAction SilentlyContinue }
}
