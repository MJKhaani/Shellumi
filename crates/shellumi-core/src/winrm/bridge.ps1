# Fixed Windows PowerShell worker. No inbound text is evaluated locally.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
function Send-Response($kind, $value) {
    $packet = @{ kind = $kind; value = $value } | ConvertTo-Json -Compress
    [Console]::WriteLine($packet)
}
$session = $null
$secret = $null
try {
    try {
        $request = [Console]::ReadLine() | ConvertFrom-Json
        $uri = [Uri]$request.uri
        if (!$uri.IsAbsoluteUri -or $uri.Scheme -cne 'https' -or $uri.UserInfo -or
            $uri.Query -or $uri.Fragment -or $uri.AbsolutePath -cne '/wsman' -or
            !$request.user -or !$request.password) { throw 'Invalid session input' }
        $secret = ConvertTo-SecureString -String $request.password -AsPlainText -Force
        $credential = [PSCredential]::new($request.user, $secret)
        $request = $null
        $configuration = New-PSSessionOption -OpenTimeout 12000 -OperationTimeout 30000 -ProxyAccessType NoProxyServer -MaximumReceivedDataSizePerCommand 1048576 -MaximumReceivedObjectSize 262144
        $session = New-PSSession -ConnectionUri $uri -Authentication Negotiate -Credential $credential -SessionOption $configuration
        $credential = $null
        $secret.Dispose()
        $secret = $null
        if ($session.State -ne 'Opened') { throw 'Session not opened' }
    } catch {
        # Pre-auth errors may contain account or transport details. Do not forward them.
        Send-Response 'connect_error' ''
        exit 1
    }
    Send-Response 'ready' ''
    while ($null -ne ($line = [Console]::ReadLine())) {
        if (!$line) { continue }
        try {
            $command = [ScriptBlock]::Create($line)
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
            Send-Response 'output' ($output.ToString())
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
