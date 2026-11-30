#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$InstallDirectory = $PSScriptRoot,
    [switch]$Unregister,
    [switch]$ReplaceExisting
)
$ErrorActionPreference = 'Stop'
if ($Unregister -and $ReplaceExisting) {
    throw '-Unregister and -ReplaceExisting cannot be combined.'
}
$directory = (Resolve-Path -LiteralPath $InstallDirectory).Path
$sources = @{
    'dev.shellumi.app' = 'shellumi-app.exe'
    'dev.shellumi.cli' = 'shellumi-cli.exe'
}
$base = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application'
# Validate every source before writing any registry values.
foreach ($source in $sources.Keys) {
    $file = Join-Path $directory $sources[$source]
    $key = Join-Path $base $source
    if (-not $Unregister -and -not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Missing executable: $file"
    }
    if (Test-Path -LiteralPath $key) {
        $current = (Get-ItemProperty -LiteralPath $key).PSObject.Properties['EventMessageFile']
        if ($null -eq $current -or $current.Value -ine $file) {
            if ($Unregister -or -not $ReplaceExisting) {
                throw "Event source $source belongs to another installation. No registry changes made."
            }
        }
    }
}
foreach ($source in $sources.Keys) {
    $file = Join-Path $directory $sources[$source]
    $key = Join-Path $base $source
    if ($Unregister) {
        if ((Test-Path -LiteralPath $key) -and $PSCmdlet.ShouldProcess($key, 'Unregister Shellumi event source')) {
            Remove-Item -LiteralPath $key -ErrorAction Stop
        }
    } elseif ($PSCmdlet.ShouldProcess($key, 'Register Shellumi event source')) {
        New-Item -Path $key -Force | Out-Null
        New-ItemProperty -LiteralPath $key -Name EventMessageFile -PropertyType ExpandString -Value $file -Force | Out-Null
        New-ItemProperty -LiteralPath $key -Name TypesSupported -PropertyType DWord -Value 7 -Force | Out-Null
    }
}
