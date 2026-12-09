param(
    [Parameter(Mandatory)][int]$Controller,
    [Parameter(Mandatory)][int]$Core,
    [Parameter(Mandatory)][string]$StopEvent
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$natName = 'LabLTE-Alpha-WinNAT'
$prefix = '10.0.1.0/24'
$owner = $null
$epc = $null
$event = $null
$lock = $null
$locked = $false
$ownsNat = $false
$restoreForwarding = $false
$adapter = $null
$failed = $false

function Write-Status([string]$state) {
    Set-Content -LiteralPath 'internet-status.txt' -Value $state -Encoding ascii
}

function Write-Log([string]$message) {
    Write-Output "$(Get-Date -Format 'HH:mm:ss')  $message"
}

try {
    $owner = [Diagnostics.Process]::GetProcessById($Controller)
    $epc = [Diagnostics.Process]::GetProcessById($Core)
    $event = [Threading.EventWaitHandle]::OpenExisting($StopEvent)
    $lock = [Threading.Mutex]::new($false, 'Global\LabLTE-Alpha-WinNAT')
    try { $locked = $lock.WaitOne(5000) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Another LabLTE internet session is still cleaning up.' }
    if ($owner.HasExited -or $epc.HasExited -or $event.WaitOne(0)) { return }

    $current = @(Get-NetNat)
    $legacy = @($current | Where-Object { $_.Name -eq $natName -and $_.InternalIPInterfaceAddressPrefix -eq '198.18.143.0/24' })
    if ($legacy.Count -eq 1 -and $current.Count -eq 1) {
        $legacy | Remove-NetNat -Confirm:$false
        $current = @()
        Write-Log 'Removed the previous LabLTE addressing rule.'
    }
    if ($current | Where-Object { $_.Name -ne $natName -or $_.InternalIPInterfaceAddressPrefix -ne $prefix }) {
        throw 'WinNAT already has a configuration owned by another network.'
    }
    $address = Get-NetIPAddress -InterfaceAlias 'LabLTE-Alpha' -AddressFamily IPv4 -IPAddress '10.0.1.1'
    if ($address.PrefixLength -ne 24) { throw 'The LabLTE adapter is missing its expected IPv4 prefix.' }
    $adapter = Get-NetIPInterface -InterfaceIndex $address.InterfaceIndex -AddressFamily IPv4
    if ($adapter.Forwarding -ne 'Enabled') {
        Set-NetIPInterface -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -Forwarding Enabled -PolicyStore ActiveStore
        $restoreForwarding = $true
    }
    if (-not $current.Count) {
        New-NetNat -Name $natName -InternalIPInterfaceAddressPrefix $prefix | Out-Null
    }
    $ownsNat = $true
    Write-Status 'ready'
    Write-Log "WinNAT active for $prefix through the Windows IPv4 route."

    while (-not $event.WaitOne(500) -and -not $owner.HasExited -and -not $epc.HasExited) { }
} catch {
    $failed = $true
    Write-Status 'unavailable'
    Write-Log "WinNAT unavailable. $($_.Exception.Message)"
} finally {
    if ($ownsNat) {
        try {
            Get-NetNat | Where-Object { $_.Name -eq $natName -and $_.InternalIPInterfaceAddressPrefix -eq $prefix } |
                Remove-NetNat -Confirm:$false
            Write-Log 'LabLTE WinNAT removed.'
        } catch { Write-Log "WinNAT cleanup failed. $($_.Exception.Message)" }
    }
    if ($restoreForwarding) {
        try {
            $currentAdapter = Get-NetIPInterface -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
            if ($currentAdapter.InterfaceAlias -eq 'LabLTE-Alpha') {
                Set-NetIPInterface -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -Forwarding Disabled -PolicyStore ActiveStore
            }
        } catch { Write-Log "Forwarding cleanup failed. $($_.Exception.Message)" }
    }
    if ($event) { $event.Dispose() }
    if ($owner) { $owner.Dispose() }
    if ($epc) { $epc.Dispose() }
    if ($locked) { $lock.ReleaseMutex() }
    if ($lock) { $lock.Dispose() }
}

if ($failed) { exit 1 }
