param(
    [string]$EnbExecutable,
    [string]$EpcExecutable,
    [string]$ClientExecutable,
    [switch]$B210ReceiveOnly,
    [switch]$ImsSip,
    [switch]$ImsIpsec,
    [switch]$ImsRingProbe,
    [switch]$ImsAnswerProbe,
    [switch]$Chat
)

$ErrorActionPreference = 'Stop'
if ($ImsAnswerProbe) { $ImsRingProbe = $true }
if ($ImsRingProbe) { $ImsIpsec = $true }
if ($ImsIpsec) { $ImsSip = $true }
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$logDirectory = Join-Path $repo ('build/verification/' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
$epc = Join-Path $repo 'build/windows-epc/srsepc/src/srsepc.exe'
if ($ImsSip -or $Chat) {
    $epc = Join-Path $repo 'build/windows-enb-probe/srsepc/src/srsepc.exe'
}
if ($EpcExecutable) {
    $epc = (Resolve-Path -LiteralPath $EpcExecutable).Path
}
if ($EnbExecutable) {
    $EnbExecutable = (Resolve-Path -LiteralPath $EnbExecutable).Path
    $uhdBin = Join-Path $repo '../drivers/uhd/runtime/ucrt64/bin'
    $env:PATH = "$uhdBin;$env:PATH"
}
if ($B210ReceiveOnly -and -not $EnbExecutable) {
    throw 'The B210 receive check requires -EnbExecutable.'
}
if ($B210ReceiveOnly) {
    $env:UHD_IMAGES_DIR = (Resolve-Path -LiteralPath (Join-Path $repo '../drivers/uhd')).Path
}
$client = Join-Path $repo 'build/windows-epc-components/srsepc/test/windows_s1_setup_smoke.exe'
if ($ClientExecutable) {
    $client = (Resolve-Path -LiteralPath $ClientExecutable).Path
}
$runtime = Join-Path $repo 'build/windows-deps/ucrt64/bin'
$engineBin = Split-Path -Parent $epc
$env:PATH = "$engineBin;$runtime;C:\msys64\ucrt64\bin;$env:PATH"
$adapter = 'srsEPC-verify-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$subnet = if ($Chat) { '10.0.1' } else { '198.18.143' }
$gateway = "$subnet.1"
$compatibility = if ($Chat) { 'true' } else { 'false' }
$enb = $null
$imsFirewallRule = $null
$espFirewallRule = $null

function Test-EnbEcho {
    $loopback = [Net.IPAddress]::Loopback
    $local = [Net.IPEndPoint]::new($loopback, 0)
    $receiver = [Net.IPEndPoint]::new([Net.IPAddress]::Parse('127.0.0.2'), 2152)
    $sender = [Net.IPEndPoint]::new($loopback, 0)
    $udp = [Net.Sockets.UdpClient]::new($local)
    try {
        $udp.Client.ReceiveTimeout = 500
        $request = [byte[]](0x32, 1, 0, 4, 0, 0, 0, 0, 0x1a, 0x2b, 0, 0)
        for ($attempt = 0; $attempt -lt 20; $attempt++) {
            $null = $udp.Send($request, $request.Length, $receiver)
            try {
                $reply = $udp.Receive([ref]$sender)
            } catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause -is [Net.Sockets.SocketException] -and $cause.SocketErrorCode -in 'TimedOut', 'ConnectionReset') {
                    Start-Sleep -Milliseconds 150
                    continue
                }
                throw
            }
            if ($sender.ToString() -eq $receiver.ToString() -and $reply.Length -eq 14 -and
                $reply[0] -eq 0x32 -and $reply[1] -eq 2 -and $reply[2] -eq 0 -and $reply[3] -eq 6 -and
                $reply[8] -eq 0x1a -and $reply[9] -eq 0x2b -and $reply[12] -eq 14 -and $reply[13] -eq 0) {
                return
            }
            throw 'The eNB returned an unexpected GTP-U Echo Response.'
        }
        throw 'The eNB did not reply to GTP-U Echo.'
    } finally {
        $udp.Dispose()
    }
}

New-Item -ItemType Directory -Path $logDirectory | Out-Null
Write-Output "Verification logs: $logDirectory"
@"
[mme]
mcc = 901
mnc = 70
tac = 0x0007
mme_bind_addr = 127.0.0.1
apn = test
integrity_algo = EIA2
lab_vops_compatibility = $compatibility
[hss]
db_file = ue-synthetic.csv
[spgw]
gtpu_bind_addr = 127.0.0.1
sgi_if_addr = $gateway
sgi_if_name = $adapter
[log]
filename = epc.log
all_level = info
all_hex_limit = 0
"@ | Set-Content -LiteralPath (Join-Path $logDirectory 'epc-test.conf') -Encoding Ascii
"fixture,mil,901700000000001,000102030405060708090a0b0c0d0e0f,opc,0f0e0d0c0b0a09080706050403020100,8000,000000000000,9,$subnet.2" |
    Set-Content -LiteralPath (Join-Path $logDirectory 'ue-synthetic.csv') -Encoding Ascii

if ($ImsSip -or $Chat) {
    @'

[sms]
subscribers = sms-synthetic.csv
port = 4087
lab_combined_attach = true
'@ | Add-Content -LiteralPath (Join-Path $logDirectory 'epc-test.conf') -Encoding Ascii
    if ($Chat) {
        @'
pc_number = 09051945
alert_number = 811
chat_history = chats.tsv
'@ | Add-Content -LiteralPath (Join-Path $logDirectory 'epc-test.conf') -Encoding Ascii
    }
    if ($ImsSip) {
        @"
[ims]
pcscf_ipv4 = $gateway
lab_vops_probe_imsi = 901700000000003
lab_registrar = true
"@ | Add-Content -LiteralPath (Join-Path $logDirectory 'epc-test.conf') -Encoding Ascii
    }
    if ($ImsIpsec) {
        'lab_ipsec = true' | Add-Content -LiteralPath (Join-Path $logDirectory 'epc-test.conf') -Encoding Ascii
    }
    if ($ImsRingProbe) {
        'lab_ring_probe = true' | Add-Content -LiteralPath (Join-Path $logDirectory 'epc-test.conf') -Encoding Ascii
    }
    2..3 | ForEach-Object {
        "fixture-$_,mil,90170000000000$_,000102030405060708090a0b0c0d0e0f,opc,0f0e0d0c0b0a09080706050403020100,8000,000000000000,9,$subnet.$($_ + 1)"
    } | Add-Content -LiteralPath (Join-Path $logDirectory 'ue-synthetic.csv') -Encoding Ascii
    1..3 | ForEach-Object { "90170000000000$_,$(200 + $_)" } |
        Set-Content -LiteralPath (Join-Path $logDirectory 'sms-synthetic.csv') -Encoding Ascii
}

$serverSeconds = if ($B210ReceiveOnly) { 30 } elseif ($EnbExecutable -or $ImsRingProbe) { 25 } else { 18 }
$serverWaitMs = ($serverSeconds + 2) * 1000
$launch = @{
    FilePath = $epc
    ArgumentList = "epc-test.conf --run-for-seconds $serverSeconds"
    WorkingDirectory = $logDirectory
    RedirectStandardOutput = (Join-Path $logDirectory 'epc-stdout.log')
    RedirectStandardError = (Join-Path $logDirectory 'epc-stderr.log')
    WindowStyle = 'Hidden'
    PassThru = $true
}
$server = Start-Process @launch
try {
    $startup = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ($server.HasExited) { throw "EPC exited during startup with status $($server.ExitCode)." }
        Start-Sleep -Milliseconds 150
        $address = Get-NetIPAddress -InterfaceAlias $adapter -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object IPAddress -eq $gateway
    } until ($address -or $startup.Elapsed.TotalSeconds -ge 10)
    if (-not $address) { throw "EPC did not configure the expected test SGi address." }
    if ($ImsSip) {
        $sipPorts = if ($ImsIpsec) { @('5060','5062','5064') } else { @('5060') }
        $imsFirewallRule = New-NetFirewallRule -Name "$adapter-IMS" -DisplayName "$adapter-IMS" -Direction Inbound `
            -Action Allow -Protocol UDP -LocalAddress $gateway -LocalPort $sipPorts -RemoteAddress "$subnet.0/24" `
            -Program $epc -InterfaceAlias $adapter
        if ($ImsIpsec) {
            $espFirewallRule = New-NetFirewallRule -Name "$adapter-ESP" -DisplayName "$adapter-ESP" -Direction Inbound `
                -Action Allow -Protocol 50 -LocalAddress $gateway -RemoteAddress "$subnet.0/24" -InterfaceAlias $adapter
        }
    }

    if ($EnbExecutable) {
        foreach ($name in 'sib', 'rr', 'rb') {
            Copy-Item -LiteralPath (Join-Path $repo "srsenb/$name.conf.example") -Destination (Join-Path $logDirectory "$name.conf")
        }
        $radioDevice = if ($B210ReceiveOnly) { 'uhd' } else { 'file' }
        $radioArgs = if ($B210ReceiveOnly) { 'type=b200,rx_only=true,num_recv_frames=128,master_clock_rate=23040000' }
            else { 'tx_file=NUL,base_srate=23040000' }
        @"
[enb]
enb_id = 0x19a
name = windows-lte-check
mcc = 901
mnc = 70
mme_addr = 127.0.0.1
s1c_bind_addr = 127.0.0.2
gtp_bind_addr = 127.0.0.2
n_prb = 25
[rf]
device_name = $radioDevice
device_args = $radioArgs
tx_gain = 0
rx_gain = 0
[log]
filename = enb.log
all_level = warning
s1ap_level = info
gtpu_level = info
all_hex_limit = 0
"@ | Set-Content -LiteralPath (Join-Path $logDirectory 'enb-test.conf') -Encoding Ascii
        $enbLaunch = @{
            FilePath = $EnbExecutable
            ArgumentList = 'enb-test.conf --run-for-seconds 5'
            WorkingDirectory = $logDirectory
            RedirectStandardOutput = (Join-Path $logDirectory 'enb-stdout.log')
            RedirectStandardError = (Join-Path $logDirectory 'enb-stderr.log')
            WindowStyle = 'Hidden'
            PassThru = $true
        }
        $enb = Start-Process @enbLaunch
        Test-EnbEcho
        '[PASS] Native eNB replied to a loopback GTP-U Echo Request on S1-U.' | Tee-Object -FilePath (Join-Path $logDirectory 'lte-result.log')
    }

    $clientArgs = @('127.0.0.1')
    if ($ImsSip) {
        $imsMode = if ($ImsAnswerProbe) { 'ims-answer' } elseif ($ImsRingProbe) { 'ims-ring' } `
                   elseif ($ImsIpsec) { 'ims-ipsec' } else { 'ims-sip' }
        $clientArgs += @('4087', $imsMode, 'lab-combined')
    }
    if ($Chat) {
        if (-not $ImsSip) { $clientArgs += @('4087', 'lab-combined') }
        $clientArgs += 'chat'
    }
    & $client @clientArgs | Tee-Object -FilePath (Join-Path $logDirectory 's1-client.log')
    if ($LASTEXITCODE -eq 0 -and $Chat) {
        $rows = @(Get-Content -LiteralPath (Join-Path $logDirectory 'chats.tsv') | Where-Object { $_ })
        if ($rows.Count -ne 5 -or
            -not ($rows -match '\t09051945\t201\t50432074657374$') -or
            -not ($rows -match '\t09051945\t203\t50432074657374$') -or
            -not ($rows -match '\t811\t201\t50432074657374$') -or
            -not ($rows -match '\t811\t202\t50432074657374$') -or
            -not ($rows -match '\t201\t09051945\t4869$')) {
            throw 'Unexpected PC chat history or a private relay was persisted.'
        }
        Write-Output 'PC and 811 history saved. Private relay absent from chat history.'
    }
    $clientExit = $LASTEXITCODE
    if ($enb) {
        if ((-not $enb.WaitForExit(14000)) -or $enb.ExitCode -ne 0) {
            throw 'The native eNB did not stop cleanly.'
        }
        $enbLog = Join-Path $logDirectory 'enb.log'
        if (-not (Select-String -LiteralPath $enbLog -SimpleMatch 'S1Setup procedure completed successfully' -Quiet)) {
            throw 'The native eNB did not complete S1 Setup with the native EPC.'
        }
        if ($B210ReceiveOnly) {
            $enbOutput = Join-Path $logDirectory 'enb-stdout.log'
            if (-not (Select-String -LiteralPath $enbOutput -SimpleMatch 'TX streamer disabled' -Quiet) -or
                -not (Select-String -LiteralPath $enbOutput -Pattern 'RX-only: [1-9][0-9]* samples per channel received' -Quiet)) {
                throw 'The native eNB did not report successful receive-only streaming.'
            }
            '[PASS] The eNB received live samples from B210 with the TX streamer disabled.' |
                Tee-Object -FilePath (Join-Path $logDirectory 'lte-result.log') -Append
        }
        "[PASS] Native eNB completed S1 Setup against native EPC using $radioDevice and exited with status 0." |
            Tee-Object -FilePath (Join-Path $logDirectory 'lte-result.log') -Append
    }
    if (-not $server.WaitForExit($serverWaitMs)) { throw "EPC did not stop after the requested runtime." }
    if ($server.ExitCode -ne 0) { throw "EPC exited with status $($server.ExitCode)." }
    if (Get-NetAdapter -Name $adapter -ErrorAction SilentlyContinue) { throw "Test SGi adapter still exists after EPC exit." }
    if ($clientExit -ne 0) { throw "S1 Setup or synthetic attach verification failed with status $clientExit." }
    if (-not (Select-String -LiteralPath (Join-Path $logDirectory 'epc.log') -SimpleMatch 'Activated EPS Bearer: Bearer id 5' -Quiet)) {
        throw "EPC did not log activation of the default EPS bearer."
    }
    if ($ImsRingProbe) {
        $required = @('Lab IMS received protected SIP 180 Ringing')
        $required += if ($ImsAnswerProbe) {
            @('Lab IMS sent protected SIP BYE','Lab IMS ring probe ended with SIP 200')
        } else {
            @('Lab IMS sent protected SIP CANCEL','Lab IMS ring probe ended with SIP 487')
        }
        foreach ($message in $required) {
            if (-not (Select-String -LiteralPath (Join-Path $logDirectory 'epc.log') -SimpleMatch $message -Quiet)) {
                throw "EPC did not log: $message"
            }
        }
    }
    '[PASS] EPC started, answered S1 Setup, registered the synthetic subscriber, activated bearer 5 and removed the SGi adapter on exit.' |
        Tee-Object -FilePath (Join-Path $logDirectory 'startup-result.log')
} finally {
    if ($espFirewallRule) {
        Remove-NetFirewallRule -Name $espFirewallRule.Name -ErrorAction Continue
    }
    if ($imsFirewallRule) {
        Remove-NetFirewallRule -Name $imsFirewallRule.Name -ErrorAction Continue
    }
    if ($enb -and -not $enb.HasExited -and -not $enb.WaitForExit(10000)) {
        Stop-Process -Id $enb.Id
    }
    if (-not $server.HasExited -and -not $server.WaitForExit($serverWaitMs)) {
        Stop-Process -Id $server.Id
    }
}
