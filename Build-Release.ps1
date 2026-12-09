param(
    [Parameter(Mandatory)][string]$WintunRoot,
    [string]$UhdImages,
    [string]$ToolchainRoot = 'C:\msys64\ucrt64',
    [string]$DependenciesRoot,
    [string[]]$RuntimeBin = @(),
    [string]$Ninja,
    [string]$CMake,
    [ValidateRange(1,32)][int]$Jobs = 4,
    [switch]$Tests,
    [switch]$ExternalUhdImages
)

$ErrorActionPreference = 'Stop'
$version = '1.2.0'
$bundleName = "LabLTE-$version-win64"
if ($ExternalUhdImages) { $bundleName += '-external-uhd-images' }
$repo = Join-Path $PSScriptRoot 'srsRAN_4G'
$ui = Join-Path $PSScriptRoot 'LabLTE'
$build = Join-Path $PSScriptRoot 'build'
$coreBuild = Join-Path $build 'core'
$uiBuild = Join-Path $build 'ui'
$dist = Join-Path $PSScriptRoot 'dist'
$run = [Guid]::NewGuid().ToString('N')
$stage = Join-Path $build "package-$run\$bundleName"
$engine = Join-Path $stage 'engine'
$config = Join-Path $stage 'config'
$images = Join-Path $stage 'uhd'
$licenseDir = Join-Path $stage 'licenses'

function Resolve-Required([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Missing prerequisite: $Path. See BUILD.md."
    }
    return (Resolve-Path -LiteralPath $Path).Path
}

function CMake-Path([string]$Path) {
    return $Path.Replace('\', '/')
}

function Invoke-Checked {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program exited with code $LASTEXITCODE." }
}

$toolchain = Resolve-Required $ToolchainRoot
$deps = if ($DependenciesRoot) { Resolve-Required $DependenciesRoot } else { $toolchain }
$wintun = Resolve-Required $WintunRoot
$toolBin = Join-Path $toolchain 'bin'
$depBin = Join-Path $deps 'bin'
$includes = Resolve-Required (Join-Path $deps 'include')
$libDir = Resolve-Required (Join-Path $deps 'lib')
$wintunInclude = Resolve-Required (Join-Path $wintun 'include')
$wintunDll = Resolve-Required (Join-Path $wintun 'bin\amd64\wintun.dll')
$wintunLicense = Resolve-Required (Join-Path $wintun 'LICENSE.txt')
$gcc = CMake-Path (Resolve-Required (Join-Path $toolBin 'gcc.exe'))
$gxx = CMake-Path (Resolve-Required (Join-Path $toolBin 'g++.exe'))
$windres = CMake-Path (Resolve-Required (Join-Path $toolBin 'windres.exe'))
$objdump = Resolve-Required (Join-Path $toolBin 'objdump.exe')
$fftw = CMake-Path (Resolve-Required (Join-Path $libDir 'libfftw3f.a'))
$crypto = CMake-Path (Resolve-Required (Join-Path $libDir 'libmbedcrypto.dll.a'))
$sctp = CMake-Path (Resolve-Required (Join-Path $libDir 'libusrsctp.dll.a'))
$uhdLib = CMake-Path (Resolve-Required (Join-Path $libDir 'libuhd.dll.a'))
$firmware = @()
if (-not $ExternalUhdImages) {
    if (-not $UhdImages) { throw 'Supply -UhdImages or select -ExternalUhdImages. See BUILD.md.' }
    $uhd = Resolve-Required $UhdImages
    $firmware = @('usrp_b200_fw.hex','usrp_b210_fpga.bin' | ForEach-Object {
        Resolve-Required (Join-Path $uhd $_)
    })
}
$runtimeDirs = @($RuntimeBin | ForEach-Object { Resolve-Required $_ }) + @($depBin, $toolBin)
$originalPath = $env:PATH
$env:PATH = ($runtimeDirs + @($originalPath)) -join ';'

try {
    if (-not $CMake) { $CMake = (Get-Command cmake.exe).Source }
    if (-not $Ninja) { $Ninja = (Get-Command ninja.exe).Source }
    $ninjaPath = CMake-Path (Resolve-Required $Ninja)
    $pkgconf = CMake-Path (Resolve-Required ((Get-Command pkgconf.exe).Source))
    $includePath = CMake-Path $includes
    $common = @(
        '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release', "-DCMAKE_MAKE_PROGRAM=$ninjaPath",
        "-DCMAKE_C_COMPILER=$gcc", "-DCMAKE_CXX_COMPILER=$gxx"
    )
    $engineOptions = @(
        "-DCMAKE_PREFIX_PATH=$(CMake-Path $deps);$(CMake-Path $toolchain)",
        "-DPKG_CONFIG_EXECUTABLE=$pkgconf", "-DFFTW3F_INCLUDE_DIR=$includePath", "-DFFTW3F_LIBRARY=$fftw",
        "-DFFTW3F_STATIC_LIBRARY=$fftw", "-DMBEDTLS_INCLUDE_DIRS=$includePath", "-DMBEDTLS_LIBRARIES=$crypto",
        "-DSCTP_INCLUDE_DIRS=$includePath", "-DSCTP_LIBRARIES=$sctp",
        "-DWINTUN_INCLUDE_DIR=$(CMake-Path $wintunInclude)", "-DWINTUN_DLL=$(CMake-Path $wintunDll)",
        '-DGCC_ARCH=x86-64', '-DENABLE_GUI=OFF', '-DENABLE_RF_PLUGINS=OFF', '-DENABLE_SRSUE=OFF',
        '-DENABLE_ZEROMQ=OFF', '-DENABLE_BLADERF=OFF', '-DENABLE_SOAPYSDR=OFF', '-DENABLE_SKIQ=OFF',
        '-DENABLE_HARDSIM=OFF', '-DENABLE_AVX=OFF', '-DENABLE_AVX2=OFF', '-DENABLE_AVX512=OFF',
        '-DENABLE_FMA=OFF', '-DENABLE_WERROR=OFF'
    )
    Invoke-Checked $CMake (@('-S',$repo,'-B',$coreBuild) + $common + $engineOptions + @(
        '-DENABLE_UHD=ON', "-DUHD_INCLUDE_DIRS=$includePath", "-DUHD_LIBRARIES=$uhdLib",
        '-DENABLE_SRSENB=ON', '-DENABLE_SRSEPC=ON', '-DBUILD_TESTING=ON'
    ))
    Invoke-Checked $CMake @('--build',$coreBuild,'--target','srsenb','srsepc','lablte_pws_selftest',
        'lablte_phy_text_test','--parallel',$Jobs)
    Invoke-Checked $CMake (@('-S',$ui,'-B',$uiBuild) + $common + @("-DCMAKE_RC_COMPILER=$windres"))
    Invoke-Checked $CMake @('--build',$uiBuild,'--parallel',$Jobs)

    if ($Tests) {
        $testBuild = Join-Path $build 'epc-tests'
        Invoke-Checked $CMake (@('-S',$repo,'-B',$testBuild) + $common + $engineOptions + @(
            '-DENABLE_UHD=OFF', '-DENABLE_EPC_COMPONENT_TESTS=ON', '-DENABLE_SRSENB=OFF', '-DENABLE_SRSEPC=OFF'
        ))
        Invoke-Checked $CMake @('--build',$testBuild,'--target','epc_sms_codec_test','windows_s1_setup_smoke','--parallel',$Jobs)
        Invoke-Checked (Join-Path $testBuild 'srsepc\test\epc_sms_codec_test.exe') @()
    }

    New-Item -ItemType Directory -Force -Path $engine,$config,$images,$licenseDir,$dist | Out-Null
    Copy-Item -LiteralPath (Join-Path $uiBuild 'LabLTE.exe'),(Join-Path $ui 'Internet.ps1') -Destination $stage
    Copy-Item -LiteralPath (Join-Path $coreBuild 'srsenb\src\srsenb.exe'),
        (Join-Path $coreBuild 'srsepc\src\srsepc.exe'),
        (Join-Path $coreBuild 'srsenb\src\lablte_pws_selftest.exe'),
        (Join-Path $coreBuild 'lib\src\phy\phch\test\lablte_phy_text_test.exe'),$wintunDll -Destination $engine
    foreach ($name in 'sib','rb','rr') {
        Copy-Item -LiteralPath (Join-Path $repo "srsenb\$name.conf.example") -Destination (Join-Path $config "$name.conf")
    }
    if ($firmware.Count) { Copy-Item -LiteralPath $firmware -Destination $images }
    Copy-Item -LiteralPath (Join-Path $ui 'README.md'),(Join-Path $PSScriptRoot 'BUILD.md'),
        (Join-Path $PSScriptRoot 'NOTICE.md'),(Join-Path $PSScriptRoot 'RELEASE.md') -Destination $stage
    Copy-Item -LiteralPath (Join-Path $repo 'LICENSE') -Destination (Join-Path $licenseDir 'srsRAN-AGPL.txt')
    Copy-Item -LiteralPath (Join-Path $repo 'COPYRIGHTS.txt') -Destination (Join-Path $licenseDir 'srsRAN-COPYRIGHTS.txt')
    Copy-Item -LiteralPath $wintunLicense -Destination (Join-Path $licenseDir 'Wintun.txt')

    foreach ($prefix in $runtimeDirs | ForEach-Object { Split-Path -Parent $_ } | Select-Object -Unique) {
        foreach ($package in 'boost','boost-libs','fftw','libconfig','libuhd','libusb','mbedtls','usrsctp',
                             'gcc-libs','winpthreads','libwinpthread','crt') {
            $terms = Join-Path $prefix "share\licenses\$package"
            if (Test-Path -LiteralPath $terms -PathType Container) {
                Copy-Item -LiteralPath $terms -Destination $licenseDir -Recurse -Force
            }
        }
        $packageLicenses = Join-Path $prefix 'share\licenses'
        if (Test-Path -LiteralPath $packageLicenses -PathType Container) {
            Get-ChildItem -LiteralPath $packageLicenses -Directory -Filter 'python*' | ForEach-Object {
                Copy-Item -LiteralPath $_.FullName -Destination $licenseDir -Recurse -Force
            }
        }
        $uhdTerms = Join-Path $prefix 'share\doc\uhd\LICENSE'
        if (Test-Path -LiteralPath $uhdTerms -PathType Leaf) {
            Copy-Item -LiteralPath $uhdTerms -Destination (Join-Path $licenseDir 'UHD.txt') -Force
        }
    }

    $queue = [Collections.Generic.Queue[string]]::new()
    $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($file in Get-ChildItem -LiteralPath $engine -File) { $queue.Enqueue($file.FullName) }
    while ($queue.Count) {
        $file = $queue.Dequeue()
        if (-not $visited.Add([IO.Path]::GetFileName($file))) { continue }
        $imports = & $objdump -p $file | Select-String 'DLL Name:\s*(\S+)'
        if ($LASTEXITCODE -ne 0) { throw "Cannot inspect DLL imports for $file." }
        foreach ($import in $imports) {
            $name = $import.Matches[0].Groups[1].Value
            $destination = Join-Path $engine $name
            if ($name -match '^(api|ext)-ms-' -or (Test-Path -LiteralPath (Join-Path "$env:SystemRoot\System32" $name)) -or
                (Test-Path -LiteralPath $destination)) { continue }
            $source = $runtimeDirs | ForEach-Object { Join-Path $_ $name } |
                Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
            if (-not $source) { throw "Missing runtime library $name, imported by $file." }
            Copy-Item -LiteralPath $source -Destination $destination
            $queue.Enqueue($destination)
        }
    }

    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
    $epcHelp = & (Join-Path $engine 'srsepc.exe') --help | Out-String
    if ($LASTEXITCODE -ne 0 -or $epcHelp -notmatch 'mme\.lab_vops_compatibility' -or
        $epcHelp -notmatch 'sms\.chat_history' -or $epcHelp -notmatch 'sms\.alert_number') {
        throw 'Packaged EPC failed the command-line smoke test.'
    }
    $enbHelp = & (Join-Path $engine 'srsenb.exe') --help | Out-String
    if ($LASTEXITCODE -ne 0 -or $enbHelp -notmatch 'station-stop-event') {
        throw 'Packaged eNB failed the command-line smoke test.'
    }
    $diagnostics = New-Item -ItemType Directory -Path (Join-Path (Split-Path $stage) 'diagnostics')
    Push-Location $diagnostics.FullName
    try {
        Invoke-Checked (Join-Path $engine 'lablte_pws_selftest.exe') @()
        $pwsLog = Get-Content -LiteralPath 'pws-selftest.log' -Raw
        if ($pwsLog -notmatch '\[V04\] PASS' -or $pwsLog -notmatch '\[RESULT\] PASS') {
            throw 'Packaged RRC/MAC self-test failed.'
        }
        $phyLog = Invoke-Checked (Join-Path $engine 'lablte_phy_text_test.exe') @()
        $phyLog | Set-Content -LiteralPath 'phy-text.log' -Encoding utf8
        if ($phyLog -notcontains '[PHY-TEXT] CRC AND PAYLOAD PASS') {
            throw 'Packaged PHY self-test failed.'
        }
    } finally {
        Pop-Location
    }
    $pending = Join-Path $build "$bundleName-$run.zip"
    $archive = Join-Path $dist "$bundleName.zip"
    Compress-Archive -LiteralPath $stage -DestinationPath $pending
    Move-Item -LiteralPath $pending -Destination $archive -Force
    $sha = Get-FileHash -LiteralPath $archive -Algorithm SHA256
    "$($sha.Hash.ToLowerInvariant())  $bundleName.zip" |
        Set-Content -LiteralPath (Join-Path $dist "$bundleName.sha256") -Encoding ascii
    $sha
} finally {
    $env:PATH = $originalPath
}
