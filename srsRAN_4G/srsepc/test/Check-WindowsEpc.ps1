param(
    [string]$NinjaPath
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$preset = 'windows-epc-components'
$logDirectory = Join-Path $repo ('build/verification/' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null

if (-not $NinjaPath -and -not (Get-Command ninja.exe -ErrorAction SilentlyContinue)) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $NinjaPath = & $vswhere -latest -products '*' -find 'Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe' |
            Select-Object -First 1
    }
}

Push-Location -LiteralPath $repo
try {
    $configureArgs = @('--preset', $preset)
    if ($NinjaPath) {
        $configureArgs += "-DCMAKE_MAKE_PROGRAM=$NinjaPath"
    }

    Write-Output "Verification logs: $logDirectory"
    & cmake @configureArgs 2>&1 | Tee-Object -FilePath (Join-Path $logDirectory 'configure.log')
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & cmake --build --preset $preset --parallel 8 2>&1 | Tee-Object -FilePath (Join-Path $logDirectory 'build.log')
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & ctest --preset $preset --output-junit (Join-Path $logDirectory 'results.xml') 2>&1 |
        Tee-Object -FilePath (Join-Path $logDirectory 'tests.log')
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
