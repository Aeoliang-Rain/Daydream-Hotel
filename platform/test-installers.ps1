# Installs and removes software. Run only on the disposable GitHub Windows VM.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:INSTALLER_RUNNER -ne 'github-hosted' -or !$IsWindows) {
    throw 'Requires a GitHub-hosted Windows runner'
}
$dist = (Resolve-Path 'platform/host/dist').Path
$fixtures = Join-Path $env:RUNNER_TEMP 'platform-install-fixtures'
$products = @(
    @('traveler', 'Daydream Hotel', 'daydream-desktop'),
    @('studio', 'Daydream Studio', 'daydream-studio'),
    @('admin', 'Daydream Hotel Admin', 'daydream-admin')
)
function Invoke-CheckedProcess([string]$Program, [string]$Options) {
    $result = Start-Process -FilePath $Program -ArgumentList $Options -PassThru -Wait -WindowStyle Hidden
    if ($result.ExitCode -ne 0) { throw "$Program failed with $($result.ExitCode)" }
}
function Install-PackageFile([string]$File) {
    if (!(Test-Path -LiteralPath $File -PathType Leaf)) { throw "Missing $File" }
    Write-Host "Installing $File"
    if ($File.EndsWith('.msi')) {
        Invoke-CheckedProcess msiexec.exe ('/i "{0}" /qn /norestart' -f $File)
    } else {
        Invoke-CheckedProcess $File '/S'
    }
}
function Get-ProductEntries([string]$Name) {
    # A clean profile has no per-user Uninstall key until its first installation.
    foreach ($hive in [Microsoft.Win32.Registry]::CurrentUser, [Microsoft.Win32.Registry]::LocalMachine) {
        $root = $hive.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Uninstall')
        if ($null -eq $root) { continue }
        try {
            foreach ($id in $root.GetSubKeyNames()) {
                $key = $root.OpenSubKey($id)
                if ($null -eq $key) { continue }
                try {
                    if ($key.GetValue('DisplayName') -eq $Name) {
                        [pscustomobject]@{ DisplayVersion = $key.GetValue('DisplayVersion') }
                    }
                } finally { $key.Dispose() }
            }
        } finally { $root.Dispose() }
    }
}
function Test-InstalledHost($item) {
    $entries = @(Get-ProductEntries $item.name)
    if ($entries.Count -ne 1 -or $entries[0].DisplayVersion -notlike '0.2.*') {
        throw "Expected exactly one 0.2.x installation of $($item.name)"
    }
    $stamp = Get-Content -LiteralPath (Join-Path $item.home BUILD)
    $product = Get-Content -LiteralPath (Join-Path $item.home product.txt)
    if ($product -ne $item.product -or $stamp[0] -ne $env:GITHUB_SHA -or $stamp[1] -ne $item.version) {
        throw "Installed payload mismatch in $($item.home)"
    }
    $web = Join-Path $item.home web
    foreach ($asset in 'index.html', 'assets/index-*.js', 'assets/day-*.svg', 'assets/night-*.svg') {
        if (!(Test-Path (Join-Path $web $asset))) { throw "Missing $asset" }
    }
    Invoke-CheckedProcess (Join-Path $item.home $item.exe) '--smoke'
    Write-Host "Verified $($item.name) $($entries[0].DisplayVersion)"
}
foreach ($format in 'msi', 'exe') {
    $items = foreach ($entry in $products) {
        foreach ($preview in $false, $true) {
            $suffix = if ($preview) { '-preview' } else { '' }
            $name = $entry[1] + $(if ($preview) { ' Preview' } else { '' })
            $root = if ($format -eq 'msi') { $env:ProgramFiles } else { $env:LOCALAPPDATA }
            $homeDir = Join-Path $root $name
            if ((Get-ProductEntries $name) -or (Test-Path (Join-Path $homeDir product.txt))) {
                throw "Expected a clean runner for $name"
            }
            [pscustomobject]@{
                product = $entry[0]; name = $name; version = "0.2.1$suffix"
                home = $homeDir; exe = $entry[2] + $suffix + '.exe'
                file = Join-Path $dist "$($entry[0])-win-x64-0.2.1$suffix.$format"
                fixture = Join-Path $fixtures "$($entry[0])-win-x64-0.2.0$suffix.$format"
            }
        }
    }
    foreach ($item in $items) {
        Install-PackageFile $item.fixture
        $before = @(Get-ProductEntries $item.name)
        if ($before.Count -ne 1 -or $before[0].DisplayVersion -notlike '0.2.*') {
            throw "Upgrade fixture did not install for $($item.name)"
        }
        if ((Get-Content -LiteralPath (Join-Path $item.home BUILD))[1] -ne $item.version.Replace('0.2.1', '0.2.0')) {
            throw "Unexpected starting payload for $($item.name)"
        }
    }
    foreach ($item in $items) { Install-PackageFile $item.file }
    foreach ($item in $items) { Test-InstalledHost $item }
    foreach ($item in $items) {
        if ($format -eq 'msi') {
            Invoke-CheckedProcess msiexec.exe ('/x "{0}" /qn /norestart' -f $item.file)
        } else {
            Invoke-CheckedProcess (Join-Path $item.home uninstall.exe) '/S'
        }
        if ((Get-ProductEntries $item.name) -or (Test-Path (Join-Path $item.home $item.exe)) -or
            (Test-Path (Join-Path $item.home 'web/index.html'))) {
            throw "Incomplete removal of $($item.name)"
        }
    }
    Write-Host "$format upgrade, coexistence, launch and removal passed"
}
