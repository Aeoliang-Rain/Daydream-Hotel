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

# The fixture changes only the installation stamp. Every other installed payload
# must survive upgrading or removing its neighbours (including the other channel).
function Test-ProductStamp($item, [string]$Expected) {
    $entries = @(Get-ProductEntries $item.name)
    $prefix = ($Expected -split '\.')[0..1] -join '.'
    $stamp = Get-Content -LiteralPath (Join-Path $item.home BUILD)
    if ($entries.Count -ne 1 -or $entries[0].DisplayVersion -notlike "$prefix.*" -or
        $stamp[0] -ne $env:GITHUB_SHA -or $stamp[1] -ne $Expected -or
        (Get-Content -LiteralPath (Join-Path $item.home product.txt)) -ne $item.product -or
        !(Test-Path -LiteralPath (Join-Path $item.home $item.exe) -PathType Leaf) -or
        !(Test-Path -LiteralPath (Join-Path $item.home 'web/index.html') -PathType Leaf)) {
        throw "Unexpected installed version or product in $($item.home), expected $Expected"
    }
}

function Test-InstalledFonts([string]$Web) {
    $sources = Get-Content -LiteralPath 'apps/web/v2/art/fonts/sources.json' -Raw | ConvertFrom-Json
    foreach ($file in 'NotoSansSC-VF.ttf', 'NotoSerifSC-subset.woff2', 'JetBrainsMono-VF.woff2',
                      'NotoSansSC-OFL.txt', 'NotoSerifSC-OFL.txt', 'JetBrainsMono-OFL.txt') {
        $expected = @($sources | Where-Object { $_.file -eq $file })
        $pattern = if ($file.EndsWith('.txt')) { $file } else {
            'assets/' + [IO.Path]::GetFileNameWithoutExtension($file) + '-*' + [IO.Path]::GetExtension($file)
        }
        $asset = @(Get-ChildItem -Path (Join-Path $Web $pattern) -File)
        if ($expected.Count -ne 1 -or $asset.Count -ne 1 -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $asset[0].FullName).Hash -ne $expected[0].sha256) {
            throw "Missing or altered offline font or license $file"
        }
    }
}

# Test only windows belonging to the installer test's own child processes. No
# command-line arguments, local server URLs, profiles or activation data are read.
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class InstalledHotelDialog {
    private delegate bool Visitor(IntPtr window, IntPtr data);
    [DllImport("user32.dll")] static extern bool EnumWindows(Visitor visit, IntPtr data);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint id);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder text, int length);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder text, int length);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern bool PostMessage(IntPtr window, uint message, UIntPtr w, IntPtr l);

    private static bool Matches(IntPtr window, uint process, string title) {
        uint owner;
        if (GetWindowThreadProcessId(window, out owner)==0 || owner!=process) return false;
        // The tray also owns an invisible popup with the same caption.
        var kind = new StringBuilder(32);
        var text = new StringBuilder(title.Length+2);
        return GetClassName(window, kind, kind.Capacity)>0 && kind.ToString()=="#32770"
            && GetWindowText(window, text, text.Capacity)==title.Length && text.ToString()==title;
    }

    public static IntPtr Find(uint process, string title) {
        IntPtr found = IntPtr.Zero;
        int count = 0;
        bool ok = EnumWindows((window, unused) => {
            if (IsWindowVisible(window) && Matches(window, process, title)) {
                found = window;
                count++;
            }
            return true;
        }, IntPtr.Zero);
        return ok && count==1 ? found : IntPtr.Zero;
    }

    public static bool Select(IntPtr window, uint process, string title, bool stay) {
        // TDM_CLICK_BUTTON, IDs from desktop/tray.rs. Leave "remember" unchecked.
        return Matches(window, process, title) && IsWindowVisible(window)
            && PostMessage(window, 0x0400+102, (UIntPtr)(stay ? 101u : 102u), IntPtr.Zero);
    }

    public static bool Closed(IntPtr window, uint process) {
        uint owner;
        return GetWindowThreadProcessId(window, out owner)==0 || owner!=process;
    }
}
"@

function Wait-HotelWindows($app, [int]$Count) {
    $end = [DateTime]::UtcNow.AddSeconds(55)
    do {
        if ($app.process.HasExited) { throw "Exited before startup: $($app.item.name)" }
        $query = "ParentProcessId=$($app.process.Id) AND Name='msedge.exe'"
        $windows = @(foreach ($row in Get-CimInstance -ClassName Win32_Process -Filter $query -Property ProcessId) {
            $edge = Get-Process -Id $row.ProcessId -ErrorAction SilentlyContinue
            if ($null -ne $edge -and $edge.MainWindowHandle -ne [IntPtr]::Zero -and
                ($edge.MainWindowTitle -eq $app.item.title -or $edge.MainWindowTitle -like "$($app.item.title) - *")) {
                $edge
            }
        })
        if ($windows.Count -eq $Count) { return $windows }
        Start-Sleep -Milliseconds 300
    } while ([DateTime]::UtcNow -lt $end)
    throw "Expected $Count visible windows of $($app.item.title), found $($windows.Count)"
}

function Open-HotelManager($app) {
    $again = Start-Process -FilePath (Join-Path $app.item.home $app.item.exe) -PassThru -WindowStyle Hidden
    if (!$again.WaitForExit(15000) -or $again.ExitCode -ne 0) {
        if (!$again.HasExited) { $again.Kill($true) }
        throw "Running instance did not accept the second launch of $($app.item.name)"
    }
}

function Close-HotelWindows($app, [int]$Count, [bool]$Stay) {
    $edges = @(Wait-HotelWindows $app $Count)
    foreach ($edge in $edges) {
        if (!$edge.CloseMainWindow()) { throw "Could not close $($app.item.name)" }
    }
    $end = [DateTime]::UtcNow.AddSeconds(45)
    do {
        if ($app.process.HasExited) { throw "Missing last-window prompt for $($app.item.name)" }
        # The coordinator checks actual child exit. Requesting WM_CLOSE is insufficient.
        $remaining = @($edges | Where-Object { !$_.HasExited }).Count
        if ($remaining -eq 0) {
            $dialog = [InstalledHotelDialog]::Find($app.process.Id, $app.item.dialog)
            if ($dialog -ne [IntPtr]::Zero -and
                [InstalledHotelDialog]::Select($dialog, $app.process.Id, $app.item.dialog, $Stay)) {
                while (![InstalledHotelDialog]::Closed($dialog, $app.process.Id)) {
                    if ([DateTime]::UtcNow -ge $end) { throw "Prompt did not close for $($app.item.name), stay=$Stay" }
                    Start-Sleep -Milliseconds 100
                }
                if ($Stay) {
                    if ($app.process.WaitForExit(500)) { throw "Tray did not stay active for $($app.item.name)" }
                } elseif (!$app.process.WaitForExit(30000) -or $app.process.ExitCode -ne 0) {
                    throw "Complete exit failed for $($app.item.name)"
                }
                return
            }
        }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $end)
    throw "No visible last-window prompt for $($app.item.name), stay=$Stay, Edge children still running=$remaining"
}

function Test-ProductWindows($Set) {
    $apps = [System.Collections.Generic.List[object]]::new()
    try {
        foreach ($item in $Set) {
            # Only the interactive app under test on this disposable VM needs a visible
            # first dialog. SW_HIDE also hides the host's first TaskDialog, even though
            # the Edge windows are visible in separate processes.
            $process = Start-Process -FilePath (Join-Path $item.home $item.exe) -PassThru -WindowStyle Normal
            $apps.Add([pscustomobject]@{process = $process; item = $item})
        }
        foreach ($app in $apps) { $null = Wait-HotelWindows $app 1 }
        foreach ($app in $apps) {
            Open-HotelManager $app
            $pair = @(Wait-HotelWindows $app 2)
            Open-HotelManager $app
            Start-Sleep -Milliseconds 800
            $again = @(Wait-HotelWindows $app 2)
            if (Compare-Object ($pair.Id | Sort-Object) ($again.Id | Sort-Object)) {
                throw "Manager should focus the existing window for $($app.item.name)"
            }
            Close-HotelWindows $app 2 $true
            Open-HotelManager $app
            Close-HotelWindows $app 1 $false
        }
    } finally {
        foreach ($app in $apps) {
            # Only if a test fails. Never enumerate or kill unrelated browser processes.
            if (!$app.process.HasExited) { $app.process.Kill($true) }
            $app.process.Dispose()
        }
    }
}

function Test-InstalledHost($item) {
    $entries = @(Get-ProductEntries $item.name)
    if ($entries.Count -ne 1 -or $entries[0].DisplayVersion -notlike '0.3.*') {
        throw "Expected exactly one 0.3.x installation of $($item.name)"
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
    Test-InstalledFonts $web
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
            $label = @{ traveler='白日梦酒店'; studio='造梦空间'; admin='白日梦酒店后台' }[$entry[0]]
            [pscustomobject]@{
                preview = $preview
                title = $label + $(if ($preview) { ' Preview' } else { '' })
                dialog = $label + $(if ($preview) { ' · 预览' } else { '' })
                product = $entry[0]; name = $name; version = "0.3.4$suffix"
                home = $homeDir; exe = $entry[2] + $suffix + '.exe'
                file = Join-Path $dist "$($entry[0])-win-x64-0.3.4$suffix.$format"
                fixture = Join-Path $fixtures "$($entry[0])-win-x64-0.2.1$suffix.$format"
            }
        }
    }
    foreach ($item in $items) {
        Install-PackageFile $item.fixture
        $before = @(Get-ProductEntries $item.name)
        if ($before.Count -ne 1 -or $before[0].DisplayVersion -notlike '0.2.*') {
            throw "Upgrade fixture did not install for $($item.name)"
        }
        if ((Get-Content -LiteralPath (Join-Path $item.home BUILD))[1] -ne $item.version.Replace('0.3.4', '0.2.1')) {
            throw "Unexpected starting payload for $($item.name)"
        }
    }
    $expected = @{}
    foreach ($item in $items) { $expected[$item.name] = $item.version.Replace('0.3.4', '0.2.1') }
    foreach ($item in $items) {
        Install-PackageFile $item.file
        $expected[$item.name] = $item.version
        foreach ($other in $items) { Test-ProductStamp $other $expected[$other.name] }
    }
    foreach ($item in $items) { Test-InstalledHost $item }
    foreach ($channel in $false, $true) {
        Test-ProductWindows @($items | Where-Object { $_.preview -eq $channel })
    }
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
        $expected.Remove($item.name)
        foreach ($other in $items) {
            if ($expected.ContainsKey($other.name)) { Test-ProductStamp $other $expected[$other.name] }
        }
    }
    Write-Host "$format upgrade, coexistence, launch and removal passed"
}
