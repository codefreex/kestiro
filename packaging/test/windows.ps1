# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Installs a finished release on Windows, the way people do, runs it, and
# checks that a changed archive is refused (CLI-001, CLI-002). Needs Python,
# and Node.js for the npm check. The release must have been made with
#   -download-base http://127.0.0.1:7641/assets
#
#   powershell -ExecutionPolicy Bypass -File packaging\test\windows.ps1 <release folder> [-Checks script,npm,scoop,winget] [-Strict]
#
# Scoop is unpacked into the work folder, so an installed one is not touched;
# its entry on the user's PATH is taken off at the end. winget installs manifests from a
# folder only when an administrator allowed it ("winget settings --enable
# LocalManifestFiles"). This script never changes that setting: do it on a
# computer that is thrown away afterwards. -Strict counts a check that could
# not run as failed.
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$Release,
    [string]$Checks = 'script,npm,scoop,winget',
    [string]$ScoopFolder = '',
    [string]$Work = $env:TEMP,
    [switch]$Strict
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$scoopCommit = 'fdd8f6a77e42e9650a53b0a6f033b92f263e6dc5'

$Release = (Resolve-Path $Release).Path
$info = Get-Content (Join-Path $Release 'release.json') -Raw | ConvertFrom-Json
$version = $info.version
$base = [Uri]$info.download_base
if (-not $base.IsLoopback) { throw "this release was not made for a trial: it downloads from $base" }
$cpu = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$arch, $npmArch = if ($cpu -eq 'ARM64') { 'arm64', 'arm64' } else { 'amd64', 'x64' }
$archive = "kestiro_${version}_windows_$arch.zip"
$dir = Join-Path $Work ('kestiro-install-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $dir | Out-Null
$script:passed = 0; $script:failed = @(); $script:skipped = @(); $script:server = $null

# Invoke-Program runs a program and gives back its code and everything it said.
function Invoke-Program([string]$File, [string[]]$Arguments, [string]$Folder = $dir) {
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo.FileName = $File
    $p.StartInfo.Arguments = ($Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $p.StartInfo.WorkingDirectory = $Folder
    $p.StartInfo.UseShellExecute = $false
    $p.StartInfo.RedirectStandardOutput = $true
    $p.StartInfo.RedirectStandardError = $true
    [void]$p.Start()
    $err = $p.StandardError.ReadToEndAsync()
    $out = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    [pscustomobject]@{ Code = $p.ExitCode; Out = $out; Text = $out + $err.Result }
}
function Invoke-Script([string]$Path, [string[]]$Arguments) {
    Invoke-Program 'powershell.exe' (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $Path) + $Arguments)
}
function Start-Server([string]$Folder) {
    Stop-Server
    $python = (Get-Command python -ErrorAction Stop).Source
    $script:server = Start-Process $python @('-m', 'http.server', '-b', $base.Host, $base.Port) -WorkingDirectory $Folder -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $dir 'server.out') -RedirectStandardError (Join-Path $dir 'server.err')
    for ($i = 0; $i -lt 40; $i++) {
        if ($script:server.HasExited) { throw "port $($base.Port) is in use" }
        try { Invoke-WebRequest "$base/checksums.txt" -UseBasicParsing | Out-Null; return } catch { Start-Sleep -Milliseconds 250 }
    }
    throw 'the file server did not start'
}
function Stop-Server {
    if ($script:server -and -not $script:server.HasExited) { $script:server.Kill(); $script:server.WaitForExit() }
    $script:server = $null
}
function Assert-That($Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Invoke-Check([string]$Name, [scriptblock]$Body) {
    try { $said = & $Body | Select-Object -Last 1; $script:passed++; Write-Host "  ok    $Name"; if ($said) { Write-Host "          $said" } }
    catch { $script:failed += $Name; Write-Host "  FAIL  $Name"; ($_.ToString() -split "`n" | Select-Object -Last 15) | ForEach-Object { Write-Host "        | $_" } }
}
function Skip-Check([string]$Name, [string]$Why) { $script:skipped += $Name; Write-Host "  --    $Name was not run: $Why" }

# Test-Kestiro is what a person does first: ask for the version, then scan.
function Test-Kestiro([string]$Program, [string[]]$Before = @()) {
    $r = Invoke-Program $Program ($Before + @('version', '--json'))
    Assert-That ($r.Code -eq 0 -and $r.Out -match ('"version":\s*"' + [regex]::Escape($version) + '"')) "version ended with $($r.Code): $($r.Text)"
    $src = Join-Path $dir 'project'
    New-Item -ItemType Directory -Force $src | Out-Null
    Set-Content (Join-Path $src 'a.py') "import hashlib`nhashlib.md5(b'x')" -Encoding Ascii
    $r = Invoke-Program $Program ($Before + @('scan', $src, '--json'))
    Assert-That (($r.Code -eq 0 -or $r.Code -eq 1) -and $r.Out -match '"findings"') "scan ended with $($r.Code): $($r.Text)"
    $left = @(Get-Process kestiro -ErrorAction SilentlyContinue | Where-Object { "$($_.Path)".StartsWith($dir, [StringComparison]::OrdinalIgnoreCase) })
    Assert-That ($left.Count -eq 0) "Kestiro is still running after the scan: $($left.Id -join ', ')"
    "installed and scanned with $Program"
}

$checksWanted = $Checks -split ','
$userKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
$oldScoop = $userKey.GetValue('SCOOP', $null)
$env:KESTIRO_HOME = Join-Path $dir 'home'
try {
    # The same release with one byte more in the archive for this computer.
    $changed = Join-Path $dir 'changed'
    New-Item -ItemType Directory (Join-Path $changed 'assets') | Out-Null
    foreach ($f in 'checksums.txt', 'checksums.txt.sig', 'install.ps1', $archive) { Copy-Item (Join-Path $Release "assets\$f") (Join-Path $changed 'assets') }
    $s = [IO.File]::Open((Join-Path $changed "assets\$archive"), 'Append'); $s.WriteByte(120); $s.Close()

    if ($checksWanted -contains 'script') {
        $env:KESTIRO_VERSION = $version; $env:KESTIRO_INSTALL_BASE_URL = "$base"; $env:KESTIRO_INSTALL_PUBLIC_KEY = $info.public_key; $env:KESTIRO_NO_MODIFY_PATH = '1'
        Invoke-Check 'script' {
            Start-Server $Release
            $env:KESTIRO_INSTALL_DIR = Join-Path $dir 'script'
            Invoke-WebRequest "$base/install.ps1" -UseBasicParsing -OutFile (Join-Path $dir 'i.ps1')
            $r = Invoke-Script (Join-Path $dir 'i.ps1') @()
            Assert-That ($r.Code -eq 0) $r.Text
            Test-Kestiro (Join-Path $env:KESTIRO_INSTALL_DIR 'kestiro.exe')
        }
        Invoke-Check 'script, changed archive' {
            Start-Server $changed
            $env:KESTIRO_INSTALL_DIR = Join-Path $dir 'script-changed'
            $r = Invoke-Script (Join-Path $dir 'i.ps1') @()
            Assert-That ($r.Code -ne 0) 'it was installed'
            Assert-That (-not (Test-Path (Join-Path $env:KESTIRO_INSTALL_DIR 'kestiro.exe'))) 'a program was left behind'
            'refused'
        }
        Remove-Item Env:KESTIRO_VERSION, Env:KESTIRO_INSTALL_BASE_URL, Env:KESTIRO_INSTALL_PUBLIC_KEY, Env:KESTIRO_NO_MODIFY_PATH, Env:KESTIRO_INSTALL_DIR
    }

    if ($checksWanted -contains 'npm') {
        if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) { Skip-Check 'npm' 'Node.js is not installed' } else {
            $npm = Join-Path $dir 'npm'
            New-Item -ItemType Directory $npm | Out-Null
            Set-Content (Join-Path $npm 'package.json') '{"private":true}' -Encoding Ascii
            Invoke-Check 'npm' {
                # From the files, without asking any registry.
                $r = Invoke-Program 'cmd.exe' @('/d', '/c', 'npm.cmd', 'install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--cache', (Join-Path $dir 'npm-cache'),
                    (Join-Path $Release "npm\kestiro-cli-win32-$npmArch-$version.tgz"), (Join-Path $Release "npm\kestiro-$version.tgz")) $npm
                Assert-That ($r.Code -eq 0) $r.Text
                Test-Kestiro 'cmd.exe' @('/d', '/c', (Join-Path $npm 'node_modules\.bin\kestiro.cmd'))
            }
            Invoke-Check 'npm, changed program' {
                $exe = Get-ChildItem (Join-Path $npm 'node_modules') -Recurse -Filter kestiro.exe | Select-Object -First 1
                Assert-That $exe 'the program was not found'
                # A virus scanner may still read a program that has just run; Kestiro itself must be gone.
                for ($i = 0; ; $i++) { try { $s = [IO.File]::Open($exe.FullName, 'Append'); break } catch { if ($i -ge 20) { throw }; Start-Sleep -Milliseconds 500 } }
                $s.WriteByte(120); $s.Close()
                $r = Invoke-Program 'cmd.exe' @('/d', '/c', (Join-Path $npm 'node_modules\.bin\kestiro.cmd'), 'version')
                Assert-That ($r.Code -ne 0) 'a changed program was started'
                'refused'
            }
        }
    }

    if ($checksWanted -contains 'scoop') {
        $env:SCOOP = Join-Path $dir 'scoop'; $env:XDG_CONFIG_HOME = Join-Path $dir 'scoop-config'; $env:SCOOP_CACHE = Join-Path $dir 'scoop-cache'
        $at = Join-Path $env:SCOOP 'apps\scoop\current'
        if ($ScoopFolder) { New-Item -ItemType Directory $at -Force | Out-Null; Copy-Item (Join-Path $ScoopFolder '*') $at -Recurse } else {
            $zip = Join-Path $dir 'scoop.zip'
            Invoke-WebRequest "https://github.com/ScoopInstaller/Scoop/archive/$scoopCommit.zip" -UseBasicParsing -OutFile $zip
            Expand-Archive $zip (Join-Path $dir 'scoop-zip')
            New-Item -ItemType Directory (Split-Path $at) -Force | Out-Null
            Move-Item (Join-Path $dir "scoop-zip\Scoop-$scoopCommit") $at
        }
        $scoop = Join-Path $at 'bin\scoop.ps1'
        $manifest = Join-Path $Release 'channels\scoop\bucket\kestiro.json'
        $shim = Join-Path $env:SCOOP 'shims\kestiro.exe'
        Invoke-Check 'scoop, changed archive' {
            Start-Server $changed
            $r = Invoke-Script $scoop @('install', '--no-update-scoop', $manifest)
            Assert-That ($r.Text -match 'Hash check failed') "Scoop did not say that the archive was changed: $($r.Text)"
            Assert-That (-not (Test-Path $shim)) 'it was installed'
            [void](Invoke-Script $scoop @('uninstall', 'kestiro'))
            'refused'
        }
        Invoke-Check 'scoop' {
            Start-Server $Release
            $r = Invoke-Script $scoop @('install', '--no-update-scoop', $manifest)
            Assert-That (Test-Path $shim) $r.Text
            Test-Kestiro $shim
            $r = Invoke-Program (Join-Path $env:SCOOP 'shims\kst.exe') @('version')
            Assert-That ($r.Code -eq 0) "kst: $($r.Text)"
            'also as kst'
        }
        Invoke-Check 'scoop, removed' {
            $r = Invoke-Script $scoop @('uninstall', 'kestiro')
            Assert-That (-not (Test-Path $shim)) $r.Text
        }
    }

    if ($checksWanted -contains 'winget') {
        $folder = Join-Path $Release "channels\winget\manifests\c\Codefreex\Kestiro\$version"
        $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
        if (-not $winget) { Skip-Check 'winget' 'it is not installed' } else {
            Invoke-Check 'winget, manifests are valid' {
                $r = Invoke-Program 'winget.exe' @('validate', '--manifest', $folder, '--disable-interactivity')
                Assert-That ($r.Code -eq 0) $r.Text
            }
            $settings = (Invoke-Program 'winget.exe' @('settings', 'export')).Out | ConvertFrom-Json
            if (-not $settings.adminSettings.LocalManifestFiles) {
                Skip-Check 'winget, install' 'an administrator has not allowed manifests from a folder'
            } elseif ((Invoke-Program 'winget.exe' @('list', '--id', 'Codefreex.Kestiro', '--exact', '--disable-interactivity', '--accept-source-agreements')).Code -eq 0) {
                Skip-Check 'winget, install' 'Kestiro is already installed with winget here, and this test would remove it'
            } else {
                $install = @('install', '--manifest', $folder, '--silent', '--disable-interactivity', '--accept-package-agreements', '--accept-source-agreements')
                $link = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links\kestiro.exe'
                Invoke-Check 'winget, changed archive' {
                    Start-Server $changed
                    $r = Invoke-Program 'winget.exe' $install
                    # 0x8A150011: the hash of the installer does not match.
                    Assert-That ($r.Code -eq -1978335215) "winget ended with $($r.Code): $($r.Text)"
                    Assert-That (-not (Test-Path $link)) 'it was installed'
                    'refused'
                }
                Invoke-Check 'winget' {
                    Start-Server $Release
                    $r = Invoke-Program 'winget.exe' $install
                    Assert-That ($r.Code -eq 0) $r.Text
                    # Without the right to make links, winget puts the program's folder on the PATH.
                    $exe = if (Test-Path $link) { $link } else { (Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages') -Recurse -Filter kestiro.exe | Select-Object -First 1).FullName }
                    Test-Kestiro $exe
                }
                Invoke-Check 'winget, removed' {
                    $r = Invoke-Program 'winget.exe' @('uninstall', '--manifest', $folder, '--silent', '--disable-interactivity', '--accept-source-agreements')
                    Assert-That ($r.Code -eq 0 -and -not (Test-Path $link)) $r.Text
                }
            }
        }
    }
} finally {
    Stop-Server
    # Scoop puts its folder on the user's PATH: only that is taken off again.
    $path = $userKey.GetValue('Path', $null, 'DoNotExpandEnvironmentNames')
    if ("$path".IndexOf($dir, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $kept = $path -split ';' | Where-Object { $_.IndexOf($dir, [StringComparison]::OrdinalIgnoreCase) -lt 0 }
        $userKey.SetValue('Path', ($kept -join ';'), $userKey.GetValueKind('Path'))
    }
    if ($null -eq $oldScoop) { $userKey.DeleteValue('SCOOP', $false) } else { $userKey.SetValue('SCOOP', $oldScoop) }
    $userKey.Close()
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host ''
Write-Host "$script:passed passed, $($script:failed.Count) failed, $($script:skipped.Count) not run"
if ($script:failed.Count -or ($Strict -and $script:skipped.Count)) { exit 1 }
