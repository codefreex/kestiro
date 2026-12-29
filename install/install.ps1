# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Kestiro installer for Windows (Windows PowerShell 5.1 and PowerShell 7).
#
#   iwr -useb https://kestiro.io/install.ps1 -OutFile install-kestiro.ps1; powershell -ExecutionPolicy Bypass -File install-kestiro.ps1
#
# Before anything is installed it checks that checksums.txt is signed with
# Kestiro's release key (Ed25519, checked by the code below) and that the
# downloaded archive matches its SHA-256 in that signed file. If either check
# fails it stops and installs nothing.
#
# Settings (environment variables):
#   KESTIRO_VERSION             release to install, e.g. 0.2.0 (default: latest)
#   KESTIRO_INSTALL_DIR         where to put kestiro.exe (default: %LOCALAPPDATA%\Programs\Kestiro\bin)
#   KESTIRO_INSTALL_BASE_URL    release folder to download from (mirrors; https only)
#   KESTIRO_INSTALL_PUBLIC_KEY  release public key to trust instead of the built-in one
#   KESTIRO_NO_MODIFY_PATH=1    do not add the install folder to your user PATH

& {
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ReleasePublicKey = 'gazl74dkDGJOyKHAA7qAl87BcCk/51W+M9h5x+ow3F4='
$RepoUrl = 'https://github.com/codefreex/kestiro/releases'

function Fail([string]$msg) { throw "kestiro install: $msg" }
function Say([string]$msg) { [Console]::Error.WriteLine($msg) }

# ---- Ed25519 signature check (RFC 8032, verification only) -----------------
Add-Type -AssemblyName System.Numerics
$BI = [System.Numerics.BigInteger]
$EdPrime = $BI::Subtract($BI::Pow(2, 255), 19)
$EdOrder = $BI::Add($BI::Pow(2, 252), $BI::Parse('27742317777372353535851937790883648493'))

function M($a) { $r = $BI::Remainder($a, $EdPrime); if ($r.Sign -lt 0) { $r = $BI::Add($r, $EdPrime) }; return $r }
function Mul($a, $b) { return (M ($BI::Multiply($a, $b))) }
function Inv($a) { return $BI::ModPow($a, $BI::Subtract($EdPrime, 2), $EdPrime) }
$EdD = M ($BI::Multiply(-121665, (Inv 121666)))
$EdSqrtM1 = $BI::ModPow(2, $BI::Divide($BI::Subtract($EdPrime, 1), 4), $EdPrime)
$EdD2 = M ($BI::Multiply(2, $EdD))

function ToBig([byte[]]$le) { return New-Object System.Numerics.BigInteger (, [byte[]]($le + [byte]0)) }

# Points are extended coordinates (X, Y, Z, T). Intermediate values may be
# negative representatives; only DecodePoint and the final check normalise.
function PointAdd($p1, $p2) {
    $n = [Numerics.BigInteger]
    $pr = $EdPrime
    $ta = $n::Remainder($n::Multiply($n::Subtract($p1[1], $p1[0]), $n::Subtract($p2[1], $p2[0])), $pr)
    $tb = $n::Remainder($n::Multiply($n::Add($p1[1], $p1[0]), $n::Add($p2[1], $p2[0])), $pr)
    $tc = $n::Remainder($n::Multiply($n::Remainder($n::Multiply($p1[3], $p2[3]), $pr), $EdD2), $pr)
    $td = $n::Remainder($n::Multiply($n::Multiply($p1[2], 2), $p2[2]), $pr)
    $te = $n::Subtract($tb, $ta); $tf = $n::Subtract($td, $tc)
    $tg = $n::Add($td, $tc); $th = $n::Add($tb, $ta)
    return , @($n::Remainder($n::Multiply($te, $tf), $pr), $n::Remainder($n::Multiply($tg, $th), $pr),
        $n::Remainder($n::Multiply($tf, $tg), $pr), $n::Remainder($n::Multiply($te, $th), $pr))
}

# DoubleScalarMul returns [s1]P1 + [s2]P2 (Straus: one shared doubling chain).
function DoubleScalarMul($s1, $pt1, $s2, $pt2) {
    $sum = PointAdd $pt1 $pt2
    $r = @($BI::Zero, $BI::One, $BI::One, $BI::Zero)
    $bits1 = $s1.ToByteArray(); $bits2 = $s2.ToByteArray()
    for ($i = 255; $i -ge 0; $i--) {
        $r = PointAdd $r $r
        $byte = $i -shr 3; $bit = $i -band 7
        $b1 = 0; $b2 = 0
        if ($byte -lt $bits1.Length) { $b1 = ($bits1[$byte] -shr $bit) -band 1 }
        if ($byte -lt $bits2.Length) { $b2 = ($bits2[$byte] -shr $bit) -band 1 }
        if ($b1 -and $b2) { $r = PointAdd $r $sum }
        elseif ($b1) { $r = PointAdd $r $pt1 }
        elseif ($b2) { $r = PointAdd $r $pt2 }
    }
    return , $r
}

function DecodePoint([byte[]]$enc) {
    if ($enc.Length -ne 32) { return $null }
    $b = [byte[]]$enc.Clone()
    $sign = ($b[31] -shr 7) -band 1
    $b[31] = $b[31] -band 0x7f
    $y = ToBig $b
    if ($BI::Compare($y, $EdPrime) -ge 0) { return $null }
    $y2 = Mul $y $y
    $u = M ($BI::Subtract($y2, 1))
    $v = M ($BI::Add((Mul $EdD $y2), 1))
    $x2 = Mul $u (Inv $v)
    $x = $BI::ModPow($x2, $BI::Divide($BI::Add($EdPrime, 3), 8), $EdPrime)
    if (-not (M ($BI::Subtract((Mul $x $x), $x2))).IsZero) { $x = Mul $x $EdSqrtM1 }
    if (-not (M ($BI::Subtract((Mul $x $x), $x2))).IsZero) { return $null }
    if ($x.IsZero -and $sign -eq 1) { return $null }
    $xs = 0; if (-not $x.IsEven) { $xs = 1 }
    if ($xs -ne $sign) { $x = $BI::Subtract($EdPrime, $x) }
    return , @($x, $y, $BI::One, (Mul $x $y))
}

$EdBaseEnc = [byte[]](@(0x58) + @(0x66) * 31)
$EdBase = DecodePoint $EdBaseEnc

function Test-Ed25519([byte[]]$pub, [byte[]]$msg, [byte[]]$sig) {
    if ($pub.Length -ne 32 -or $sig.Length -ne 64) { return $false }
    $A = DecodePoint $pub
    if ($null -eq $A) { return $false }
    $rEnc = [byte[]]$sig[0..31]
    $R = DecodePoint $rEnc
    if ($null -eq $R) { return $false }
    $S = ToBig ([byte[]]$sig[32..63])
    if ($BI::Compare($S, $EdOrder) -ge 0) { return $false }
    $sha = [System.Security.Cryptography.SHA512]::Create()
    $h = $sha.ComputeHash([byte[]]($rEnc + $pub + $msg))
    $k = $BI::Remainder((ToBig $h), $EdOrder)
    # [S]B - [k]A must equal R. -A = (-X, Y, Z, -T).
    $negA = @((M ($BI::Negate($A[0]))), $A[1], $A[2], (M ($BI::Negate($A[3]))))
    $left = DoubleScalarMul $S $EdBase $k $negA
    $ex = M ($BI::Subtract((Mul $left[0] $R[2]), (Mul $R[0] $left[2])))
    $ey = M ($BI::Subtract((Mul $left[1] $R[2]), (Mul $R[1] $left[2])))
    return ($ex.IsZero -and $ey.IsZero)
}

# Self-check: a fixed signature made with a throwaway key (never a release
# key; seed = SHA-256 of a fixed phrase). If this fails the verifier is broken and nothing must be installed.
function Test-Verifier {
    $pub = [Convert]::FromBase64String('dKwPjsd5a1VrJX9noA/38HCDejsbxeEGbZN3e4EwukI=')
    $sig = [Convert]::FromBase64String('N3X3Oh9RB0Dz9b311a0WCI4ALjNBHIi3LJm5QD4niz0Yye0WQ8lvkhKklfEIEBhlImzQjrwO3ofsUpCtJexkDA==')
    $msg = [Text.Encoding]::ASCII.GetBytes('kestiro installer self-check')
    if (-not (Test-Ed25519 $pub $msg $sig)) { return $false }
    $bad = [byte[]]$msg.Clone(); $bad[0] = $bad[0] -bxor 1
    return -not (Test-Ed25519 $pub $bad $sig)
}

# BEGIN Add-UserPath
# Add-UserPath appends $dir to the user PATH in the registry and reports
# whether it changed anything. The value is read without expanding
# variables and written back as REG_EXPAND_SZ, so entries such as
# %USERPROFILE%\go\bin keep working ([Environment]::SetEnvironmentVariable
# would store them expanded, as a plain string).
function Add-UserPath([string]$dir, [string]$subKey = 'Environment') {
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($subKey)
    try {
        $current = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $parts = @($current -split ';' | Where-Object { $_ })
        $want = $dir.TrimEnd('\')
        foreach ($p in $parts) {
            if ($p.TrimEnd('\') -ieq $want) { return $false }
            if ([Environment]::ExpandEnvironmentVariables($p).TrimEnd('\') -ieq $want) { return $false }
        }
        $key.SetValue('Path', (($parts + $dir) -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
    } finally {
        $key.Close()
    }
    if ($subKey -eq 'Environment') {
        # Tell running programs (Explorer, new terminals) that the environment
        # changed: setting and clearing a variable broadcasts WM_SETTINGCHANGE.
        [Environment]::SetEnvironmentVariable('KESTIRO_INSTALL_PATH_REFRESH', '1', 'User')
        [Environment]::SetEnvironmentVariable('KESTIRO_INSTALL_PATH_REFRESH', $null, 'User')
    }
    return $true
}
# END Add-UserPath

# ---- settings ---------------------------------------------------------------
$version = if ($env:KESTIRO_VERSION) { $env:KESTIRO_VERSION.TrimStart('v') } else { 'latest' }
$installDir = if ($env:KESTIRO_INSTALL_DIR) { $env:KESTIRO_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\Kestiro\bin' }
$pubB64 = if ($env:KESTIRO_INSTALL_PUBLIC_KEY) { $env:KESTIRO_INSTALL_PUBLIC_KEY } else { $ReleasePublicKey }
if ($pubB64.StartsWith('__')) { Fail 'this copy of the installer has no release key. Download it again from https://kestiro.io/install.ps1' }
if ($pubB64 -notmatch '^[A-Za-z0-9+/]{43}=$') { Fail 'the release key is not a 32-byte Ed25519 key' }
$pub = [Convert]::FromBase64String($pubB64)
if ($version -ne 'latest' -and $version -notmatch '^[0-9A-Za-z.+-]+$') { Fail 'KESTIRO_VERSION is not a valid version' }

if ($env:KESTIRO_INSTALL_BASE_URL) {
    $base = $env:KESTIRO_INSTALL_BASE_URL.TrimEnd('/')
    if ($base -notmatch '^https://' -and $base -notmatch '^http://(127\.0\.0\.1|localhost)(:\d+)?(/|$)') {
        Fail 'KESTIRO_INSTALL_BASE_URL must use https'
    }
} elseif ($version -eq 'latest') {
    $base = "$RepoUrl/latest/download"
} else {
    $base = "$RepoUrl/download/v$version"
}

$cpu = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
switch ($cpu) {
    'AMD64' { $arch = 'amd64' }
    'ARM64' { $arch = 'arm64' }
    default { Fail "unsupported processor $cpu; Kestiro ships amd64 and arm64 builds" }
}

if ($PSVersionTable.PSVersion.Major -lt 6) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

if (-not (Test-Verifier)) { Fail 'the signature checker failed its self-test; nothing was installed' }

$tmp = Join-Path ([IO.Path]::GetTempPath()) ('kestiro-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    function Get-File([string]$name) {
        $out = Join-Path $tmp $name
        try { Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $out -MaximumRedirection 5 }
        catch {
            # The answer of the server, or 0 when no server answered.
            $status = 0
            $response = $_.Exception.PSObject.Properties['Response']
            if ($response -and $response.Value) { $status = [int]$response.Value.StatusCode }
            if ($name -eq 'checksums.txt' -and $status -eq 404) { Stop-NoRelease }
            Fail "could not download $name from $base ($($_.Exception.Message)). Nothing was installed. Check your internet connection or proxy, then run this again."
        }
        return $out
    }
    function Stop-NoRelease {
        if ($env:KESTIRO_INSTALL_BASE_URL) { Fail "there is no Kestiro release at $base. Nothing was installed. Check KESTIRO_INSTALL_BASE_URL." }
        if ($version -ne 'latest') { Fail "there is no Kestiro release $version. Nothing was installed. Pick one from $RepoUrl, or leave out KESTIRO_VERSION for the newest." }
        Say 'No release of Kestiro has been published yet. Nothing was installed.'
        Say "  When one is out it is listed at $RepoUrl. Then run this script again."
        Say '  To use Kestiro today, build it from its source: https://github.com/codefreex/kestiro#build-from-source'
        Fail 'no release has been published yet.'
    }

    Say "Downloading release information from $base"
    $sumsPath = Get-File 'checksums.txt'
    $sigPath = Get-File 'checksums.txt.sig'
    $sums = [IO.File]::ReadAllBytes($sumsPath)
    try { $sig = [Convert]::FromBase64String(([IO.File]::ReadAllText($sigPath)).Trim()) }
    catch { Fail 'the release signature is not valid base64' }
    if (-not (Test-Ed25519 $pub $sums $sig)) {
        Fail "the release signature does not match Kestiro's release key. Nothing was installed."
    }
    Say 'Release signature checked.'

    # Asked for one release (also from a mirror): match only that version.
    $pattern = if ($version -ne 'latest') {
        '^kestiro_' + [regex]::Escape($version) + '_windows_' + $arch + '\.zip$'
    } else { '^kestiro_.+_windows_' + $arch + '\.zip$' }
    $found = @()
    foreach ($line in ([Text.Encoding]::UTF8.GetString($sums) -split "`n")) {
        $f = $line.Trim() -split '\s+'
        if ($f.Count -eq 2 -and $f[0] -match '^[0-9a-f]{64}$') {
            $name = $f[1].TrimStart('*')
            if ($name -match $pattern) { $found += , @($f[0], $name) }
        }
    }
    if ($found.Count -eq 0) { Fail "this release has no build for windows/$arch" }
    if ($found.Count -gt 1) { Fail "checksums.txt lists more than one build for windows/$arch; set KESTIRO_VERSION" }
    $want = $found[0][0]; $archive = $found[0][1]

    Say "Downloading $archive"
    $archivePath = Get-File $archive
    $got = (Get-FileHash -Algorithm SHA256 -Path $archivePath).Hash.ToLowerInvariant()
    if ($got -ne $want) { Fail 'the downloaded archive does not match the signed checksum. Nothing was installed.' }
    Say 'Checksum checked.'

    $x = Join-Path $tmp 'x'
    Expand-Archive -Path $archivePath -DestinationPath $x -Force
    $exe = Join-Path $x 'kestiro.exe'
    if (-not (Test-Path $exe)) { Fail "$archive has no kestiro.exe" }

    New-Item -ItemType Directory -Force -Path $installDir | Out-Null
    $target = Join-Path $installDir 'kestiro.exe'
    $staged = Join-Path $installDir '.kestiro.exe.new'
    Copy-Item -Force $exe $staged
    if (Test-Path $target) {
        # A running kestiro.exe can be renamed but not overwritten.
        $old = "$target.old"
        if (Test-Path $old) { Remove-Item -Force $old -ErrorAction SilentlyContinue }
        Move-Item -Force $target $old
    }
    Move-Item -Force $staged $target
    # The short name kst, unless something else already uses it.
    $alias = Join-Path $installDir 'kst.cmd'
    if (-not (Test-Path $alias)) {
        [IO.File]::WriteAllText($alias, "@`"%~dp0kestiro.exe`" %*`r`n", [Text.Encoding]::ASCII)
    }
    Say "Kestiro installed to $target"

    if ($env:KESTIRO_NO_MODIFY_PATH -ne '1') {
        if (Add-UserPath $installDir) {
            $env:Path = "$env:Path;$installDir"
            Say "Added $installDir to your user PATH. Open a new terminal to use it."
        }
    } else {
        Say "Add $installDir to your PATH to run kestiro from any folder."
    }
    Say 'Get started:  kestiro init'
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
}
