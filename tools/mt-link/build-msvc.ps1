# Builds mt-node on this PC with MSVC (no zig here; the zig build, build.py, is in archive\source-history). The C sources (lz4, zstd) as C, mt-node.cpp
# as C++17, the C runtime linked in (/MT: the .exe needs nothing installed). Output: tools\mt-link\out\mt-node-<Name>.exe.
# A new binary gets a new name, and its --selftest says its version.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\mt-link\build-msvc.ps1 -Name v65
# -Repro (plan 05.10, docs\update-trust-spec.md 4e, U-R4): the reproducible build: /Brepro to cl and link (no time stamp,
# a hash in its place), /experimental:deterministic and /pathmap of this tree's root to "." (no folder name in the binary;
# cl takes /pathmap only with the other), its C objects in their own
# folder (out\obj-msvc-repro); two copies of one commit in two folders give the same bytes (tools\release\repro-check.ps1).
# Without -Repro the commands are the ones before it, unchanged.
# v9.6g (round 370; docs\link-spec.md 10): the binary's manifest, utf8.manifest beside this script, linked in (/MANIFEST:EMBED
# /MANIFESTINPUT; /MANIFESTUAC:NO, so nothing else is in it), with -Repro too: the code page is UTF-8 on Windows 10 1903 and later.
# Round 529 (update-trust-spec 3c3's CK-4, 3d): -ReleaseKeys FILE (the ceremony's public\release-keys.txt, 1 to 16 lines of 64 lower-case
# hex) compiled in as MT_RELEASE_KEYS_BUILTIN, build-block.ps1's form; without it the list is empty (a statement only from the switch or
# the file, as every lab build). The real keys only on release day.
# -NoPay (round 960 / L3): the path to the ledger of credits left out (/DMT_NO_PAY), as a tree with no tools\ledger builds
# by itself (the published tree has none: mt-node.cpp includes ..\ledger\dn-econ.h only when that file is there).
# -OutDir DIR: the binary into DIR instead of out (a scratch build, to read its selftest before a name is taken).
# -Release (round 986; plan 12 Q34, decision 295; link-spec 14a, release-profile-spec 4.7): the release's build: /DMTL_GATE_TEST_SWITCHES,
# so every test switch (MTL_TEST_*, MTD_TEST_*) reads as not set unless MTL_TEST is set. -ReleaseKeys gives it too (a build with the
# release's keys is a release's). Without either the build is the lab's, unchanged.
param([Parameter(Mandatory = $true)][string]$Name, [switch]$Repro, [string]$ReleaseKeys = '', [switch]$NoPay, [string]$OutDir = '', [switch]$Release)
$ErrorActionPreference = 'Stop'
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$dump = cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && set"
foreach ($l in $dump) { if ($l -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2]) } }
$H = $PSScriptRoot; $O = Join-Path $H $(if ($Repro) { "out\obj-msvc-repro" } else { "out\obj-msvc" }); New-Item -ItemType Directory -Force $O | Out-Null
$rc = @(); $rl = @()   # (empty without -Repro: the default build's commands are unchanged)
if ($Repro) { $tree = (Resolve-Path (Join-Path $H '..\..')).Path; $rc = @('/Brepro', '/experimental:deterministic', "/pathmap:$tree=."); $rl = @('/Brepro') }   # (cl ignores /pathmap without /experimental:deterministic: its warning D9007, 18 Nov)
if ($ReleaseKeys) {   # round 529 (CK-4): the release's targets keys built in
    if (-not (Test-Path $ReleaseKeys)) { "no $ReleaseKeys"; exit 2 }
    $rk = @(Get-Content $ReleaseKeys | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($rk.Count -lt 1 -or $rk.Count -gt 16) { "$ReleaseKeys holds $($rk.Count) keys (1 to 16)"; exit 2 }
    foreach ($x in $rk) { if ($x -cnotmatch '^[0-9a-f]{64}$') { "$ReleaseKeys holds a line that is not 64 lower-case hex"; exit 2 } }
    $rc += @('/DMT_RELEASE_KEYS_BUILTIN=\"' + ($rk -join ',') + '\"')
    "mt-node: the built-in release keys: $($rk.Count) from $ReleaseKeys (SHA-256 $((Get-FileHash $ReleaseKeys -Algorithm SHA256).Hash))"
} else { 'mt-node: no built-in release key (-ReleaseKeys not given)' }
$csrc = @("$H\lz4.c", "$H\..\crypto\monocypher\monocypher.c") + (Get-ChildItem "$H\zstd\lib\*\*.c" | ForEach-Object { $_.FullName })   # v7: Monocypher (docs\link-security-spec.md); v9.3i (round 308): in tools\crypto, with dn-sign.h
Push-Location $O
cl /nologo /c /O2 /MT /DZSTD_DISABLE_ASM /D_CRT_SECURE_NO_WARNINGS @rc /I "$H" /I "$H\zstd\lib" $csrc | Where-Object { $_ -match "error" } | Select-Object -First 20
if ($LASTEXITCODE -ne 0) { Pop-Location; "C sources: build exit $LASTEXITCODE"; exit $LASTEXITCODE }
$objs = Get-ChildItem "$O\*.obj" | Where-Object { $_.Name -ne 'mt-node.obj' } | ForEach-Object { $_.FullName }
if ($Repro) { $objs = $objs | Sort-Object }   # (the link order fixed by name, whatever the folder's listing gives)
$exe = Join-Path $H "out\mt-node-$Name.exe"
if ($OutDir) { New-Item -ItemType Directory -Force $OutDir | Out-Null; $exe = Join-Path $OutDir "mt-node-$Name.exe" }   # round 960: a scratch build
if ($NoPay) { $rc += @('/DMT_NO_PAY'); 'mt-node: the path to the ledger of credits is left out (-NoPay)' }
if ($Release -or $ReleaseKeys) { $rc += @('/DMTL_GATE_TEST_SWITCHES'); 'mt-node: the release build: every test switch gated by MTL_TEST (MTL_GATE_TEST_SWITCHES; link-spec 14a)' }   # round 986 (decision 295)
cl /nologo /O2 /MT /EHsc /std:c++17 /W3 /bigobj /D_CRT_SECURE_NO_WARNINGS /D_WINSOCK_DEPRECATED_NO_WARNINGS /DNOMINMAX @rc /I "$H" /I "$H\zstd\lib" "$H\mt-node.cpp" $objs /Fe:$exe /link ws2_32.lib winmm.lib /MANIFEST:EMBED "/MANIFESTINPUT:$H\utf8.manifest" /MANIFESTUAC:NO @rl | Where-Object { $_ -match "warning|error" } | Select-Object -First 40
"build exit $LASTEXITCODE"
Pop-Location
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
"built $exe$(if ($Repro) { ' (reproducible: /Brepro, /pathmap)' })"
