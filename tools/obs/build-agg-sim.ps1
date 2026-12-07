# Builds tools\obs\agg-sim.exe (plan 05's round 05.8: mt-agg.h's push-sum over an in-memory network) with MSVC, C++17, the C
# runtime linked in (/MT). A new build gets a new name when one exists already (-Name), and its --selftest says what it checks.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\obs\build-agg-sim.ps1 [-Name agg-sim] [-Repro]
# -Repro: update-trust-spec 4e's flags (/Brepro, /experimental:deterministic, /pathmap of this tree), as tools\mt-link\build-msvc.ps1 -Repro.
param([string]$Name = 'agg-sim', [switch]$Repro)
$ErrorActionPreference = 'Stop'
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$dump = cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && set"
foreach ($l in $dump) { if ($l -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2]) } }
$H = $PSScriptRoot; $O = Join-Path $H 'out'; New-Item -ItemType Directory -Force $O | Out-Null
$exe = Join-Path $O "$Name.exe"
if (Test-Path $exe) { "STOP: $exe exists (a new build gets a new name: -Name)"; exit 1 }
$tree = (Resolve-Path (Join-Path $H '..\..')).Path
$cf = @(); $lf = @()
if ($Repro) { $cf = @('/Brepro', '/experimental:deterministic', "/pathmap:$tree=."); $lf = @('/Brepro') }   # (update-trust-spec 4e: the same flags as mt-node's)
Push-Location $O
cl /nologo /O2 /MT /EHsc /std:c++17 /W3 /D_CRT_SECURE_NO_WARNINGS @cf "$H\agg-sim.cpp" /Fe:$exe /link @lf | Where-Object { $_ -match "warning|error" } | Select-Object -First 40
$rc = $LASTEXITCODE
Pop-Location
"build exit $rc"
if ($rc -ne 0) { exit $rc }
"built $exe"
