# The reproducible builds of the programs whose own build scripts are another helper's today (plan 05.10, docs\update-trust-
# spec.md 4e, U-R4): mt-card from tools\mt-dir (its cl line copied from tools\mt-dir\build.ps1, which is left as it is) with
# /Brepro to cl and link, /experimental:deterministic and /pathmap of the tree's root to "." (cl takes /pathmap only with
# it); the output in tools\release\out\ (never over another).
# mt-node: tools\mt-link\build-msvc.ps1 -Repro; agg-sim: tools\obs\build-agg-sim.ps1 -Repro. mt-block's flags are the block
# helper's (its experiments\rNNN-build.ps1: update-trust-spec 4e says what to add).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\release\build-repro.ps1 -What mt-card -Name NAME
# Round 370 (docs\link-spec.md 10): mt-card's manifest, tools\mt-dir\utf8.manifest, linked in as build.ps1 links it.
param([Parameter(Mandatory = $true)][ValidateSet('mt-card')][string]$What, [Parameter(Mandatory = $true)][string]$Name)
$ErrorActionPreference = 'Stop'
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$dump = cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && set"
foreach ($l in $dump) { if ($l -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2]) } }
$tree = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path; $D = Join-Path $tree 'tools\mt-dir'
$O = Join-Path $PSScriptRoot "out\obj-$What-$Name"; New-Item -ItemType Directory -Force $O | Out-Null
$exe = Join-Path $PSScriptRoot "out\$What-$Name.exe"
if (Test-Path $exe) { "STOP: $exe exists (a new build gets a new name)"; exit 1 }
Push-Location $O
cl /nologo /O2 /EHsc /std:c++17 /MT /W3 /utf-8 /D_CRT_SECURE_NO_WARNINGS /Brepro /experimental:deterministic "/pathmap:$tree=." "$D\mt-card.cpp" "$D\..\crypto\monocypher\monocypher.c" /Fe:$exe /link /Brepro /MANIFEST:EMBED "/MANIFESTINPUT:$D\utf8.manifest" /MANIFESTUAC:NO | Where-Object { $_ -match "warning|error" } | Select-Object -First 40
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0) { "$What build FAILED ($rc)"; exit 1 }
"built $exe (reproducible: /Brepro, /pathmap)"
