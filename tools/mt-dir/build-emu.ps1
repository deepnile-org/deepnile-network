# Builds tools\mt-dir\out\dir-emu.exe (the directory's emulator, docs\directory-spec.md 11; plan 03's round 03.4) with
# MSVC: dir-emu.cpp, dir-proto.h and tools\crypto's Monocypher (the trace's BLAKE2b). A copy of build.ps1's frame.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\mt-dir\build-emu.ps1 [-Name dir-emu-v28]
# Round 521: -Name NAME builds tools\mt-dir\out\NAME.exe (a build of its own name, never over a binary a test may be using: round
# 432's build.ps1 rule); without it, dir-emu.exe as before.
param([string]$Name = 'dir-emu')
$ErrorActionPreference = 'Stop'
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$dump = cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && set"
foreach ($l in $dump) { if ($l -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2]) } }
$H = $PSScriptRoot; $O = Join-Path $H 'out'; New-Item -ItemType Directory -Force $O | Out-Null
Push-Location $O
cl /nologo /O2 /EHsc /std:c++17 /MT /W3 /utf-8 /D_CRT_SECURE_NO_WARNINGS "$H\dir-emu.cpp" "$H\..\crypto\monocypher\monocypher.c" /Fe:"$Name.exe" | Where-Object { $_ -match "warning|error" } | Select-Object -First 40
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0) { "dir-emu build FAILED ($rc)"; exit 1 }
"built $O\$Name.exe"
