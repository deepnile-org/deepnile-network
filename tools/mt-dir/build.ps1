# Builds tools\mt-dir\out\mt-card.exe (the directory's card, docs\directory-spec.md section 4a; round 287) with MSVC.
# It needs nothing but this folder, tools\mt-block\mt-id.h and tools\crypto (dn-sign.h and Monocypher; round 308).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\mt-dir\build.ps1
# Round 370 (docs\link-spec.md 10): the UTF-8 code page's manifest, utf8.manifest beside this script, linked in (/MANIFEST:EMBED
# /MANIFESTINPUT; /MANIFESTUAC:NO, so nothing else is in it).
# Round 432 (open item G.23 (f)): -Name NAME builds tools\mt-dir\out\NAME.exe (a build of its own name, never over the default
# tool a test may be using); without it, mt-card.exe as before.
param([string]$Name = 'mt-card')
$ErrorActionPreference = 'Stop'
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$dump = cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && set"
foreach ($l in $dump) { if ($l -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2]) } }
$H = $PSScriptRoot; $O = Join-Path $H 'out'; New-Item -ItemType Directory -Force $O | Out-Null
Push-Location $O
cl /nologo /O2 /EHsc /std:c++17 /MT /W3 /utf-8 /D_CRT_SECURE_NO_WARNINGS "$H\mt-card.cpp" "$H\..\crypto\monocypher\monocypher.c" /Fe:"$Name.exe" /link /MANIFEST:EMBED "/MANIFESTINPUT:$H\utf8.manifest" /MANIFESTUAC:NO | Where-Object { $_ -match "warning|error" } | Select-Object -First 40
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0) { "mt-card build FAILED ($rc)"; exit 1 }
"built $O\$Name.exe"
