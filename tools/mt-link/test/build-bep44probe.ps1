# Builds round 388's BEP 44 probe (tools\mt-link\test\bep44_probe.cpp: mt-node.cpp included whole, its main renamed) with
# MSVC and the flags of build-msvc.ps1 (C sources as C, the probe as C++17, /MT). Its C objects in out\obj-probe (mt-node's
# own folders are not touched). Output: tools\mt-link\out\bep44-probe-<Name>.exe (r388: the first; r388b: the bytes counted).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\mt-link\test\build-bep44probe.ps1 [-Name r388b]
param([string]$Name = 'r388')
$ErrorActionPreference = 'Stop'
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$dump = cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && set"
foreach ($l in $dump) { if ($l -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2]) } }
$H = Split-Path $PSScriptRoot -Parent; $O = Join-Path $H 'out\obj-probe'; New-Item -ItemType Directory -Force $O | Out-Null
$csrc = @("$H\lz4.c", "$H\..\crypto\monocypher\monocypher.c") + (Get-ChildItem "$H\zstd\lib\*\*.c" | ForEach-Object { $_.FullName })
Push-Location $O
cl /nologo /c /O2 /MT /DZSTD_DISABLE_ASM /D_CRT_SECURE_NO_WARNINGS /I "$H" /I "$H\zstd\lib" $csrc | Where-Object { $_ -match "error" } | Select-Object -First 20
if ($LASTEXITCODE -ne 0) { Pop-Location; "C sources: build exit $LASTEXITCODE"; exit $LASTEXITCODE }
$objs = Get-ChildItem "$O\*.obj" | Where-Object { $_.Name -ne 'bep44_probe.obj' } | ForEach-Object { $_.FullName }
$exe = Join-Path $H "out\bep44-probe-$Name.exe"
cl /nologo /O2 /MT /EHsc /std:c++17 /W3 /bigobj /D_CRT_SECURE_NO_WARNINGS /D_WINSOCK_DEPRECATED_NO_WARNINGS /DNOMINMAX /I "$H" /I "$H\zstd\lib" "$H\test\bep44_probe.cpp" $objs /Fe:$exe /link ws2_32.lib winmm.lib | Where-Object { $_ -match "warning|error" } | Select-Object -First 40
"build exit $LASTEXITCODE"
Pop-Location
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
"built $exe"
