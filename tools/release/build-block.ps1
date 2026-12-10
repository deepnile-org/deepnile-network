# The release build of mt-block and the llama.cpp fork's libraries (round 394, open item E.14 (b); docs\update-trust-spec.md
# 4e "The release build of mt-block and the fork's libraries", RB-I1 to RB-I8; decisions 118, 131, 227).
#   llama.cpp: upstream 8bed7cf + ONE patch file (tools\release\llama\llama-8bed7cf-<round>.patch, its SHA-256 beside it),
#   extracted into the fixed folder C:\dn-rel (never src\llama.cpp's working tree, which is never written); mt-block from a
#   commit (git archive, never the working tree), without /DMT_BLOCK_WITH_FAKE; the CPU set and the CUDA set (decision 227)
#   into tools\release\out\mt-block-<Name>\ and tools\release\out\mt-block-<Name>-cuda\.
# One step a call:
#   -Step patch    (the lab only) makes -Patch from -Upstream's work tree: `git diff` against 8bed7cf; never over an existing
#                  file; checked: every touched file, the patch applied to 8bed7cf, equals the work tree's (CRLF read as LF)
#   -Step source   C:\dn-rel must not exist: 8bed7cf by git archive, the patch checked and applied; CCCL v3.4.3's commit
#                  copied in; mt-block's files of -Commit by git archive; SOURCE.txt
#   -Step cpu      b-cpu: configure (an initial cache, b-cpu.cmake) and build ggml-base, ggml, llama and MSVC's nine CPU
#                  variants, in pieces
#   -Step cuda     b-cuda: configure (b-cuda.cmake) and build ggml-cuda (75, 80, 86, 89, 90 real), in pieces of -Piece objects
#   -Step cpu-cuda both, the CPU part in the CUDA part's first hold (one hold fewer)
#   -Step clang    (round 411, decision 240; update-trust-spec 4e "The CPU part with clang") b-clang: clang 20.1.8 of -Llvm
#                  through upstream's cmake/x64-windows-llvm.cmake; ggml-base, ggml and the fourteen CPU variants; LLVM's
#                  OpenMP files placed first from -Llvm and -OmpLicense, each checked against its pin (no fetch)
#   -Step cpu-clang the MSVC CPU part (llama.dll's tree) in the clang part's hold (one hold fewer)
#   -Step toolkit  (round 412, decision 241; update-trust-spec 4e "The CUDA part with CUDA 12.9"; -Cuda 12.9.2) NVIDIA's three
#                  redistributable archives of -CudaRedist, each checked against its size and SHA-256, unpacked by the system's
#                  tar and merged into C:\dn-rel\cuda (never installed); with -Cuda 12.9.2 the CUDA part takes that nvcc
#                  (CMAKE_CUDA_COMPILER, CUDAToolkit_ROOT; its processes without the CUDA_PATH variables), six architectures
#                  (120-real, which ggml's CMake makes 120a-real), and the set takes that toolkit's three runtime files;
#                  -Step cpu-cuda with -Cpu clang builds both CPU trees in the CUDA part's first hold
#   -CudaKeep on|off (round 575, update-trust-spec 4e "ggml-cuda.dll reproducible"; on by default): nvcc's -keep -keep-dir
#                  C:/dn-rel/tmp/keep on every CUDA object (its host file's name then holds no process id: MSVC's lambda
#                  names the same at every compile); -CudaSeed <0x hex> (0x444e494c by default; '' leaves nvcc's own): nvcc's
#                  -frandom-seed on every CUDA object (cudafe++'s module id, in every internal-linkage name, then holds no
#                  process id: cicc's code the same at every compile; round 572's D4)
#   -CudaGaps off|on (round 579, update-trust-spec 4e "ggml-cuda.dll reproducible", the third cause; off by default): nvcc's
#                  -Xcicc=--Xopt,-vect-fill-gaps=false on every CUDA object: cicc then fills no gap of a load chain with a
#                  wider load under a used_bytes_mask, the choice that followed the addresses of cicc's own objects (rounds
#                  576-578); the toolkit's cicc must know the switch, and after the build no PTX of the keep folder may hold
#                  a used_bytes_mask line (RB-I13); 'on' leaves NVIDIA's filling (for a comparison). Mended in round 579: RB-I13 is the
#                  tree's commands, every ggml-cuda object's carrying the switch (counted before any is built); the PTX with mask
#                  lines (other passes make them too) are counted after the build and written down, never a stop
#   -Step cuda-configure (the lab: round 579's narrow proof) the CUDA tree configured and its commands checked; nothing built
#   (round 579, program-spec 81.2) -Step source takes tools\release\exam-share.txt when the commit holds it; -Step collect puts it
#                  in the CPU set ({bin}/exam-share.txt, head-serve's exam share) after the engine's own check of its text
#   (round 790, update-trust-spec 4e "The source's files and the data files in {bin}", RB-I14 to RB-I17) -Step source takes the
#                  commit's include closure of mt-block.cpp (SOURCE-FILES.txt), and tools\release\beacon.json, tools\integrity\decoy-seed.txt
#                  and (with blst) tools\mt-block\test\blst_check.cpp when the commit holds them; -Step block builds bin-check
#                  (tools\release\bin-check.cpp with the source's headers) and, with blst, runs the commit's blst_check sx5 on the very
#                  objects mt-block links, before mt-block's cl; -Step collect puts beacon.json and decoy-seed.txt in the CPU set after
#                  bin-check takes each, and checks exam-share.txt by head-serve's grammar too; -Step check runs the set's selftest
#   (round 579, the mt-block lane's round 683: blst) -Step source takes tools\mt-block\blst when the commit holds it; -Step block
#                  builds blst (server.c by cl, its Windows assembly by ml64) before mt-block's cl, in the same hold, only when the
#                  source's mt-block files name MT_DRAW_BLST; a source that does not (v2.146) is built by the line as before
#   -Step block    mt-block.exe from the commit's files, the reproducible flags, no fake; with -ReleaseKeys (round 571,
#                  update-trust-spec 3c3's CK-4) the release's targets keys built in as MT_RELEASE_KEYS_BUILTIN (3d)
#   -Step collect  the two sets into tools\release\out\ (never over an existing folder), each with FILES.txt; with -Cpu clang
#                  the CPU set takes ggml-base, ggml, the fourteen variants, libomp.dll and LICENSE-LLVM-OpenMP from b-clang
#                  (mt-block.exe and llama.dll stay MSVC's)
#   -Step check    dumpbin /dependents of every file of both sets (DEPENDS.txt); every name imported from a set's DLL among
#                  that DLL's exports (RB-I9); the lab-path search (RB-I8)
#   -Pay (round 993R, release-profile-spec 4.7 "The release's form", decision 297; OFF): without it the release's mt-block is the form
#                  without the path to the ledger of credits: -Step source leaves every tools/ledger file out of the include
#                  closure (named in SOURCE-FILES.txt and SOURCE.txt), -Step block gives /DMT_NO_PAY, -Step check requires the set's
#                  selftest to say "not in this form (no pay path)" when the source holds mt-xc.h (NP-I1 to NP-I3); -Pay (the
#                  day the economy opens, by the owner's word) takes the closure whole and gives no MT_NO_PAY, as before; give
#                  it to every step of one build or to none
#   -Step compare  -Name A -Other B: every file of both sets compared; each that differs named with its PE sections
#   -Step aside    C:\dn-rel moved to C:\dn-rel-aside\<Name> (never deleted), so the next build starts clean
# Each heavy piece (a ninja call, the mt-block compile) runs at below-normal priority under a memory guard (killed with its
# children when less than -FloorMB + 512 MB is available; calling the step again goes on where ninja stopped) and, with
# -Lock, under the lab's CPU lock (created exclusively, waited for every 30 s while another holds it, removed after the piece,
# and not taken again within -LockGap seconds of giving it back: the lab's rule of 27 Nov; a hold stays under about 30 minutes).
# Every process it starts has CUDA_VISIBLE_DEVICES=-1 (RB-I7: nvcc only compiles). It writes nothing outside C:\dn-rel,
# C:\dn-rel-aside, tools\release\out and (-Step patch) the new patch file and its .sha256.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\release\build-block.ps1 -Step source [-Name r394]
#   ... -Step cpu [-Jobs 4] [-Lock "$env:TEMP\deepnile-lab-cpu.lock" -Who "round 394 helper"]
param([Parameter(Mandatory = $true)][ValidateSet('patch', 'source', 'toolkit', 'cpu', 'cuda', 'cuda-configure', 'cpu-cuda', 'clang', 'cpu-clang', 'block', 'collect', 'check', 'compare', 'aside')][string]$Step,
      [ValidateSet('12.4', '12.9.2')][string]$Cuda = '12.4',   # round 412: the CUDA part by the lab's CUDA 12.4 (round 394's line) or 12.9.2's archives
      [string]$CudaRedist = '',   # (default: downloads\cuda-redist-12.9.2 of the tree)
      [string]$Name = 'r394', [string]$Other = '',
      [ValidateSet('msvc', 'clang')][string]$Cpu = 'msvc',   # round 411: the CPU set's ggml libraries by MSVC (round 394's line) or clang
      [string]$Llvm = '', [string]$OmpLicense = '',   # (defaults: tools\llvm-20.1.8 and llama.cpp-mt\LICENSE-LLVM-OpenMP of the tree)
      [string]$Patch = '',   # (default: tools\release\llama\llama-8bed7cf-r394.patch; PowerShell 5.1 has no $PSScriptRoot in a param default)
      [string]$Upstream = '', [string]$Commit = 'HEAD', [string]$Version = 'mt-block v2.146',
      [string]$Cccl = '',   # (defaults: src\llama.cpp and downloads\cccl-v3.4.3 of the tree)
      [int]$Jobs = 6, [int]$FloorMB = 5120, [int]$Piece = 75, [int]$LockGap = 90, [string]$Lock = '', [string]$Who = 'build-block', [ValidateSet('both', 'cpu', 'cuda')][string]$Set = 'both',
      [string]$ReleaseKeys = '',
      [ValidateSet('on', 'off')][string]$CudaKeep = 'on', [string]$CudaSeed = '0x444e494c', [int]$FreeGB = 30,   # round 575   # round 571 (CK-4): the ceremony's release-keys.txt; '' builds with no built-in key (every lab build)
      [ValidateSet('on', 'off')][string]$CudaGaps = 'off',   # round 579
      [switch]$Pay)   # round 993R (decision 297): off: the release's mt-block without the pay path
if (-not $Patch) { $Patch = Join-Path $PSScriptRoot 'llama\llama-8bed7cf-r394.patch' }
$ErrorActionPreference = 'Continue'   # native programs write to stderr; every exit code is checked by hand
$Root = 'C:\dn-rel'; $Src = "$Root\src"; $Bc = "$Root\b-cpu"; $Bg = "$Root\b-cuda"; $Blk = "$Root\blk"; $Tmp = "$Root\tmp"
$Logs = "$Root\logs"; $CcclDir = "$Root\cccl"; $AsideRoot = 'C:\dn-rel-aside'
$Lab = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path; $OutDir = Join-Path $PSScriptRoot 'out'
# 7 Dec 2026 (the code opened): the folders the build reads, by the tree's own root rather than a fixed drive path
if (-not $CudaRedist) { $CudaRedist = Join-Path $Lab 'downloads\cuda-redist-12.9.2' }; if (-not $Cccl) { $Cccl = Join-Path $Lab 'downloads\cccl-v3.4.3' }
if (-not $Llvm) { $Llvm = Join-Path $Lab 'tools\llvm-20.1.8' }; if (-not $OmpLicense) { $OmpLicense = Join-Path $Lab 'llama.cpp-mt\LICENSE-LLVM-OpenMP' }
if (-not $Upstream) { $Upstream = Join-Path $Lab 'src\llama.cpp' }
$Base = '8bed7cfb999cebc03d2cc5b78911026a8d57549a'; $Msvc = '14.44.35207'; $CudaVer = 'V12.4.131'
$CcclTag = 'v3.4.3'; $CcclCommit = '5fb1013e3c6f72877a2ebd30f54fe5158d64eec4'
$Variants = @('x64', 'sse42', 'sandybridge', 'haswell', 'skylakex', 'cannonlake', 'cascadelake', 'icelake', 'alderlake')
# round 411 (decision 240): the clang line, as upstream's windows-cpu release builds it
$Bk = "$Root\b-clang"; $ClangVer = 'clang version 20.1.8'
$ClangVariants = @('x64', 'sse42', 'sandybridge', 'ivybridge', 'piledriver', 'haswell', 'skylakex', 'cannonlake', 'cascadelake',
                   'icelake', 'cooperlake', 'zen4', 'alderlake', 'sapphirerapids')
$OmpDir = "$Bk\_deps\llvm-openmp-20.1.8-x64"   # ggml's GGML_OPENMP_FETCH root: present, nothing is fetched (RB-I6)
$OmpPins = [ordered]@{   # the file placed, where it comes from, its SHA-256 (update-trust-spec 4e "OpenMP without a fetch")
  'lib\libomp.lib' = @('lib\libomp.lib', '7fc644ff5c7ff8cc5ab69c1301371a1fb6f3c7a6bef25b82155c609527de956c');
  'bin\libomp.dll' = @('bin\libomp.dll', 'a12116ba72d1d6820407cf30be23da04ce79d6bb8a71a5ee71759c5a1faa6f1c');
  'include\omp.h' = @('lib\clang\20\include\omp.h', '098fc2aa433072427dc68d8c289ca14fc871142e615e0064614419bb9bc15905');
  'LICENSE.TXT' = @('', 'fdad1758a9e1f9d5a81e18879b3406772115edc92c24bfa36b70c654f325e8e4') }   # (-OmpLicense: ggml's own pin)
$Archs = '75-real;80-real;86-real;89-real;90-real'
# round 412 (decision 241): CUDA 12.9.2 from NVIDIA's redistributable archives (redistrib_12.9.2.json, 54,261 bytes, SHA-256
# 236b051e6c7915a31ed9da369ea74ddb5b0fbf77eb1dffc10640e7ce6ed10257), unpacked into the fixed folder; each archive's size and SHA-256 the manifest's
$CudaRoot = "$Root\cuda"
$CudaArchives = [ordered]@{
  'cuda_nvcc-windows-x86_64-12.9.86-archive.zip' = @(126917884, '227b109663b5e57d2718bcabb24a4ba0d9d4e52d958e327dc476f7c28691be85');
  'cuda_cudart-windows-x86_64-12.9.79-archive.zip' = @(3521238, '179e9c43b0735ffe67207b3da556eb5a0c50f3047961882b7657d3b822d34ef8');
  'libcublas-windows-x86_64-12.9.2.10-archive.zip' = @(549731131, '62782c354e1536118caab8fe5fd295ac5fd9076e4814aba0bdaf032fe2b833ae') }
if ($Cuda -eq '12.9.2') { $CudaVer = 'V12.9.86'; $Archs = '75-real;80-real;86-real;89-real;90-real;120-real' }
# round 790 (RB-I14): three fixed names; every header comes from the commit's include closure of mt-block.cpp (-Step source), so a
# new header of a later version is taken without a change here (round 394's list named v2.146's six headers by hand)
$BlkPaths = @('tools/mt-block/mt-block.cpp', 'tools/mt-block/utf8.manifest', 'tools/crypto')
function Norm-Rel([string]$p) {   # 'a/b/../c/./d' -> 'a/c/d'; $null when it leaves the repository
  $st = New-Object System.Collections.Generic.List[string]
  foreach ($x in ($p -replace '\\', '/').Split('/')) { if ($x -eq '' -or $x -eq '.') { continue }; if ($x -eq '..') { if ($st.Count -eq 0) { return $null }; $st.RemoveAt($st.Count - 1); continue }; $st.Add($x) }
  return ($st -join '/')
}
$Redist = @('VCOMP140.DLL', 'MSVCP140.DLL', 'MSVCP140_1.DLL', 'MSVCP140_2.DLL', 'VCRUNTIME140.DLL', 'VCRUNTIME140_1.DLL', 'CONCRT140.DLL',
            'MSVCP140_ATOMIC_WAIT.DLL', 'MSVCP140_CODECVT_IDS.DLL')
$CudaRt = @('cudart64_12.dll', 'cublas64_12.dll', 'cublasLt64_12.dll')
$env:CUDA_VISIBLE_DEVICES = '-1'
try { (Get-Process -Id $PID).PriorityClass = 'BelowNormal' } catch {}   # its children (ninja, cl, nvcc, link) inherit it
$Tar = "$env:SystemRoot\System32\tar.exe"

$Short = ''; try { $Short = (New-Object -ComObject Scripting.FileSystemObject).GetFolder($env:USERPROFILE).ShortName } catch {}
function Say([string]$t) {   # the user's folder never shown (results\r394's rule)
  $u = $env:USERPROFILE; if ($u) { $t = $t.Replace($u, 'C:\Users\<user>') }
  foreach ($w in $env:USERNAME, $Short) { if ($w) { $t = $t -replace [regex]::Escape($w), '<user>' } }
  Write-Output $t
}
function Stop-Build([string]$t) { Say "STOP: $t"; Drop-Lock; exit 1 }
function Sha([string]$p) { (Get-FileHash -Algorithm SHA256 $p).Hash.ToLower() }
function Lf([string]$p) { [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($p)).Replace("`r`n", "`n") }

$script:held = $false; $script:lastExit = -1
# round 412 (27 Nov 19:58, the manager's fair queue): with -Lock the lab's lock is taken and given back through lib\cpulock.py
# (first come, first served by ticket; the 90 s rule built in); the old wait loop below stays for a -Lock that is not the lab's file
$CpuLockPy = Join-Path $Lab 'lib\cpulock.py'
function Take-Lock([string]$what) {
  if (-not $Lock) { return }
  if ((Test-Path $CpuLockPy) -and ((Split-Path $Lock -Leaf) -eq 'deepnile-lab-cpu.lock')) {
    $script:lockText = "$Who ($what)"
    Say ("{0:HH:mm:ss} the CPU lock: a ticket in the queue (lib\cpulock.py): {1}" -f (Get-Date), $what)
    # (Enter-Vs points TEMP at C:\dn-rel\tmp: the queue's folder is the lock's own, given by CPULOCK_DIR)
    $env:CPULOCK_DIR = Split-Path $Lock
    & python $CpuLockPy take $script:lockText 7200; if ($LASTEXITCODE -ne 0) { Stop-Build "the CPU lock not taken within 7200 s (lib\cpulock.py)" }
    $script:held = $true; Say ("{0:HH:mm:ss} the CPU lock taken: {1}" -f (Get-Date), $what); return
  }
  # the lab's rule of 27 Nov: after giving the lock back, -LockGap seconds (90) before taking it again (the last time in a file beside it)
  $last = "$Lock.last-$($Who -replace '[^A-Za-z0-9]', '')"
  try { $gone = ((Get-Date) - [datetime]::Parse((Get-Content $last -Raw -ErrorAction Stop).Trim())).TotalSeconds; if ($gone -lt $LockGap) { Say ("{0:HH:mm:ss} {1:N0} s since this helper gave the lock back: {2:N0} s more first" -f (Get-Date), $gone, ($LockGap - $gone)); Start-Sleep -Seconds ([int][Math]::Ceiling($LockGap - $gone)) } } catch {}
  $said = $false
  while ($true) {
    try { $gone = ((Get-Date) - [datetime]::Parse((Get-Content $last -Raw -ErrorAction Stop).Trim())).TotalSeconds; if ($gone -lt $LockGap) { Start-Sleep -Seconds ([int][Math]::Ceiling($LockGap - $gone)); continue } } catch {}   # (another run of this helper may have held it meanwhile)
    try {
      $fs = [System.IO.File]::Open($Lock, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
      $b = [System.Text.Encoding]::UTF8.GetBytes("$Who ($what); started $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')`n")
      $fs.Write($b, 0, $b.Length); $fs.Close(); $script:held = $true
      Say ("{0:HH:mm:ss} the CPU lock taken: {1}" -f (Get-Date), $what); return
    } catch [System.IO.IOException] {
      if (-not $said) { $h = ''; try { $h = (Get-Content $Lock -Raw -ErrorAction Stop).Trim() } catch {}; Say ("{0:HH:mm:ss} the CPU lock is held ({1}): waiting, a look every 30 s" -f (Get-Date), $h); $said = $true }
      Start-Sleep -Seconds 30
    }
  }
}
function Drop-Lock {
  if (-not $Lock -or -not $script:held) { return }
  if ($script:lockText) { & python $CpuLockPy give $script:lockText | Out-Null; $script:held = $false; $script:lockText = ''; Say ("{0:HH:mm:ss} the CPU lock given back (lib\cpulock.py)" -f (Get-Date)); return }
  try { $h = Get-Content $Lock -Raw -ErrorAction Stop; if ($h.StartsWith($Who)) { Remove-Item $Lock -Force; Set-Content -Path "$Lock.last-$($Who -replace '[^A-Za-z0-9]', '')" -Value (Get-Date -Format 'o') -Encoding ascii } else { Say "the lock is not ours any more ($h): left" } } catch {}
  $script:held = $false; Say ("{0:HH:mm:ss} the CPU lock given back" -f (Get-Date))
}

function Enter-Vs {
  $vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  $dump = cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && set"
  foreach ($l in $dump) { if ($l -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2]) } }
  if ($env:VCToolsVersion -ne $Msvc) { Stop-Build "MSVC $env:VCToolsVersion; the release build is $Msvc's (update-trust-spec 4e)" }
  New-Item -ItemType Directory -Force -Path $Tmp, $Logs | Out-Null
  $env:TEMP = $Tmp; $env:TMP = $Tmp; $env:CUDA_VISIBLE_DEVICES = '-1'
}
function Avail { (New-Object System.Diagnostics.PerformanceCounter('Memory', 'Available MBytes')).NextValue() }

# one heavy piece: the program with its argument line, at below-normal priority, under the memory guard; its output in $log;
# its exit code in $script:lastExit (a function's output is its return value in PowerShell: its lines stay lines)
function Invoke-Guarded([string]$exe, [string]$argLine, [string]$log) {
  $a = Avail
  if ($a -lt $FloorMB + 1024) { Stop-Build ("{0:N0} MB available; a piece starts only with -FloorMB + 1 GB ({1} MB)" -f $a, ($FloorMB + 1024)) }
  $p = Start-Process -FilePath $exe -ArgumentList $argLine -NoNewWindow -PassThru -RedirectStandardOutput $log -RedirectStandardError "$log.err"
  $null = $p.Handle
  $pcA = New-Object System.Diagnostics.PerformanceCounter('Memory', 'Available MBytes'); $null = $pcA.NextValue()
  $minA = 1e9; $t0 = Get-Date
  trap { & cmd /c "taskkill /PID $($p.Id) /T /F >nul 2>&1"; Say "the watch failed ($_): the piece killed"; Drop-Lock; exit 1 }
  while (-not $p.WaitForExit(2000)) {
    $a = $pcA.NextValue(); $minA = [Math]::Min($minA, $a)
    if ($a -lt $FloorMB + 512) {
      & cmd /c "taskkill /PID $($p.Id) /T /F >nul 2>&1"; $p.WaitForExit()
      Stop-Build ("the memory guard: {0:N0} MB available (the floor {1} + 512): the piece killed; call the step again with fewer -Jobs" -f $a, $FloorMB)
    }
  }
  Say ("  exit {0} after {1:N0} s; the lowest available {2}" -f $p.ExitCode, ((Get-Date) - $t0).TotalSeconds, $(if ($minA -lt 1e9) { "{0:N0} MB" -f $minA } else { "not sampled (under 2 s)" }))
  if ($p.ExitCode -ne 0) { foreach ($f in $log, "$log.err") { if (Test-Path $f) { Get-Content $f -Tail 60 | Where-Object { $_ -match 'error|FAILED|fatal' } | Select-Object -First 12 | ForEach-Object { Say "  $_" } } } }
  $script:lastExit = [int]$p.ExitCode
}
function Need-Space {   # round 575: the lab's floor on C: (the keep folder grows with every CUDA object): -FreeGB, 30 GB
  $free = (Get-PSDrive C).Free; if ($free -lt $FreeGB * 1GB) { Stop-Build ("C: has {0:N1} GB free; a heavy piece starts only with {1} GB" -f ($free / 1GB), $FreeGB) }
}
function Ninja-Pieces([string]$tree, [string]$tag, [object[]]$pieces, [string]$PreTree = '', [string]$PreTag = '', [string[]]$PreTargets = @(), [object[]]$Pre = @()) {   # -PreTree (or -Pre, a list of @(tree, tag, targets)): other trees' targets first, in the first piece's hold
  $nj = (Get-Command ninja -ErrorAction SilentlyContinue).Source; if (-not $nj) { Stop-Build 'no ninja on the path (vcvars)' }
  $first = @(); if ($PreTree) { $first += , @($PreTree, $PreTag, $PreTargets) }; foreach ($pp in $Pre) { $first += , $pp }
  $i = 0
  foreach ($pc in $pieces) {
    $i++; $what = "$tag piece $i of $($pieces.Count)"
    Need-Space
    Take-Lock "the mt-block release build: $what"
    if ($i -eq 1) { foreach ($pp in $first) {
      Say ("{0:HH:mm:ss} {1} (in the same hold): {2} targets" -f (Get-Date), $pp[1], @($pp[2]).Count)
      Invoke-Guarded $nj ("-C $($pp[0]) -j $Jobs " + (@($pp[2]) -join ' ')) ("$Logs\$($pp[1])-001.log"); $code = $script:lastExit
      if ($code -ne 0) { Drop-Lock; Stop-Build "$($pp[1]) failed (exit $code; $Logs\$($pp[1])-001.log)" }
    } }
    Say ("{0:HH:mm:ss} {1}: {2}" -f (Get-Date), $what, $(if ($pc.Count -le 4) { $pc -join ' ' } else { "$($pc.Count) objects" }))
    Invoke-Guarded $nj ("-C $tree -j $Jobs " + ($pc -join ' ')) ("$Logs\$tag-{0:D3}.log" -f $i); $code = $script:lastExit
    Drop-Lock
    if ($code -ne 0) { Stop-Build "$what failed (exit $code; $Logs\$tag-$('{0:D3}' -f $i).log)" }
  }
}
function Configure([string]$tree, [string]$init, [string]$tag) {
  if (Test-Path "$tree\CMakeCache.txt") { Say "$tree configured already"; return }
  # (b-clang holds the OpenMP files placed before its configure, in _deps, and nothing else)
  if ((Test-Path $tree) -and @(Get-ChildItem $tree | Where-Object Name -ne '_deps').Count -gt 0) { Stop-Build "$tree exists without a CMakeCache.txt" }
  $cm = (Get-Command cmake).Source
  # (no -Wait: it waits for every child too, and a compiler's helper the configure starts may live on for minutes)
  $p = Start-Process -FilePath $cm -ArgumentList "-S $Src -B $tree -G Ninja -C $init" -NoNewWindow -PassThru -RedirectStandardOutput "$Logs\$tag-configure.log" -RedirectStandardError "$Logs\$tag-configure.log.err"
  $null = $p.Handle; while (-not $p.WaitForExit(1000)) { }
  if ($p.ExitCode -ne 0) { Get-Content "$Logs\$tag-configure.log.err" -Tail 20 | ForEach-Object { Say "  $_" }; Stop-Build "the $tag configure failed ($Logs\$tag-configure.log)" }
  if (Select-String -Path "$Logs\$tag-configure.log", "$Logs\$tag-configure.log.err" -Pattern 'download' -Quiet) { Stop-Build "the $tag configure log names a download (RB-I6): read $Logs\$tag-configure.log" }
  Say "$tree configured ($init)"
}
function Init-Cache([string]$path, [string[]]$extra) {
  $pm = '/pathmap:C:\dn-rel=.'
  $lines = @(
    "# round 394's release build (update-trust-spec 4e): the initial cache of this tree, written by tools\release\build-block.ps1",
    'set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)', 'set(CMAKE_C_COMPILER cl CACHE STRING "")', 'set(CMAKE_CXX_COMPILER cl CACHE STRING "")',
    "set(CMAKE_C_FLAGS [=[/DWIN32 /D_WINDOWS /Brepro /experimental:deterministic $pm]=] CACHE STRING `"`")",
    "set(CMAKE_CXX_FLAGS [=[/DWIN32 /D_WINDOWS /EHsc /Brepro /experimental:deterministic $pm]=] CACHE STRING `"`")")
  foreach ($k in 'SHARED', 'MODULE', 'EXE', 'STATIC') { $lines += "set(CMAKE_${k}_LINKER_FLAGS [=[/machine:x64 /Brepro]=] CACHE STRING `"`")" }
  foreach ($k in 'BUILD_SHARED_LIBS', 'GGML_BACKEND_DL') { $lines += "set($k ON CACHE BOOL `"`")" }
  foreach ($k in 'GGML_NATIVE', 'GGML_RPC', 'LLAMA_BUILD_COMMON', 'LLAMA_BUILD_TESTS', 'LLAMA_BUILD_EXAMPLES', 'LLAMA_BUILD_TOOLS', 'LLAMA_BUILD_SERVER', 'LLAMA_BUILD_APP', 'LLAMA_BUILD_UI', 'LLAMA_CURL', 'LLAMA_OPENSSL', 'LLAMA_CONNECT') { $lines += "set($k OFF CACHE BOOL `"`")" }
  $lines += 'set(FETCHCONTENT_FULLY_DISCONNECTED ON CACHE BOOL "")'
  $lines += $extra
  [System.IO.File]::WriteAllText($path, (($lines -join "`n") + "`n"))
}
# round 411: the clang tree's initial cache (update-trust-spec 4e "The CPU part with clang"): upstream's toolchain file, clang's
# own reproducible flags (-mno-incremental-linker-compatible is clang-cl's /Brepro; -ffile-prefix-map does /pathmap's work), lld-link's /Brepro
function Init-ClangCache([string]$path) {
  $rf = '-mno-incremental-linker-compatible -ffile-prefix-map=C:/dn-rel=.'
  $lines = @(
    "# round 411's clang tree (update-trust-spec 4e, decision 240): the initial cache, written by tools\release\build-block.ps1",
    'set(CMAKE_TOOLCHAIN_FILE C:/dn-rel/src/cmake/x64-windows-llvm.cmake CACHE FILEPATH "")',
    'set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)',
    "set(CMAKE_C_FLAGS [=[$rf]=] CACHE STRING `"`")", "set(CMAKE_CXX_FLAGS [=[$rf]=] CACHE STRING `"`")")
  foreach ($k in 'SHARED', 'MODULE', 'EXE') { $lines += "set(CMAKE_${k}_LINKER_FLAGS [=[-Xlinker /Brepro]=] CACHE STRING `"`")" }
  foreach ($k in 'BUILD_SHARED_LIBS', 'GGML_BACKEND_DL', 'GGML_CPU_ALL_VARIANTS', 'GGML_OPENMP', 'GGML_OPENMP_FETCH') { $lines += "set($k ON CACHE BOOL `"`")" }
  foreach ($k in 'GGML_NATIVE', 'GGML_RPC', 'GGML_CUDA', 'LLAMA_BUILD_COMMON', 'LLAMA_BUILD_TESTS', 'LLAMA_BUILD_EXAMPLES', 'LLAMA_BUILD_TOOLS', 'LLAMA_BUILD_SERVER', 'LLAMA_BUILD_APP', 'LLAMA_BUILD_UI', 'LLAMA_CURL', 'LLAMA_OPENSSL', 'LLAMA_CONNECT', 'LLAMA_BUILD_BORINGSSL') { $lines += "set($k OFF CACHE BOOL `"`")" }
  $lines += 'set(FETCHCONTENT_FULLY_DISCONNECTED ON CACHE BOOL "")'
  [System.IO.File]::WriteAllText($path, (($lines -join "`n") + "`n"))
}
# clang 20.1.8 of -Llvm, refused when another: its folder first on PATH for the configure only (the trees' rules name every
# tool by its full path), checked as found
function Use-Clang([bool]$on) {
  if (-not $on) { if ($script:pathBefore) { $env:Path = $script:pathBefore }; return }
  $cl = Join-Path $Llvm 'bin\clang.exe'; if (-not (Test-Path $cl)) { Stop-Build "no $cl" }
  $script:pathBefore = $env:Path; $env:Path = (Join-Path $Llvm 'bin') + ';' + $env:Path
  foreach ($n in 'clang', 'clang++', 'lld-link', 'llvm-ar') { $f = (Get-Command $n -ErrorAction SilentlyContinue).Source; if ($f -ne (Join-Path $Llvm "bin\$n.exe")) { Stop-Build "$n resolves to '$f', not $Llvm's" } }
  $v = (& $cl --version | Select-Object -First 1); if ($v -ne $ClangVer) { Stop-Build "$v; the release's clang line is $ClangVer's (update-trust-spec 4e)" }
  $tg = (& $cl --version | Select-String -Pattern '^Target: (.+)$' | Select-Object -First 1).Matches[0].Groups[1].Value
  if ($tg -ne 'x86_64-pc-windows-msvc') { Stop-Build "clang's target is $tg, not x86_64-pc-windows-msvc" }
}

function Pe-Sections([byte[]]$b) {   # (name, file offset, size) of each section, and the COFF time stamp and the checksum
  $pe = [BitConverter]::ToInt32($b, 0x3C); $ns = [BitConverter]::ToUInt16($b, $pe + 6); $opt = [BitConverter]::ToUInt16($b, $pe + 20)
  $ts = [BitConverter]::ToUInt32($b, $pe + 8); $ck = [BitConverter]::ToUInt32($b, $pe + 24 + 64); $sec = $pe + 24 + $opt; $out = @()
  for ($k = 0; $k -lt $ns; $k++) {
    $o = $sec + 40 * $k; $nm = [System.Text.Encoding]::ASCII.GetString($b, $o, 8).TrimEnd([char]0)
    $out += [pscustomobject]@{ Name = $nm; Off = [BitConverter]::ToUInt32($b, $o + 20); Size = [BitConverter]::ToUInt32($b, $o + 16) }
  }
  [pscustomobject]@{ Stamp = $ts; Check = $ck; Sections = $out; Headers = $sec + 40 * $ns }
}

# the CPU part: its tree configured and checked (MSVC's nine variants); its targets in $script:cpuT
function Prep-Cpu {
  Init-Cache "$Root\b-cpu.cmake" @('set(GGML_CPU_ALL_VARIANTS ON CACHE BOOL "")', 'set(GGML_OPENMP ON CACHE BOOL "")', 'set(GGML_CUDA OFF CACHE BOOL "")')
  Configure $Bc "$Root\b-cpu.cmake" 'cpu'
  $nj = (Get-Command ninja).Source
  $tg = @(& $nj -C $Bc -t targets all | ForEach-Object { if ($_ -match '^(ggml-cpu-[a-z0-9]+): phony') { $matches[1] } } | Sort-Object -Unique)
  $want = @($Variants | ForEach-Object { "ggml-cpu-$_" } | Sort-Object)
  if (($tg -join ',') -ne ($want -join ',')) { Stop-Build "the CPU variants are $($tg -join ', '), not MSVC's nine" }
  $script:cpuT = @(@('ggml-base', 'ggml', 'llama') + ($Variants | ForEach-Object { "ggml-cpu-$_" }))
}
function Done-Cpu {
  foreach ($dn in @('llama.dll', 'ggml.dll', 'ggml-base.dll') + ($Variants | ForEach-Object { "ggml-cpu-$_.dll" })) { if (-not (Test-Path "$Bc\bin\$dn")) { Stop-Build "$dn not built" } }
  foreach ($pair in @(@('ggml-base.dll', 'ggml_backend_sched_mt_clear'), @('ggml-cpu-haswell.dll', 'ggml_backend_mt_wipe'), @('llama.dll', 'llama_mt_zero_backends_audit'))) {
    if (-not (Select-String -Path "$Bc\bin\$($pair[0])" -Pattern $pair[1] -SimpleMatch -Quiet)) { Stop-Build "$($pair[0]) has no $($pair[1]): the patch is not in it" }
  }
  Say "cpu built: $Bc\bin (llama, ggml, ggml-base, nine ggml-cpu; the wipes in)"
}
# round 411, the clang part: OpenMP's four files placed (each its pin), the tree configured through upstream's toolchain file,
# the compiler CMake found and the fourteen variants checked; its targets in $script:clangT
function Prep-Clang {
  if (-not (Test-Path "$Bk\CMakeCache.txt")) {
    foreach ($k in $OmpPins.Keys) {
      $from = if ($OmpPins[$k][0]) { Join-Path $Llvm $OmpPins[$k][0] } else { $OmpLicense }
      if (-not (Test-Path $from)) { Stop-Build "no $from (OpenMP's $k)" }
      if ((Sha $from) -ne $OmpPins[$k][1]) { Stop-Build "$from is not the pinned $k ($(Sha $from)) (RB-I6: ggml would fetch another)" }
      $to = Join-Path $OmpDir $k; New-Item -ItemType Directory -Force -Path (Split-Path $to) | Out-Null; Copy-Item $from $to -Force
    }
    Say "OpenMP's four files placed in $OmpDir, each its pin (libomp.dll $($OmpPins['bin\libomp.dll'][1].Substring(0, 16)).., the licence fdad1758..)"
  }
  Init-ClangCache "$Root\b-clang.cmake"
  Use-Clang $true
  try { Configure $Bk "$Root\b-clang.cmake" 'clang' } finally { Use-Clang $false }
  # with a toolchain file the compiler is no cache entry: CMakeFiles\<version>\CMake<L>Compiler.cmake names it
  foreach ($l in 'C', 'CXX') {
    $f = Get-ChildItem "$Bk\CMakeFiles" -Recurse -Filter "CMake${l}Compiler.cmake" | Select-Object -First 1
    $line = if ($f) { (Select-String -Path $f.FullName -Pattern "^set\(CMAKE_${l}_COMPILER `"([^`"]+)`"" | Select-Object -First 1) } else { $null }
    $want = ((Join-Path $Llvm $(if ($l -eq 'C') { 'bin\clang.exe' } else { 'bin\clang++.exe' })) -replace '\\', '/')
    if (-not $line -or $line.Matches[0].Groups[1].Value -ne $want) { Stop-Build "the $l compiler CMake found in $Bk is not $want" }
  }
  $lk = (Select-String -Path "$Bk\CMakeCache.txt" -Pattern '^CMAKE_LINKER:FILEPATH=(.+)$' | Select-Object -First 1).Matches[0].Groups[1].Value
  if ($lk -ne ((Join-Path $Llvm 'bin\lld-link.exe') -replace '\\', '/')) { Stop-Build "the clang tree's linker is $lk, not $Llvm's lld-link" }
  $nj = (Get-Command ninja).Source
  $tg = @(& $nj -C $Bk -t targets all | ForEach-Object { if ($_ -match '^(ggml-cpu-[a-z0-9]+): phony') { $matches[1] } } | Sort-Object -Unique)
  $want = @($ClangVariants | ForEach-Object { "ggml-cpu-$_" } | Sort-Object)
  if (($tg -join ',') -ne ($want -join ',')) { Stop-Build "the clang tree's CPU variants are $($tg -join ', '), not the fourteen" }
  $script:clangT = @(@('ggml-base', 'ggml') + ($ClangVariants | ForEach-Object { "ggml-cpu-$_" }))
}
function Done-Clang {
  foreach ($dn in @('ggml.dll', 'ggml-base.dll', 'libomp.dll', 'LICENSE-LLVM-OpenMP') + ($ClangVariants | ForEach-Object { "ggml-cpu-$_.dll" })) { if (-not (Test-Path "$Bk\bin\$dn")) { Stop-Build "b-clang: $dn not built" } }
  foreach ($pair in @(@('ggml-base.dll', 'ggml_backend_sched_mt_clear'), @('ggml-cpu-haswell.dll', 'ggml_backend_mt_wipe'), @('ggml-cpu-zen4.dll', 'ggml_backend_mt_wipe'))) {
    if (-not (Select-String -Path "$Bk\bin\$($pair[0])" -Pattern $pair[1] -SimpleMatch -Quiet)) { Stop-Build "b-clang's $($pair[0]) has no $($pair[1]): the patch is not in it" }
  }
  if ((Sha "$Bk\bin\libomp.dll") -ne $OmpPins['bin\libomp.dll'][1]) { Stop-Build "b-clang's libomp.dll is not the pinned one" }
  if ((Sha "$Bk\bin\LICENSE-LLVM-OpenMP") -ne $OmpPins['LICENSE.TXT'][1]) { Stop-Build "b-clang's LICENSE-LLVM-OpenMP is not the pinned one" }
  Say "clang built: $Bk\bin (ggml, ggml-base, fourteen ggml-cpu, libomp.dll and its licence; the wipes in)"
}
# the CUDA part: nvcc checked, its tree configured; its pieces in $script:cudaP (-Piece objects each, the link and ggml-base,
# its dependency, with the last: each piece one hold under about 30 minutes)
function Prep-Cuda {
  if ($Cuda -eq '12.9.2') {   # round 412: the unpacked toolkit; this process and its children without the CUDA_PATH variables (the system's untouched)
    $nv = "$CudaRoot\bin\nvcc.exe"; if (-not (Test-Path $nv)) { Stop-Build "no $nv (-Step toolkit first)" }
    foreach ($v in @(Get-ChildItem Env: | Where-Object { $_.Name -like 'CUDA_PATH*' } | ForEach-Object Name)) { Remove-Item "Env:$v" }
  } else { $nv = "$env:CUDA_PATH\bin\nvcc.exe"; if (-not (Test-Path $nv)) { Stop-Build "no nvcc at CUDA_PATH ($env:CUDA_PATH)" } }
  $nvv = (& $nv --version | Select-String -Pattern 'V[0-9.]+' | Select-Object -First 1).Matches[0].Value
  if ($nvv -ne $CudaVer) { Stop-Build "nvcc $nvv; the release build is $CudaVer's" }
  $kit = @(); if ($Cuda -eq '12.9.2') { $kit = @('set(CMAKE_CUDA_COMPILER C:/dn-rel/cuda/bin/nvcc.exe CACHE FILEPATH "")', 'set(CUDAToolkit_ROOT C:/dn-rel/cuda CACHE PATH "")') }
  # round 575 (update-trust-spec 4e "ggml-cuda.dll reproducible"): the two mends, in every object's command
  if ($CudaSeed -and $CudaSeed -cnotmatch '^0x[0-9a-f]{1,16}$') { Stop-Build "-CudaSeed '$CudaSeed' is not 0x and 1 to 16 lower-case hex digits" }
  $repro = ''
  if ($CudaKeep -eq 'on') { New-Item -ItemType Directory -Force -Path "$Tmp\keep" | Out-Null; $repro += ' -keep -keep-dir C:/dn-rel/tmp/keep' }
  if ($CudaSeed) { $repro += " -frandom-seed=$CudaSeed" }
  if ($CudaGaps -eq 'off') {   # round 579, the third mend: the toolkit's cicc must know the switch (it goes on silently after one it does not know)
    $cicc = Join-Path (Split-Path (Split-Path $nv)) 'nvvm\bin\cicc.exe'
    if (-not (Test-Path $cicc)) { Stop-Build "no $cicc" }
    if (-not [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($cicc)).Contains('vect-fill-gaps')) { Stop-Build "$cicc does not know vect-fill-gaps (-CudaGaps off is the CUDA 12.9.2 line's; -CudaGaps on leaves NVIDIA's filling)" }
    $repro += ' -Xcicc=--Xopt,-vect-fill-gaps=false'
  }
  Init-Cache "$Root\b-cuda.cmake" (@('set(GGML_CPU OFF CACHE BOOL "")', 'set(GGML_CUDA ON CACHE BOOL "")', "set(CMAKE_CUDA_ARCHITECTURES `"$Archs`" CACHE STRING `"`")",
    "set(GGML_CUDA_CCCL_VERSION $CcclTag CACHE STRING `"`")", 'set(FETCHCONTENT_SOURCE_DIR_CCCL C:/dn-rel/cccl CACHE PATH "")',
    "set(CMAKE_CUDA_FLAGS [=[-D_WINDOWS -Xcompiler=/EHsc,/Brepro,/experimental:deterministic,/pathmap:C:\dn-rel=.$repro]=] CACHE STRING `"`")") + $kit)
  Configure $Bg "$Root\b-cuda.cmake" 'cuda'
  if ($Cuda -eq '12.9.2') {   # every CUDA path the tree's cache names is the unpacked toolkit's; compute 12.0 as ggml's 120a
    $other = @(Select-String -Path "$Bg\CMakeCache.txt" -Pattern 'NVIDIA GPU Computing Toolkit|CUDA[/\\]v1[0-9]' | ForEach-Object { $_.Line })
    if ($other.Count) { Stop-Build "the CUDA tree's cache names another toolkit: $($other[0])" }
    $cr = (Select-String -Path "$Bg\CMakeCache.txt" -Pattern '^CUDA_cudart_LIBRARY:FILEPATH=(.+)$' | Select-Object -First 1)
    if (-not $cr -or -not $cr.Matches[0].Groups[1].Value.StartsWith('C:/dn-rel/cuda/')) { Stop-Build "the CUDA tree's cudart is not C:/dn-rel/cuda's ($(if ($cr) { $cr.Line } else { 'none' }))" }
    if (-not (Select-String -Path "$Bg\build.ninja" -Pattern 'compute_120a' -SimpleMatch -Quiet)) { Stop-Build 'no compute_120a in the CUDA tree''s commands' }
  }
  # round 575: the tree's commands carry what this call asks (a tree configured before round 575 carries neither: a new build folder)
  $hasKeep = [bool](Select-String -Path "$Bg\build.ninja" -Pattern '-keep -keep-dir C:/dn-rel/tmp/keep' -SimpleMatch -Quiet)
  $anySeed = [bool](Select-String -Path "$Bg\build.ninja" -Pattern '-frandom-seed=' -SimpleMatch -Quiet)
  $hasSeed = $CudaSeed -and [bool](Select-String -Path "$Bg\build.ninja" -Pattern ('-frandom-seed=' + [regex]::Escape($CudaSeed) + '(\s|$)') -Quiet)
  if (($CudaKeep -eq 'on') -ne $hasKeep) { Stop-Build "the CUDA tree's commands $(if ($hasKeep) { 'hold' } else { 'lack' }) -keep -keep-dir, against -CudaKeep $CudaKeep (configured before round 575 or with other options: a new build folder)" }
  if (($CudaSeed -and -not $hasSeed) -or (-not $CudaSeed -and $anySeed)) { Stop-Build "the CUDA tree's commands do not carry -frandom-seed as -CudaSeed '$CudaSeed' asks (a new build folder)" }
  # round 579 (RB-I13): every ggml-cuda object's command (its build statement's FLAGS line) carries the switch, or none does with -CudaGaps on
  $cuObj = 0; $cuGaps = 0; $inObj = $false
  foreach ($l in [System.IO.File]::ReadLines("$Bg\build.ninja")) {
    if ($l.StartsWith('build ')) { $inObj = $l -match '^build ggml[\\/]src[\\/]ggml-cuda[\\/]CMakeFiles[\\/]ggml-cuda\.dir[\\/]\S+\.cu\.obj: '; if ($inObj) { $cuObj++ } }
    elseif ($inObj -and $l.StartsWith('  FLAGS = ')) { if ($l.Contains(' -Xcicc=--Xopt,-vect-fill-gaps=false')) { $cuGaps++ }; $inObj = $false }
  }
  if ($cuObj -lt 20 -or ($CudaGaps -eq 'off' -and $cuGaps -ne $cuObj) -or ($CudaGaps -eq 'on' -and $cuGaps -ne 0)) { Stop-Build "the switch -Xcicc=--Xopt,-vect-fill-gaps=false in $cuGaps of the CUDA tree's $cuObj object commands, against -CudaGaps $CudaGaps (configured before round 579 or with other options: a new build folder)" }
  if ($CudaGaps -eq 'off') { Say "the switch -vect-fill-gaps=false in $cuGaps of the CUDA tree's $cuObj object commands (RB-I13)" }
  $nj = (Get-Command ninja).Source
  $objs = @(& $nj -C $Bg -t targets all | ForEach-Object { if ($_ -match '^(ggml/src/ggml-cuda/CMakeFiles/ggml-cuda\.dir/\S+\.obj): ') { $matches[1] } } | Sort-Object -Unique)
  $script:cudaStems = @($objs | ForEach-Object { ($_ -split '/')[-1] -replace '\.cu\.obj$', '' })
  if ($objs.Count -lt 20) { Stop-Build "only $($objs.Count) ggml-cuda objects found in $Bg's build.ninja" }
  $pieces = @()
  for ($k = 0; $k -lt $objs.Count; $k += $Piece) { $pieces += , @($objs[$k..([Math]::Min($k + $Piece, $objs.Count) - 1)]) }
  $pieces[$pieces.Count - 1] = @($pieces[$pieces.Count - 1]) + @('ggml-cuda')
  $script:cudaP = $pieces
  Say "ggml-cuda: $($objs.Count) objects for $Archs, $($pieces.Count) pieces"
}
function Done-Cuda {
  if (-not (Test-Path "$Bg\bin\ggml-cuda.dll")) { Stop-Build 'ggml-cuda.dll not built' }
  if (-not (Select-String -Path "$Bg\bin\ggml-cuda.dll" -Pattern 'ggml_backend_mt_nonzero' -SimpleMatch -Quiet)) { Stop-Build 'ggml-cuda.dll has no ggml_backend_mt_nonzero: the patch is not in it' }
  Say "cuda built: $Bg\bin\ggml-cuda.dll ($((Get-Item "$Bg\bin\ggml-cuda.dll").Length) bytes)"
  if ($CudaKeep -eq 'on') {   # round 575: the keep folder's size; one module id for every object, no two alike (one seed for all is safe so)
    $kk = Get-ChildItem "$Tmp\keep" -Recurse -File | Measure-Object Length -Sum
    Say ("the keep folder: {0} files, {1:N0} bytes; C: {2:N1} GB free" -f $kk.Count, $kk.Sum, ((Get-PSDrive C).Free / 1GB))
    $ids = @{}; $miss = @()
    foreach ($st in $script:cudaStems) { $f = "$Tmp\keep\$st.module_id"; if (Test-Path $f) { $ids[$st] = (Get-Content $f -Raw).Trim() } else { $miss += $st } }
    $dup = @($ids.Values | Group-Object | Where-Object Count -gt 1)
    $m3 = @($miss | Select-Object -First 3) -join ' '; $d2 = @($dup | Select-Object -First 2 | ForEach-Object Name) -join ' '
    if ($miss.Count -or $dup.Count) { Stop-Build ("the module ids: {0} objects without one ({1}), {2} shared by two objects ({3})" -f $miss.Count, $m3, $dup.Count, $d2) }
    $pidlike = @($ids.Values | Where-Object { $_ -match '_[0-9]{3,6}$' })
    Say ("the module ids: {0} objects, each its own; the first: {1}; ending in a process-id-like number: {2}" -f $ids.Count, ($ids.Values | Sort-Object | Select-Object -First 1), $pidlike.Count)
    # round 579: the PTX holding used_bytes_mask lines counted and written down, never a stop (with -CudaGaps off, the masks of other passes than the gap filling: 17 of 888 at round 575's source line)
    $px = @(Get-ChildItem "$Tmp\keep" -Filter '*.ptx' -File)
    $hit = @(& findstr.exe /M /C:"used_bytes_mask" "$Tmp\keep\*.ptx" 2>$null | Where-Object { $_ })
    Say ("the masked loads: {0} of the {1} PTX of the keep folder hold used_bytes_mask lines (-CudaGaps {2}){3}" -f $hit.Count, $px.Count, $CudaGaps, $(if ($hit.Count) { ': ' + ((@($hit | Select-Object -First 3) | ForEach-Object { Split-Path $_ -Leaf }) -join ' ') + $(if ($hit.Count -gt 3) { ' ...' } else { '' }) } else { '' }))
  } else { Say 'the masked loads: not counted (-CudaKeep off keeps no PTX)' }
}

switch ($Step) {
'patch' {
  if (Test-Path $Patch) { Stop-Build "$Patch exists (a patch file is never rewritten: a new round's name)" }
  New-Item -ItemType Directory -Force -Path (Split-Path $Patch) | Out-Null
  $head = (& git -C $Upstream rev-parse HEAD).Trim()
  if ($head -ne $Base) { Stop-Build "$Upstream is at $head, not $Base" }
  & git -C $Upstream -c core.autocrlf=true diff --binary --no-color --no-ext-diff --no-renames "--output=$Patch" $Base 2>$null
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path $Patch)) { Stop-Build 'git diff failed' }
  $h = Sha $Patch; $pn = Split-Path $Patch -Leaf
  [System.IO.File]::WriteAllText("$Patch.sha256", "$h  $pn`n")
  $touched = @(& git -C $Upstream -c core.autocrlf=true diff --name-only --no-renames $Base 2>$null)
  $untracked = @(& git -C $Upstream status --porcelain --untracked-files=all 2>$null | Where-Object { $_.StartsWith('?? ') } | ForEach-Object { $_.Substring(3) })
  # the check: 8bed7cf's touched files with the patch applied equal the work tree's (CRLF read as LF)
  $chk = Join-Path $env:TEMP ('dn-patchcheck-' + (Get-Date -Format 'yyyyMMdd-HHmmss')); New-Item -ItemType Directory -Path $chk | Out-Null
  & git -C $Upstream -c core.autocrlf=false archive --format=tar -o "$chk\t.tar" $Base -- @touched
  if ($LASTEXITCODE -ne 0) { Stop-Build 'git archive of the touched files failed' }
  & $Tar -xf "$chk\t.tar" -C $chk; Remove-Item "$chk\t.tar"
  Push-Location $chk; & git -c core.autocrlf=false apply --whitespace=nowarn $Patch; $ap = $LASTEXITCODE; Pop-Location
  if ($ap -ne 0) { Stop-Build 'the new patch does not apply to 8bed7cf' }
  $bad = @()
  foreach ($t in $touched) { $w = Join-Path $Upstream $t; $q = Join-Path $chk $t; if ((Lf $w) -ne (Lf $q)) { $bad += $t } }
  Remove-Item -Recurse -Force $chk   # (this step's own temporary folder, outside the lab)
  if ($bad.Count) { Stop-Build "the patched files differ from the copy's: $($bad -join ', ')" }
  Say "PATCH ${pn}: $((Get-Item $Patch).Length) bytes, SHA-256 $h; $($touched.Count) files, each equal to the copy's work tree (CRLF read as LF)"
  Say "  not in it (untracked in the copy): $(if ($untracked.Count) { $untracked -join ', ' } else { 'none' })"
}
'source' {
  if (Test-Path $Root) { Stop-Build "$Root exists (a build starts in a new folder: -Step aside moves a used one)" }
  if (-not (Test-Path "$Patch.sha256")) { Stop-Build "no $Patch.sha256" }
  $want = ((Get-Content "$Patch.sha256" -Raw).Trim() -split '\s+')[0]; $h = Sha $Patch
  if ($h -ne $want) { Stop-Build "the patch's SHA-256 is $h, its .sha256 says $want (RB-I1)" }
  $cc = (& git -C $Cccl rev-parse HEAD).Trim(); if ($cc -ne $CcclCommit) { Stop-Build "CCCL at $Cccl is $cc, not $CcclTag's $CcclCommit" }
  $mc = (& git -C $Lab rev-parse $Commit).Trim(); if ($LASTEXITCODE -ne 0) { Stop-Build "no commit $Commit" }
  New-Item -ItemType Directory -Path $Root, $Src, $Tmp, $Logs, $Blk, $CcclDir | Out-Null
  & git -C $Upstream -c core.autocrlf=false archive --format=tar -o "$Tmp\llama-8bed7cf.tar" $Base; if ($LASTEXITCODE -ne 0) { Stop-Build 'git archive of 8bed7cf failed' }
  & $Tar -xf "$Tmp\llama-8bed7cf.tar" -C $Src; if ($LASTEXITCODE -ne 0) { Stop-Build 'tar failed' }
  Push-Location $Src
  & git -c core.autocrlf=false apply --check --whitespace=nowarn $Patch; $ck = $LASTEXITCODE
  if ($ck -eq 0) { & git -c core.autocrlf=false apply --whitespace=nowarn $Patch; $ck = $LASTEXITCODE }
  Pop-Location
  if ($ck -ne 0) { Stop-Build 'git apply refused the patch (nothing built)' }
  & git -C $Cccl -c core.autocrlf=false archive --format=tar -o "$Tmp\cccl.tar" $CcclCommit; & $Tar -xf "$Tmp\cccl.tar" -C $CcclDir
  if (-not (Test-Path "$CcclDir\CMakeLists.txt")) { Stop-Build 'CCCL not extracted' }
  $bp = @($BlkPaths); if (& git -C $Lab ls-tree -d --name-only $mc tools/mt-block/blst) { $bp += 'tools/mt-block/blst' }   # round 579 (round 683's blst): its vendored copy when the commit holds one
  if (& git -C $Lab ls-tree --name-only $mc tools/release/exam-share.txt) { $bp += 'tools/release/exam-share.txt' }   # round 579 (program-spec 81.2): head-serve's exam share, shipped in {bin}
  # round 790 (RB-I14): every file the commit's mt-block.cpp reaches by its quoted includes, read from the commit and followed through
  # every file it reaches; a name the commit lacks there is llama.cpp's when the release source's include folders hold it, else
  # written down as not followed (a __has_include branch the line does not take); the compile judges the rest
  $reach = [ordered]@{ 'tools/mt-block/mt-block.cpp' = 'fixed' }; $todo = New-Object System.Collections.Generic.Queue[string]; $todo.Enqueue('tools/mt-block/mt-block.cpp')
  $llamaH = [ordered]@{}; $notF = [ordered]@{}; $noPay = [ordered]@{}
  while ($todo.Count) {
    $f = $todo.Dequeue(); $dir = if ($f.Contains('/')) { $f.Substring(0, $f.LastIndexOf('/')) } else { '' }
    $txt = @(& git -C $Lab -c core.autocrlf=false show "${mc}:$f" 2>$null); if ($LASTEXITCODE -ne 0) { Stop-Build "git show ${mc}:$f failed (the include closure)" }
    foreach ($l in $txt) {
      if ($l -notmatch '^\s*#\s*include\s*"([^"]+)"') { continue }
      $inc = $matches[1]; $p = Norm-Rel "$dir/$inc"
      if ($p -and -not $Pay -and $p.StartsWith('tools/ledger/')) { $noPay["$p (in $f)"] = 1; continue }   # round 993R (NP-I1): the public form takes no ledger file
      if ($p -and ((& git -C $Lab cat-file -t "${mc}:$p" 2>$null) -eq 'blob')) { if (-not $reach.Contains($p)) { $reach[$p] = "included by $f"; $todo.Enqueue($p) }; continue }
      if (@("$Src\include", "$Src\ggml\include", "$Src\src") | Where-Object { Test-Path (Join-Path $_ $inc) }) { $llamaH[$inc] = 1; continue }
      $notF["$inc (in $f)"] = 1
    }
  }
  foreach ($k in $reach.Keys) { if ($k -ne 'tools/mt-block/mt-block.cpp' -and -not ($bp | Where-Object { $k -eq $_ -or $k.StartsWith("$_/") })) { $bp += $k } }
  if (-not $Pay -and ($bp | Where-Object { $_ -eq 'tools/ledger' -or $_.StartsWith('tools/ledger/') })) { Stop-Build 'a tools/ledger path in the public form''s source (NP-I1)' }
  $form = if ($Pay) { 'the form WITH the pay path (-Pay)' } else { "the form without the pay path (decision 297; left out: $(if ($noPay.Count) { ($noPay.Keys) -join '; ' } else { 'none reached' }))" }
  if (& git -C $Lab ls-tree --name-only $mc tools/release/beacon.json) { $bp += 'tools/release/beacon.json' }   # round 790 (hs-o3-design 2.5, 11.4): {bin}/beacon.json
  if (& git -C $Lab ls-tree --name-only $mc tools/integrity/decoy-seed.txt) { $bp += 'tools/integrity/decoy-seed.txt' }   # round 790 (integrity-spec 9.2): {bin}/decoy-seed.txt
  if (($bp -contains 'tools/mt-block/blst') -and (& git -C $Lab ls-tree --name-only $mc tools/mt-block/test/blst_check.cpp)) { $bp += 'tools/mt-block/test/blst_check.cpp' }   # round 790 (RB-I16): SX5 on the release's blst
  & git -C $Lab -c core.autocrlf=false archive --format=tar -o "$Tmp\blk.tar" $mc -- @bp; if ($LASTEXITCODE -ne 0) { Stop-Build "git archive of $mc's mt-block files failed" }
  & $Tar -xf "$Tmp\blk.tar" -C $Blk
  $vl = Select-String -Path "$Blk\tools\mt-block\mt-block.cpp" -Pattern 'MT_BLOCK_VERSION = "([^"]+)"' | Select-Object -First 1
  $vv = if ($vl) { $vl.Matches[0].Groups[1].Value } else { '' }
  if (-not ($vv -eq $Version -or $vv.StartsWith("$Version "))) { Stop-Build "the commit's mt-block is '$vv', not $Version" }
  @("llama.cpp $Base (upstream) + $(Split-Path $Patch -Leaf) (SHA-256 $h)", "mt-block: commit $mc, '$vv'", "mt-block's form (round 993R, NP-I1): $form", "CCCL $CcclTag ($CcclCommit)",
    "mt-block's files (round 790, RB-I14): $($reach.Count) reached from mt-block.cpp by its quoted includes, the commit's (SOURCE-FILES.txt); llama.cpp's: $(($llamaH.Keys) -join ', '); not followed: $(if ($notF.Count) { ($notF.Keys) -join '; ' } else { 'none' })") | Set-Content -Encoding ascii "$Root\SOURCE.txt"
  $sl = @("# round 790 (update-trust-spec 4e, RB-I14): the release source's mt-block files, commit $mc; each with how it was taken", "# round 993R (NP-I1): $form")
  foreach ($k in $reach.Keys) { $sl += "$k $($reach[$k])" }
  foreach ($k in $bp) { if (-not $reach.Contains($k)) { $sl += "$k $(if ($BlkPaths -contains $k) { 'fixed' } else { 'taken when the commit holds it' })" } }
  [System.IO.File]::WriteAllText("$Root\SOURCE-FILES.txt", (($sl -join "`n") + "`n"))
  Say "mt-block's files: $($reach.Count) reached by the include closure; llama.cpp's headers $(($llamaH.Keys) -join ', '); not followed: $(if ($notF.Count) { ($notF.Keys) -join '; ' } else { 'none' }); taken: $($bp -join ', ')"
  Say "source ready in ${Root}: llama.cpp 8bed7cf + the patch ($h); mt-block $mc ($vv); CCCL $CcclTag; $form"
}
'cpu' { Enter-Vs; Prep-Cpu; Ninja-Pieces $Bc 'cpu' @(, $script:cpuT); Done-Cpu }   # one hold (77 s on this PC at -j 6)
'cuda' { Enter-Vs; Prep-Cuda; Ninja-Pieces $Bg 'cuda' $script:cudaP; Done-Cuda }
'cuda-configure' { Enter-Vs; Prep-Cuda; Say "the CUDA tree $Bg configured and its commands checked; nothing built (-Step cuda builds it)" }   # round 579, the lab's narrow proof
'cpu-cuda' {   # the CPU part in the CUDA part's first hold (one hold fewer: the lab's lock is shared); with -Cpu clang both CPU trees
  Enter-Vs; Prep-Cpu; $pre = @(, @($Bc, 'cpu', $script:cpuT))
  if ($Cpu -eq 'clang') { Prep-Clang; $pre = @(@($Bc, 'cpu', $script:cpuT), @($Bk, 'clang', $script:clangT)) }
  Prep-Cuda; Ninja-Pieces $Bg 'cuda' $script:cudaP -Pre $pre; Done-Cpu; if ($Cpu -eq 'clang') { Done-Clang }; Done-Cuda
}
'toolkit' {   # round 412 (decision 241): NVIDIA's three archives checked, unpacked and merged into C:\dn-rel\cuda; never installed
  if ($Cuda -ne '12.9.2') { Stop-Build '-Step toolkit is the 12.9.2 line''s (-Cuda 12.9.2)' }
  if (-not (Test-Path $Src)) { Stop-Build "no $Src (-Step source first)" }
  if (Test-Path $CudaRoot) { Stop-Build "$CudaRoot exists (a toolkit is unpacked once a build folder)" }
  foreach ($k in $CudaArchives.Keys) {
    $f = Join-Path $CudaRedist $k; if (-not (Test-Path $f)) { Stop-Build "no $f" }
    $n = (Get-Item $f).Length; $h = Sha $f
    if ($n -ne $CudaArchives[$k][0] -or $h -ne $CudaArchives[$k][1]) { Stop-Build "$k is $n bytes, SHA-256 $h; its manifest says $($CudaArchives[$k][0]), $($CudaArchives[$k][1]): nothing unpacked" }
    Say "archive $k $n bytes SHA-256 ${h}, the manifest's"
  }
  $x = "$Tmp\cuda-x"; if (Test-Path $x) { Stop-Build "$x exists" }
  New-Item -ItemType Directory -Path $x, $CudaRoot | Out-Null
  $seen = @{}; $lines = @(); $nf = 0
  foreach ($k in $CudaArchives.Keys) {
    $comp = ($k -replace '-windows-x86_64-.*$', ''); $d = Join-Path $x $comp; New-Item -ItemType Directory -Path $d | Out-Null
    & $Tar -xf (Join-Path $CudaRedist $k) -C $d; if ($LASTEXITCODE -ne 0) { Stop-Build "tar failed on $k" }
    $top = @(Get-ChildItem $d -Directory); if ($top.Count -ne 1 -or @(Get-ChildItem $d -File).Count) { Stop-Build "${k}: not one top folder" }
    foreach ($fi in @(Get-ChildItem $top[0].FullName -Recurse -File)) {
      $rel = $fi.FullName.Substring($top[0].FullName.Length + 1)
      if ($rel -eq 'LICENSE') { $rel = "LICENSE-$comp" }   # each component's own terms kept by its name (cudart's differ from nvcc's and cuBLAS's)
      $h = Sha $fi.FullName
      if ($seen.ContainsKey($rel)) { if ($seen[$rel][0] -ne $h) { Stop-Build "$rel is in $($seen[$rel][1]) and $comp with different bytes" }; continue }
      $seen[$rel] = @($h, $comp); $to = Join-Path $CudaRoot $rel
      New-Item -ItemType Directory -Force -Path (Split-Path $to) | Out-Null; Move-Item $fi.FullName $to; $nf++
      $lines += "$rel $($fi.Length) $h $comp"
    }
  }
  $lines = @($lines | Sort-Object) + @('# CUDA 12.9.2: ' + (($CudaArchives.Keys | ForEach-Object { "$_ $($CudaArchives[$_][0]) $($CudaArchives[$_][1])" }) -join '; '))
  [System.IO.File]::WriteAllText("$Root\CUDA.txt", (($lines -join "`n") + "`n"))
  $nvv = (& "$CudaRoot\bin\nvcc.exe" --version | Select-String -Pattern 'V[0-9.]+' | Select-Object -First 1).Matches[0].Value
  if ($nvv -ne $CudaVer) { Stop-Build "the unpacked nvcc is $nvv, not $CudaVer" }
  Say "toolkit ready in ${CudaRoot}: $nf files from the three archives (the list in $Root\CUDA.txt); nvcc $nvv"
}
'clang' { Enter-Vs; Prep-Clang; Ninja-Pieces $Bk 'clang' @(, $script:clangT); Done-Clang }   # round 411 (decision 240)
'cpu-clang' {   # the MSVC CPU part (llama.dll's tree) in the clang part's hold
  Enter-Vs; Prep-Cpu; Prep-Clang; Ninja-Pieces $Bk 'clang' @(, $script:clangT) -PreTree $Bc -PreTag 'cpu' -PreTargets $script:cpuT; Done-Cpu; Done-Clang
}
'block' {
  Enter-Vs
  $exe = "$Blk\mt-block.exe"; if (Test-Path $exe) { Stop-Build "$exe exists" }
  foreach ($lib in "$Bc\src\llama.lib", "$Bc\ggml\src\ggml.lib", "$Bc\ggml\src\ggml-base.lib") { if (-not (Test-Path $lib)) { Stop-Build "no $lib (-Step cpu first)" } }
  $O = "$Blk\obj"; New-Item -ItemType Directory -Force -Path $O | Out-Null
  $M = "$Blk\tools\mt-block"
  $blstc = "/nologo /c /O2 /MD /W3 /Brepro /experimental:deterministic /pathmap:$Root=. /Fo$O\blst-server.obj $M\blst\src\server.c"   # round 683 (8n.2): blst's C; its assembly by ml64 into $O\blst-<name>.obj (the release lane runs both before $cl)
  $useBlst = [bool](Select-String -Path "$M\*.cpp", "$M\*.h" -Pattern 'MT_DRAW_BLST' -SimpleMatch -Quiet)   # round 579: blst only for a source that names it (mt-draw.h since round 680)
  $blasm = @()
  if ($useBlst) {
    if (-not (Test-Path "$M\blst\src\server.c")) { Stop-Build "the source's mt-block files name MT_DRAW_BLST but it holds no tools\mt-block\blst" }
    $blasm = @(Get-ChildItem "$M\blst\build\win64\*-x86_64.asm" -File -ErrorAction SilentlyContinue)
    if (-not $blasm.Count) { Stop-Build "no blst assembly in $M\blst\build\win64" }
  }
  $blobj = (@("$O\blst-server.obj") + @($blasm | ForEach-Object { "$O\blst-$($_.BaseName).obj" })) -join ' '
  $cl = "/nologo /O2 /EHsc /std:c++17 /MD /W3 /utf-8 /bigobj /D_CRT_SECURE_NO_WARNINGS /D_WINSOCK_DEPRECATED_NO_WARNINGS /DMT_BLOCK_REPRO=1 /DMT_DRAW_BLST /Brepro /experimental:deterministic /pathmap:$Root=. /Fo$O\ /I $Src\include /I $Src\ggml\include /I $Src\src $M\mt-block.cpp $Blk\tools\crypto\monocypher\monocypher.c $blobj /Fe:$exe /link /Brepro /MANIFEST:EMBED /MANIFESTINPUT:$M\utf8.manifest /MANIFESTUAC:NO $Bc\src\llama.lib $Bc\ggml\src\ggml.lib $Bc\ggml\src\ggml-base.lib ws2_32.lib ntdll.lib"
  $rk = @()
  if ($ReleaseKeys) {   # round 571 (update-trust-spec 3c3, CK-4): the targets keys of the release's root, built in (3d)
    if (-not (Test-Path $ReleaseKeys)) { Stop-Build "no $ReleaseKeys" }
    $rk = @(Get-Content $ReleaseKeys | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($rk.Count -lt 1 -or $rk.Count -gt 16) { Stop-Build "$ReleaseKeys holds $($rk.Count) keys (1 to 16)" }
    foreach ($x in $rk) { if ($x -cnotmatch '^[0-9a-f]{64}$') { Stop-Build "$ReleaseKeys holds a line that is not 64 lower-case hex" } }
    $cl = $cl.Replace(' /DMT_BLOCK_REPRO=1 ', " /DMT_BLOCK_REPRO=1 /DMT_RELEASE_KEYS_BUILTIN=\`"$($rk -join ',')\`" ")
    Say "mt-block: the built-in release keys: $($rk.Count) from $ReleaseKeys (SHA-256 $(Sha $ReleaseKeys))"
  } else { Say 'mt-block: no built-in release key (-ReleaseKeys not given: a statement only from the switch, as in every lab build)' }
  if (-not $useBlst) { $cl = $cl.Replace(' /DMT_DRAW_BLST', '').Replace(" $blobj", ''); Say 'mt-block: no blst (the source''s mt-block files do not name MT_DRAW_BLST): the line without it' }
  if (-not $Pay) {   # round 993R (NP-I2; decision 297): the release's mt-block is the form without the pay path
    if (Test-Path "$Blk\tools\ledger") { Stop-Build 'the source holds tools\ledger: the public form takes none (NP-I1; -Step source again, or -Pay)' }
    $cl = $cl.Replace(' /DMT_BLOCK_REPRO=1 ', ' /DMT_BLOCK_REPRO=1 /DMT_NO_PAY ')
    if ($cl -notmatch '/DMT_NO_PAY ') { Stop-Build 'MT_NO_PAY not in the line (NP-I2)' }
    Say 'mt-block: the form without the pay path (/DMT_NO_PAY; decision 297)'
  } else { Say 'mt-block: the form WITH the pay path (-Pay: the closure''s ledger header taken, no MT_NO_PAY)' }
  if ($cl -match 'MT_BLOCK_WITH_FAKE') { Stop-Build 'the fake member in a release line (RB-I2)' }
  Take-Lock 'the mt-block release build: mt-block.exe'
  if ($useBlst) {   # round 579 (block-layer-spec 8n.2): blst's C, then its Windows assembly, in this hold, before mt-block's cl
    Say ("{0:HH:mm:ss} mt-block: blst (server.c and {1} assembly files)" -f (Get-Date), $blasm.Count)
    Push-Location $Blk; Invoke-Guarded (Get-Command cl).Source $blstc "$Logs\blst.log"; $code = $script:lastExit; Pop-Location
    if ($code -ne 0 -or -not (Test-Path "$O\blst-server.obj")) { Stop-Build "blst's server.c failed ($Logs\blst.log)" }
    $ml = (Get-Command ml64 -ErrorAction SilentlyContinue).Source; if (-not $ml) { Stop-Build 'no ml64 on the path (vcvars)' }
    foreach ($a in $blasm) {
      Invoke-Guarded $ml "/nologo /c /Cx /Fo$O\blst-$($a.BaseName).obj $($a.FullName)" "$Logs\blst-$($a.BaseName).log"
      if ($script:lastExit -ne 0 -or -not (Test-Path "$O\blst-$($a.BaseName).obj")) { Stop-Build "ml64 failed on $($a.Name) ($Logs\blst-$($a.BaseName).log)" }
    }
  }
  # round 790 (4e, RB-I15, RB-I16): the build line's checkers, in this hold: bin-check from tools\release\bin-check.cpp and the source's
  # headers (never shipped); with blst, the commit's blst_check on the very objects mt-block links, and SX5 before mt-block is built
  $C = "$Blk\chk"; New-Item -ItemType Directory -Force -Path "$C\obj-bc", "$C\obj-sx5" | Out-Null
  $bcSrc = Join-Path $PSScriptRoot 'bin-check.cpp'; if (-not (Test-Path $bcSrc)) { Stop-Build "no $bcSrc (round 790)" }
  $bcl = "/nologo /O2 /EHsc /std:c++17 /MD /W3 /utf-8 /D_CRT_SECURE_NO_WARNINGS$(if ($useBlst) { ' /DMT_DRAW_BLST' }) /I $M /Fo$C\obj-bc\ $bcSrc $Blk\tools\crypto\monocypher\monocypher.c$(if ($useBlst) { ' ' + $blobj }) /Fe:$C\bin-check.exe"
  Say ("{0:HH:mm:ss} bin-check: cl" -f (Get-Date))
  Push-Location $C; Invoke-Guarded (Get-Command cl).Source $bcl "$Logs\bin-check.log"; $bcc = $script:lastExit; Pop-Location
  if ($bcc -ne 0 -or -not (Test-Path "$C\bin-check.exe")) { Stop-Build "bin-check did not build ($Logs\bin-check.log)" }
  $bcw = "$(& "$C\bin-check.exe" what | Select-Object -First 1)"
  [System.IO.File]::WriteAllText("$C\bin-check.txt", "tools\release\bin-check.cpp SHA-256 $(Sha $bcSrc); its checks: $bcw`n")
  Say "bin-check built: $C\bin-check.exe (its checks: $bcw; tools\release\bin-check.cpp SHA-256 $(Sha $bcSrc))"
  if ($useBlst) {
    $sx = "$M\test\blst_check.cpp"; if (-not (Test-Path $sx)) { Stop-Build "the source names MT_DRAW_BLST and holds no tools\mt-block\test\blst_check.cpp: no SX5 for the release's blst (RB-I16)" }
    $scl = "/nologo /O2 /EHsc /std:c++17 /MD /W3 /utf-8 /D_CRT_SECURE_NO_WARNINGS /DMT_DRAW_BLST /Fo$C\obj-sx5\ $sx $Blk\tools\crypto\monocypher\monocypher.c $blobj /Fe:$C\blst_check.exe"
    Say ("{0:HH:mm:ss} blst_check: cl" -f (Get-Date))
    Push-Location $C; Invoke-Guarded (Get-Command cl).Source $scl "$Logs\blst_check.log"; $scc = $script:lastExit; Pop-Location
    if ($scc -ne 0 -or -not (Test-Path "$C\blst_check.exe")) { Stop-Build "blst_check did not build ($Logs\blst_check.log)" }
    $sxo = @(& "$C\blst_check.exe" sx5 2>&1 | ForEach-Object { "$_" }); $sxc = $LASTEXITCODE
    [System.IO.File]::WriteAllText("$Logs\sx5.txt", (($sxo -join "`n") + "`n"))
    $sxok = @($sxo | Where-Object { $_ -cmatch '^SX5 .* ok  ' }).Count; $sxbad = @($sxo | Where-Object { $_ -cmatch '^SX5 .* WRONG  ' }).Count
    if ($sxc -ne 0 -or $sxbad -or -not ($sxo | Where-Object { $_.StartsWith('SX5 holds: 0 WRONG') })) { Stop-Build "the release's blst fails SX5: exit $sxc, $sxbad WRONG ($Logs\sx5.txt; RB-I16)" }
    Say "SX5 on the release's blst objects: $sxok cases ok, none WRONG ($Logs\sx5.txt)"
  }
  Say ("{0:HH:mm:ss} mt-block: cl" -f (Get-Date))
  Push-Location $Blk; Invoke-Guarded (Get-Command cl).Source $cl "$Logs\block.log"; $code = $script:lastExit; Pop-Location
  Drop-Lock
  Get-Content "$Logs\block.log" | Where-Object { $_ -match 'warning|error' } | Select-Object -First 20 | ForEach-Object { Say "  $_" }
  if ($code -ne 0 -or -not (Test-Path $exe)) { Stop-Build "mt-block's compile failed ($Logs\block.log)" }
  $mt = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter mt.exe -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -Last 1
  & $mt.FullName -nologo "-inputresource:$exe;#1" "-out:$Blk\mt-block.manifest.xml" | Out-Null
  if (-not ((Get-Content "$Blk\mt-block.manifest.xml" -Raw) -match '<activeCodePage[^>]*>UTF-8</activeCodePage>')) { Stop-Build 'mt-block.exe carries no UTF-8 activeCodePage' }
  if (-not (Select-String -Path $exe -Pattern 'this build has no fake member' -SimpleMatch -Quiet)) { Stop-Build 'mt-block.exe lacks the no-fake refusal: a fake build? (RB-I2)' }
  if ($rk.Count -and -not (Select-String -Path $exe -Pattern $rk[0] -SimpleMatch -Quiet)) { Stop-Build 'mt-block.exe does not hold the first release key: the define did not take (CK-4)' }
  Say "mt-block built: $exe ($((Get-Item $exe).Length) bytes, SHA-256 $(Sha $exe)); the UTF-8 manifest; no fake member"
}
'collect' {
  Enter-Vs
  $A = Join-Path $OutDir "mt-block-$Name"; $G = Join-Path $OutDir "mt-block-$Name-cuda"
  $doCpu = $Set -ne 'cuda'; $doG = $Set -ne 'cpu'   # -Set cpu: the CPU set alone (the CUDA set later with -Set cuda)
  if ($doCpu -and (Test-Path $A)) { Stop-Build "$A exists (a new build gets a new name)" }
  if ($doG -and (Test-Path $G)) { Stop-Build "$G exists (a new build gets a new name)" }
  if (-not $doCpu -and -not (Test-Path $A)) { Stop-Build "$A not collected (-Set cpu first)" }
  $sets = @()
  if ($doCpu) {
  if ($Cpu -eq 'clang') {   # round 411 (decision 240): ggml's CPU libraries clang's, mt-block.exe and llama.dll MSVC's
    foreach ($f in "$Blk\mt-block.exe", "$Bc\bin\llama.dll", "$Bk\bin\ggml.dll", "$Bk\bin\ggml-base.dll", "$Bk\bin\libomp.dll", "$Bk\bin\LICENSE-LLVM-OpenMP") { if (-not (Test-Path $f)) { Stop-Build "-Cpu clang: no $f (-Step cpu-clang and -Step block first)" } }
    $files = [ordered]@{ 'mt-block.exe' = "$Blk\mt-block.exe"; 'llama.dll' = "$Bc\bin\llama.dll"; 'ggml.dll' = "$Bk\bin\ggml.dll"; 'ggml-base.dll' = "$Bk\bin\ggml-base.dll" }
    foreach ($v in $ClangVariants) { $files["ggml-cpu-$v.dll"] = "$Bk\bin\ggml-cpu-$v.dll" }
  } else {
    $files = [ordered]@{ 'mt-block.exe' = "$Blk\mt-block.exe"; 'llama.dll' = "$Bc\bin\llama.dll"; 'ggml.dll' = "$Bc\bin\ggml.dll"; 'ggml-base.dll' = "$Bc\bin\ggml-base.dll" }
    foreach ($v in $Variants) { $files["ggml-cpu-$v.dll"] = "$Bc\bin\ggml-cpu-$v.dll" }
  }
  New-Item -ItemType Directory -Path $A | Out-Null
  $from = @{}
  foreach ($k in $files.Keys) { Copy-Item $files[$k] (Join-Path $A $k); $from[$k] = 'built (' + $files[$k].Replace("$Root\", '') + $(if ($files[$k].StartsWith("$Bk\")) { ', clang' } else { ', MSVC' }) + ')' }
  if ($Cpu -eq 'clang') {   # LLVM's OpenMP runtime and its licence, as upstream's windows-cpu release carries them (each its pin)
    Copy-Item "$Bk\bin\libomp.dll" "$A\libomp.dll"; $from['libomp.dll'] = "LLVM's (LLVM 20.1.8's libomp.dll, its pin; b-clang\bin)"
    Copy-Item "$Bk\bin\LICENSE-LLVM-OpenMP" "$A\LICENSE-LLVM-OpenMP"; $from['LICENSE-LLVM-OpenMP'] = "LLVM's OpenMP licence (ggml's pin; b-clang\bin)"
  }
  # round 790 (RB-I15): {bin}'s data files taken by the commit's own code (bin-check, -Step block's) before they are copied
  $bcx = "$Blk\chk\bin-check.exe"; $bcw = if (Test-Path $bcx) { "$(& $bcx what | Select-Object -First 1)" } else { '' }
  function Bin-Take([string]$what, [string]$file) {   # bin-check's line for one file, said; its refusal stops the build (called bare: a function's output is its lines)
    if (-not (Test-Path $bcx)) { Stop-Build "no $bcx for $file (-Step block builds it; round 790)" }
    $o = @(& $bcx $what $file 2>&1 | ForEach-Object { "$_" }); $c = $LASTEXITCODE; $l = if ($o.Count) { $o[0] } else { '' }
    if ($c -ne 0) { Stop-Build "bin-check $what refused ${file}: $l (update-trust-spec 4e, RB-I15)" }
    Say "bin-check $what ${file}: $l"
  }
  # round 579 (program-spec 81.2; the manager's addition): head-serve's exam share, {bin}/exam-share.txt, the commit's, checked by the engine's rule
  $es = "$Blk\tools\release\exam-share.txt"
  if (Test-Path $es) {
    $eb = [System.IO.File]::ReadAllBytes($es); $est = [System.Text.Encoding]::GetEncoding(28591).GetString($eb).Trim([char[]]@(' ', "`t", "`r", "`n"))
    if ($eb.Length -gt 1024 -or $est -cnotmatch '^[0-9:,]{1,600}$') { Stop-Build "$es is not 1 to 600 characters of digits, ':' and ',' (program-spec 81.2): the engine would give head-serve 0" }
    if ($bcw -match '\bshare\b') { Bin-Take 'share' $es } else { Say "exam-share.txt: head-serve's own grammar not checked (this source's bin-check holds no share check: no mt-wit.h)" }   # round 790
    Copy-Item $es "$A\exam-share.txt"; $from['exam-share.txt'] = "the commit's (tools\release\exam-share.txt: head-serve's exam share, $(if ($est -eq '0') { '0: no exams' } else { "$($est.Length) characters" }))"
  } else { Say 'no tools\release\exam-share.txt in the commit: the CPU set carries none (the engine gives head-serve 0: no exams)' }
  # round 790 (hs-o3-design 2.5 and 11.4; update-trust-spec 4e): {bin}/beacon.json, the commit's tools\release\beacon.json
  $bj = "$Blk\tools\release\beacon.json"
  if (Test-Path $bj) {
    if ($bcw -notmatch '\bbeacon\b') { Stop-Build "the commit holds tools\release\beacon.json and its mt-block has no mt-wit.h: it reads no beacon file (round 790)" }
    Bin-Take 'beacon' $bj
    Copy-Item $bj "$A\beacon.json"; $from['beacon.json'] = "the commit's (tools\release\beacon.json: the beacon file of MT_BLOCK_BEACON and mt-node's --beacon, taken by the commit's mtwit::cfg_of and blst's key checks; unsigned until the release is signed)"
  } else { Say 'no tools\release\beacon.json in the commit: the CPU set carries none (MT_BLOCK_BEACON names a file not there: no beacon, form W only)' }
  # round 790 (integrity-spec 9.2; hs-o3-design 11.4): {bin}/decoy-seed.txt, the commit's tools\integrity\decoy-seed.txt
  $ds = "$Blk\tools\integrity\decoy-seed.txt"
  if (Test-Path $ds) {
    Bin-Take 'seed' $ds
    Copy-Item $ds "$A\decoy-seed.txt"; $from['decoy-seed.txt'] = "the commit's (tools\integrity\decoy-seed.txt: the hidden exams' seed of MT_BLOCK_EXAM_SEED_FILE, taken by the commit's DecoySeed::load and its slot checks; unsigned until the release is signed)"
  } else { Say 'no tools\integrity\decoy-seed.txt in the commit: the CPU set carries none (head-serve makes no decoy)' }
  # Microsoft's runtime: those the set imports, from Visual Studio's redist folder
  $imp = @{}
  foreach ($fi in Get-ChildItem $A -File | Where-Object { $_.Extension -in '.dll', '.exe' }) { foreach ($l in (& dumpbin /nologo /dependents $fi.FullName)) { if ($l -match '^\s+(\S+\.dll)\s*$') { $imp[$matches[1].ToUpper()] = 1 } } }
  $rd = $env:VCToolsRedistDir.TrimEnd('\')
  foreach ($r in $Redist) {
    if (-not $imp.ContainsKey($r)) { continue }
    $f = @(Get-ChildItem "$rd\x64\Microsoft.VC143.CRT\$r", "$rd\x64\Microsoft.VC143.OpenMP\$r" -ErrorAction SilentlyContinue | Select-Object -First 1)
    if (-not $f.Count) { Stop-Build "$r is imported and not in $rd's x64 folders" }
    Copy-Item $f[0].FullName (Join-Path $A $f[0].Name); $from[$f[0].Name] = "Microsoft's (Visual Studio's redist " + (Split-Path $rd -Leaf) + ', ' + (Split-Path (Split-Path $f[0].FullName) -Leaf) + ')'
  }
  $sets += , @($A, $from)
  }
  if ($doG -and (Test-Path "$Bg\bin\ggml-cuda.dll")) {
    New-Item -ItemType Directory -Path $G | Out-Null; $gf = @{}
    Copy-Item "$Bg\bin\ggml-cuda.dll" "$G\ggml-cuda.dll"; $gf['ggml-cuda.dll'] = 'built (b-cuda\bin\ggml-cuda.dll)'
    $cb = if ($Cuda -eq '12.9.2') { "$CudaRoot\bin" } else { "$env:CUDA_PATH\bin" }
    foreach ($r in $CudaRt) { Copy-Item "$cb\$r" "$G\$r"; $gf[$r] = "NVIDIA's (CUDA $($CudaVer.Substring(1)) bin$(if ($Cuda -eq '12.9.2') { ', the 12.9.2 redistributable archives' }))" }
    $sets += , @($G, $gf)
    if ($Cpu -eq 'clang') { Say "the CUDA tree's own ggml-base.dll is MSVC's, the CPU set's clang's (-Cpu clang): -Step check's RB-I9 checks ggml-cuda.dll's imports against the CPU set's" }
    else {
      $same = (Sha "$Bg\bin\ggml-base.dll") -eq (Sha "$Bc\bin\ggml-base.dll")
      Say "the CUDA tree's own ggml-base.dll is the CPU set's bytes: $(if ($same) { 'yes' } else { 'NO (' + (Sha "$Bg\bin\ggml-base.dll") + ')' })"
    }
  } elseif ($Set -eq 'cuda') { Stop-Build 'no ggml-cuda.dll built (-Step cuda first)' } elseif ($doG) { Say 'no ggml-cuda.dll built: the CUDA set not made' }
  $id = @(Get-Content "$Root\SOURCE.txt") + @("MSVC $env:VCToolsVersion ($((cmd /c 'cl 2>&1' | Select-Object -First 1)))", "CMake $((cmake --version | Select-Object -First 1))", "Ninja $(ninja --version)",
        "CUDA $(if (Test-Path "$Bg\bin\ggml-cuda.dll") { $CudaVer + ', architectures ' + $Archs + $(if ($Cuda -eq '12.9.2') { ' (ggml''s CMake: 120 as 120a); NVIDIA''s redistributable archives ' + (($CudaArchives.Keys | ForEach-Object { "$_ $($CudaArchives[$_][1].Substring(0, 16)).." }) -join ', ') + ', unpacked into ' + $CudaRoot } else { '' }) } else { 'not built' })", "the fixed folder $Root",
        $(if ($Cpu -eq 'clang') { "the CPU set's ggml libraries: $ClangVer (clang.exe SHA-256 $(Sha (Join-Path $Llvm 'bin\clang.exe'))), fourteen variants; mt-block.exe and llama.dll MSVC's (round 411, decision 240)" } else { "the CPU set's ggml libraries: MSVC, nine variants" }))
  if (Test-Path "$Blk\chk\bin-check.txt") { $id += "the data files' checker (round 790): $((Get-Content "$Blk\chk\bin-check.txt" -Raw).Trim())" }
  if (Test-Path "$Logs\sx5.txt") { $id += "blst: $((Get-Content "$Logs\sx5.txt" | Where-Object { $_.StartsWith('SX5 holds') -or $_.StartsWith('SX5 FAILS') } | Select-Object -First 1)) (the commit's blst_check on the objects linked into mt-block.exe; round 790)" }
  foreach ($s in $sets) {
    $d = $s[0]; $fm = $s[1]; $lines = @()
    foreach ($fi in Get-ChildItem $d -File | Where-Object Name -ne 'FILES.txt' | Sort-Object Name) { $lines += '{0} {1} {2} {3}' -f $fi.Name, $fi.Length, (Sha $fi.FullName), $fm[$fi.Name] }
    $lines += ($id | ForEach-Object { "# $_" })
    [System.IO.File]::WriteAllText("$d\FILES.txt", (($lines -join "`n") + "`n"))
    Say "set $d"; $lines | ForEach-Object { Say "  $_" }
  }
}
'check' {
  Enter-Vs
  $A = Join-Path $OutDir "mt-block-$Name"; $G = Join-Path $OutDir "mt-block-$Name-cuda"
  if (-not (Test-Path $A)) { Stop-Build "$A not collected" }
  $cpuSet = @{}; Get-ChildItem $A -File | ForEach-Object { $cpuSet[$_.Name.ToUpper()] = 1 }
  $gSet = @{}; if (Test-Path $G) { Get-ChildItem $G -File | ForEach-Object { $gSet[$_.Name.ToUpper()] = 1 } }
  $out = @(); $bad = 0; $needs = @{}
  foreach ($pair in @(@($A, $cpuSet, 'cpu'), @($G, $gSet, 'cuda'))) {
    if (-not (Test-Path $pair[0])) { continue }
    foreach ($fi in Get-ChildItem $pair[0] -File | Where-Object { $_.Extension -in '.dll', '.exe' } | Sort-Object Name) {
      $deps = @(& dumpbin /nologo /dependents $fi.FullName | ForEach-Object { if ($_ -match '^\s+(\S+\.dll)\s*$') { $matches[1] } })
      $words = @()
      foreach ($dp in $deps) {
        $u = $dp.ToUpper()
        $kind = if ($pair[1].ContainsKey($u)) { 'its set' } elseif ($pair[2] -eq 'cuda' -and $cpuSet.ContainsKey($u)) { 'the CPU set' } elseif ($u -eq 'NVCUDA.DLL') { "the driver's" } elseif ($u -like 'API-MS-WIN-*') { "the system's (API set)" } elseif (Test-Path "$env:SystemRoot\System32\$dp") { "the system's" } else { $bad++; 'MISSING' }
        $words += "$dp ($kind)"; if ($kind -notlike "the system's*") { $needs[$dp] = 1 }
      }
      $out += "$($pair[2]) $($fi.Name): $($words -join ', ')"
    }
  }
  # RB-I9 (round 411; two compilers meet at ggml-base.dll and ggml.dll): every name a release file imports from a DLL of its
  # sets is among that DLL's exports (dumpbin /imports against /exports); an ordinal import is a miss (none is expected)
  $setDll = [ordered]@{}
  foreach ($d in $A, $G) { if (Test-Path $d) { Get-ChildItem $d -File -Filter '*.dll' | ForEach-Object { if (-not $setDll.Contains($_.Name.ToUpper())) { $setDll[$_.Name.ToUpper()] = $_.FullName } } } }
  $exp = @{}
  foreach ($k in $setDll.Keys) { $h = @{}; foreach ($l in (& dumpbin /nologo /exports $setDll[$k])) { if ($l -match '^\s+\d+\s+[0-9A-F]+\s+[0-9A-F]{8}\s+(\S+)') { $h[$matches[1]] = 1 } }; $exp[$k] = $h }
  $miss = @(); $nImp = 0; $per = [ordered]@{}
  foreach ($d in $A, $G) { if (-not (Test-Path $d)) { continue }; foreach ($fi in Get-ChildItem $d -File | Where-Object { $_.Extension -in '.dll', '.exe' } | Sort-Object Name) {
    $cur = $null
    foreach ($l in (& dumpbin /nologo /imports $fi.FullName)) {
      if ($l -match '^    (\S+\.dll)\s*$') { $u = $matches[1].ToUpper(); $cur = if ($exp.ContainsKey($u)) { $u } else { $null }; continue }
      if (-not $cur) { continue }
      if ($l -match '^\s+[0-9A-F]+\s+(\S+)\s*$') { $nImp++; $pk = "$($fi.Name) from $cur"; $per[$pk] = 1 + $(if ($per.Contains($pk)) { $per[$pk] } else { 0 }); if (-not $exp[$cur].ContainsKey($matches[1])) { $miss += "$($fi.Name) -> $cur!$($matches[1])" } }
      elseif ($l -match '^\s+Ordinal\s+\d+') { $nImp++; $miss += "$($fi.Name) -> $cur!$($l.Trim()) (by ordinal)" }
    }
  } }
  $out += "RB-I9: $nImp names imported from the sets' own DLLs ($(($per.Keys | ForEach-Object { "$_ $($per[$_])" }) -join '; ')): " + $(if ($miss.Count) { "$($miss.Count) NOT among their DLL's exports: $(($miss | Select-Object -First 20) -join ', ')" } else { "each among its DLL's exports" })
  # RB-I8: no lab path and no user's folder in any file (findstr: bytes, any file size)
  $leak = @()
  foreach ($d in $A, $G) { if (Test-Path $d) { foreach ($fi in Get-ChildItem $d -File | Where-Object Name -notlike '*.txt') {
    foreach ($w in @('ai-lab', $env:USERNAME, $Short, 'dn-rel', 'Microsoft Visual Studio') | Where-Object { $_ }) { & findstr /m /i /l /c:"$w" $fi.FullName > $null 2>&1; if ($LASTEXITCODE -eq 0) { $leak += "$($fi.Name) holds '$(if ($w -eq $env:USERNAME -or $w -eq $Short) { '<user>' } else { $w })'" } }
  } } }
  $out += 'what the files hold of a path (findstr, case-insensitive): ' + $(if ($leak.Count) { $leak -join '; ' } else { 'none of ai-lab, the user''s name (long and short), dn-rel, Microsoft Visual Studio' })
  $out += 'not the system''s, imported by the sets: ' + (($needs.Keys | Sort-Object) -join ', ')
  # round 790 (RB-I17): the CPU set's own mt-block.exe selftest from its folder (a working folder outside the set; every MT_BLOCK_* and
  # LLAMA_MT_* variable removed from its environment; the card hidden): exit 0, no WRONG, the (HS-O3) line with mt-draw.h, the set unchanged
  $sig = { (Get-ChildItem $A -File | Where-Object Name -ne 'DEPENDS.txt' | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Length) $(Sha $_.FullName)" }) -join '|' }
  $sig0 = & $sig; $wd = "$Tmp\selftest"; New-Item -ItemType Directory -Force -Path $wd | Out-Null
  $kept = @{}; foreach ($v in @(Get-ChildItem Env: | Where-Object { $_.Name -like 'MT_BLOCK_*' -or $_.Name -like 'LLAMA_MT_*' })) { $kept[$v.Name] = $v.Value; Remove-Item "Env:$($v.Name)" }
  $env:CUDA_VISIBLE_DEVICES = '-1'
  Take-Lock "the set's mt-block.exe selftest"
  Push-Location $wd; $st = @(& "$A\mt-block.exe" selftest 2>&1 | ForEach-Object { "$_" }); $stc = $LASTEXITCODE; Pop-Location
  Drop-Lock
  foreach ($k in $kept.Keys) { [Environment]::SetEnvironmentVariable($k, $kept[$k]) }
  [System.IO.File]::WriteAllText("$Logs\selftest-$Name.txt", (($st -join "`n") + "`n"))
  $stw = @($st | Where-Object { $_ -cmatch '\bWRONG\b' }).Count; $sth = @($st | Where-Object { $_.StartsWith('selftest (HS-O3)') }).Count; $needH = Test-Path "$Blk\tools\mt-block\mt-draw.h"
  $sig1 = & $sig
  $needNp = (-not $Pay) -and (Test-Path "$Blk\tools\mt-block\mt-xc.h"); $stNp = @($st | Where-Object { $_.Contains('not in this form (no pay path)') }).Count   # round 993R (NP-I3)
  $stBad = if ($stc -ne 0) { "exit $stc" } elseif ($stw) { "$stw line(s) saying WRONG" } elseif ($needH -and -not $sth) { 'no (HS-O3) line from a source with mt-draw.h' } elseif ($needNp -and -not $stNp) { 'no line saying "not in this form (no pay path)": the set''s mt-block holds the pay path (NP-I3)' } elseif ($sig1 -ne $sig0) { 'the set''s files changed under it' } else { '' }
  $out += "the set's mt-block.exe selftest (RB-I17): " + $(if ($stBad) { "FAILED: $stBad" } else { "exit 0, $($st.Count) lines, none WRONG$(if ($needH) { ', the (HS-O3) line ok' })$(if ($needNp) { ', the form without the pay path' }), the set unchanged" }) + " ($Logs\selftest-$Name.txt)"
  [System.IO.File]::WriteAllText("$A\DEPENDS.txt", (($out -join "`n") + "`n"))
  $out | ForEach-Object { Say $_ }
  if ($bad) { Stop-Build "$bad import(s) found nowhere (RB-I5)" }
  if ($miss.Count) { Stop-Build "$($miss.Count) imported name(s) not among their DLL's exports (RB-I9)" }
  if ($stBad) { Stop-Build "the set's mt-block.exe selftest: $stBad ($Logs\selftest-$Name.txt; RB-I17)" }
  Say 'every import is in its set, the system''s or the driver''s (RB-I5); every name imported from a set''s DLL is among its exports (RB-I9)'
}
'compare' {
  if (-not $Other) { Stop-Build '-Other names the second build' }
  Add-Type -TypeDefinition @'
public static class DnDiff {
  public static long[] Runs(byte[] a, byte[] b, int max) {
    var l = new System.Collections.Generic.List<long>(); long n = System.Math.Min(a.LongLength, b.LongLength); long i = 0;
    while (i < n && l.Count < 2 * max) { if (a[i] != b[i]) { long s = i; while (i < n && a[i] != b[i]) i++; l.Add(s); l.Add(i - s); } else i++; }
    return l.ToArray(); }
  public static long Count(byte[] a, byte[] b) { long c = 0, n = System.Math.Min(a.LongLength, b.LongLength); for (long i = 0; i < n; i++) if (a[i] != b[i]) c++; return c + System.Math.Abs(a.LongLength - b.LongLength); }
}
'@
  $all = $true
  foreach ($sfx in '', '-cuda') {
    $da = Join-Path $OutDir "mt-block-$Name$sfx"; $db = Join-Path $OutDir "mt-block-$Other$sfx"
    if (-not (Test-Path $da) -and -not (Test-Path $db)) { continue }
    if (-not (Test-Path $da) -or -not (Test-Path $db)) { Say "COMPARE ${sfx}: one of the two sets is missing"; $all = $false; continue }
    $na = @(Get-ChildItem $da -File | Where-Object { $_.Name -notlike '*.txt' -and $_.Name -notlike '*.xml' } | ForEach-Object Name | Sort-Object)
    $nb = @(Get-ChildItem $db -File | Where-Object { $_.Name -notlike '*.txt' -and $_.Name -notlike '*.xml' } | ForEach-Object Name | Sort-Object)
    if (($na -join ',') -ne ($nb -join ',')) { Say "COMPARE the file lists differ: $($na -join ',') / $($nb -join ',')"; $all = $false }
    foreach ($fn in $na) {
      if (-not (Test-Path "$db\$fn")) { continue }
      $ha = Sha "$da\$fn"; $hb = Sha "$db\$fn"
      if ($ha -eq $hb) { Say "REPRO $fn SAME $ha"; continue }
      $all = $false
      $ba = [System.IO.File]::ReadAllBytes("$da\$fn"); $bb = [System.IO.File]::ReadAllBytes("$db\$fn")
      $nd = [DnDiff]::Count($ba, $bb); $runs = [DnDiff]::Runs($ba, $bb, 400)
      Say "REPRO $fn DIFFERS $($ha.Substring(0, 16)).. $($hb.Substring(0, 16)).. ($($ba.Length) / $($bb.Length) bytes; $nd bytes differ in $($runs.Count / 2)$(if ($runs.Count -ge 800) { '+' }) runs)"
      if ($ba.Length -eq $bb.Length) {
        $pa = Pe-Sections $ba; $pb = Pe-Sections $bb
        Say ("  the COFF time stamp {0:X8} / {1:X8}; the checksum {2:X8} / {3:X8}" -f $pa.Stamp, $pb.Stamp, $pa.Check, $pb.Check)
        $per = @{}
        for ($k = 0; $k -lt $runs.Count; $k += 2) {
          $o = $runs[$k]; $sec = 'headers'
          foreach ($s in $pa.Sections) { if ($o -ge $s.Off -and $o -lt $s.Off + $s.Size) { $sec = $s.Name } }
          if (-not $per.ContainsKey($sec)) { $per[$sec] = @() }; $per[$sec] += $o
        }
        foreach ($sec in $per.Keys) {
          $o = $per[$sec][0]; $lo = [Math]::Max(0, $o - 24); $len = [Math]::Min(96, $ba.Length - $lo)
          $txa = (-join ($ba[$lo..($lo + $len - 1)] | ForEach-Object { if ($_ -ge 32 -and $_ -lt 127) { [char]$_ } else { '.' } }))
          $txb = (-join ($bb[$lo..($lo + $len - 1)] | ForEach-Object { if ($_ -ge 32 -and $_ -lt 127) { [char]$_ } else { '.' } }))
          Say ("  section {0}: {1} run(s), the first at 0x{2:X}; around it: [{3}] / [{4}]" -f $sec, $per[$sec].Count, $o, $txa, $txb)
        }
      }
      $ba = $null; $bb = $null; [GC]::Collect()
    }
  }
  if ($all) { Say 'ALL SAME'; exit 0 } else { Say 'NOT ALL SAME'; exit 1 }
}
'aside' {
  if (-not (Test-Path $Root)) { Stop-Build "no $Root" }
  New-Item -ItemType Directory -Force -Path $AsideRoot | Out-Null
  $to = Join-Path $AsideRoot $Name; if (Test-Path $to) { Stop-Build "$to exists" }
  Move-Item $Root $to; if (Test-Path $Root) { Stop-Build "$Root still there after the move" }
  Say "moved $Root to $to (never deleted)"
}
}
