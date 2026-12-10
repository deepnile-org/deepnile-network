# UD7 (plan 05.10; docs\update-trust-spec.md 4e, U-R4): one commit built in two folders gives the same bytes.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\release\repro-check.ps1 [-Commit HEAD]
# Two folders under %TEMP% (outside the source tree), each the commit's sources only (git archive: nothing uncommitted, nothing
# ignored); in each, mt-node (tools\mt-link\build-msvc.ps1 -Repro), mt-card (tools\release\build-repro.ps1) and agg-sim
# (tools\obs\build-agg-sim.ps1 -Repro; with -Release, round 986: mt-node's two builds take -Release, the gate of its test switches);
# the SHA-256 of each pair compared, the .exe only (4e's trap: never a PDB); each
# mt-node's --selftest read. Prints "REPRO <program> SAME <sha256>" or "REPRO <program> DIFFERS a.. b..", then
# "ALL SAME" when all three are; exit 0 then, 1 otherwise. The folders are left where they are (their path printed).
# The lab's stand-in for two builders: two folders on one PC, the same Visual Studio: named NOT independent (the second
# builder is the founder's clean Windows machine: decision 110's Q25).
# Round 575 (B.47 (f); update-trust-spec 4e "ggml-cuda.dll reproducible"): -Block makes two release builds of mt-block and the
# fork's CMake libraries (the CPU set and the CUDA set) one after the other in the fixed folder C:\dn-rel by build-block.ps1
# (source, toolkit, cpu-cuda, block, collect, check; build A then moved aside), then build-block.ps1's compare: "REPRO <file> SAME"
# or "DIFFERS" for every file of both sets, "ALL SAME" and exit 0 when all are. C:\dn-rel must not exist (move a used one aside
# first: build-block.ps1 -Step aside). Every heavy piece under -Lock (the lab's lock through lib\cpulock.py), each hold under
# about 30 minutes (-Piece). The log of every step in -Log (a folder).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\release\repro-check.ps1 -Block -Name r575 -Commit X -Version 'mt-block v2.NNN'
#       [-Cuda 12.9.2] [-Lock <the lab's lock> -Who <who>] [-Piece 75] [-Jobs 6] -Log <folder>
# Round 795 (E.14 (j), tests owed 280; update-trust-spec 4e "The release's real build in one call", RB-I18 to RB-I20): -Block names the
# commit once by its full name for both builds; reads its mt-block version and the release's three data files (tools\release\beacon.json,
# tools\integrity\decoy-seed.txt, tools\release\exam-share.txt) before any step, and with -Release stops on one it lacks; gives
# -ReleaseKeys <release-keys.txt> (the ceremony's, CK-4) to both builds' block step; with -Plan writes every build-block.ps1 call and the
# compare as PLAN lines and runs nothing (no lock, no folder); after the compare writes the CPU set's FILES.txt line of each data file
# (DATA <file> <bytes> <sha256>, or none: with -Release, exit 1).
#   ... -Block -Release [-ReleaseKeys <release-keys.txt>] [-Plan] -Name rNNN -Commit X -Version 'mt-block v2.NNN' -Cuda 12.9.2 ...
# Round 796 (release-profile-spec D26, E.14 (h); RB-I18, RB-I20): the llama patch both builds' source step applies (-Patch; default
# tools\release\llama\llama-8bed7cf-r394.patch, build-block.ps1's default: the two move together) checked before any step: present with
# an equal .sha256, "the commit's own" when its git blob is the commit's tools/release/llama/<its name>, and its D26 line (llama.dll's
# <model>.mt read: open, closed by the LLAMA_MT_SETTINGS_FILE lab switch, or no read); with -Release, a patch not the commit's own or
# with D26 open stops the call. Its full path is given to the source step of both builds.
# Round 854 (update-trust-spec 4e "The outside check", rounds 853-854; RB-I21, RB-I22; program-spec 85.5, G.36 (c)): with -Release,
# before any step (-Plan too), the commit's own tools\release\check_profile.py --rev <the full name> --outside on the commit's own
# profile.json and release-profile-spec.md (their blobs in %TEMP%\dn-outside-*, removed in every case), the commit's tools/release as
# the set: anything but a pass stops the call ("OUTSIDE " before each of its lines). After the compare, with -Release: FILES.txt names
# the commit, each data file is its FILES.txt line, the checker with --set the CPU set's folder, the CUDA set holds none of the CPU
# set's names: else NOT A RELEASE SET with every reason; all: RELEASE SET. -Python names the interpreter (default python).
# Round 993R (release-profile-spec 4.7 "The release's form", decision 297; NP-I4): -Pay (OFF) is given to build-block.ps1's steps;
# without it, with -Release, each mt-node's selftest must say "credits path PAY not in this build" (else NOT A RELEASE, exit 1); a set
# whose FILES.txt says "the form WITH the pay path" is NOT A RELEASE SET without -Pay; with -Release a set must name the form without
# it (a set built before round 993R names no form: under -CheckSet alone that is said, not refused).
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\release\repro-check.ps1 -CheckSet <the CPU set's folder> -Commit X [-Python P]
#       the end check alone, on a set already built (the signing's last step): SET OK, exit 0, or NOT A RELEASE SET, exit 1
param([string]$Commit = 'HEAD', [switch]$Block, [string]$Name = '', [string]$Version = '', [ValidateSet('12.4', '12.9.2')][string]$Cuda = '12.9.2',
      [string]$Lock = '', [string]$Who = 'repro-check', [int]$Piece = 75, [int]$Jobs = 6, [string]$Log = '',
      [switch]$Release, [string]$ReleaseKeys = '', [switch]$Plan, [string]$Patch = '',   # round 795; -Patch round 796
      [string]$CheckSet = '', [string]$Python = 'python',   # round 854
      [switch]$Pay)   # round 993R (decision 297): off: the release's programs without the pay path
$ErrorActionPreference = 'Stop'
$short = ''; try { $short = (New-Object -ComObject Scripting.FileSystemObject).GetFolder($env:USERPROFILE).ShortName } catch {}
function Mask([string]$t) {   # the user's folder never shown (build-block.ps1's Say)
  $u = $env:USERPROFILE; if ($u) { $t = $t.Replace($u, 'C:\Users\<user>') }
  foreach ($w in $env:USERNAME, $short) { if ($w) { $t = $t -replace [regex]::Escape($w), '<user>' } }
  return $t
}
# round 854 (update-trust-spec 4e "The outside check"; RB-I21): the commit's own check_profile.py --outside, and the set's own checks
function Write-Blob([string]$at, [string]$spec, [string]$file) {   # a commit's blob byte for byte into a file (no PowerShell pipe); $true when git gave it
  $si = New-Object System.Diagnostics.ProcessStartInfo
  $si.FileName = 'git'; $si.Arguments = "-C `"$at`" -c gc.auto=0 cat-file blob $spec"
  $si.UseShellExecute = $false; $si.RedirectStandardOutput = $true; $si.RedirectStandardError = $true; $si.CreateNoWindow = $true
  $pr = [System.Diagnostics.Process]::Start($si); $er = $pr.StandardError.ReadToEndAsync()
  $fs = [System.IO.File]::Create($file); try { $pr.StandardOutput.BaseStream.CopyTo($fs) } finally { $fs.Close() }
  $pr.WaitForExit(); $null = $er.Result
  return ($pr.ExitCode -eq 0)
}
function Outside-Check([string]$at, [string]$sha, [string]$set) {   # its lines said ("OUTSIDE ..."); $script:ow '' when it passed, else why
  $ErrorActionPreference = 'Continue'; $script:ow = ''
  $cp = Join-Path $PSScriptRoot 'check_profile.py'
  if (-not (Test-Path -LiteralPath $cp -PathType Leaf)) { Mask "OUTSIDE no $cp"; $script:ow = Mask "no $cp"; return }
  $cb = "$(& git -C $at -c gc.auto=0 rev-parse --verify --quiet "${sha}:tools/release/check_profile.py" 2>$null)".Trim()
  $fb = "$(& git -C $at -c gc.auto=0 hash-object --no-filters -- $cp 2>$null)".Trim()
  $own = ($cb -match '^[0-9a-f]{40}$') -and ($cb -eq $fb)   # its bytes the commit's (RB-I18's one commit): the verdict is the commit's own checker's
  "OUTSIDE check_profile.py $((Get-FileHash -Algorithm SHA256 -LiteralPath $cp).Hash.ToLower()): the commit's own: $(if ($own) { 'yes' } else { 'no' })"
  if (-not $own) { $script:ow = "the work tree's tools\release\check_profile.py is not the commit's$(if ($cb -notmatch '^[0-9a-f]{40}$') { ' (the commit holds none)' })"; return }
  if (-not (Get-Command $Python -CommandType Application -ErrorAction SilentlyContinue)) { Mask "OUTSIDE no Python: $Python"; $script:ow = Mask "no Python to run it (-Python $Python)"; return }
  $tag = Join-Path $env:TEMP ('dn-outside-{0}-{1}' -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 8)); $tp = "$tag.json"; $ts = "$tag.md"
  $o = @(); $c = -1
  try {   # the commit's own profile and spec (the checker reads both from files, never at --rev: release-profile-spec 8)
    if (-not (Write-Blob $at "${sha}:tools/release/profile.json" $tp)) { $script:ow = 'the commit holds no tools/release/profile.json'; return }
    if (-not (Write-Blob $at "${sha}:docs/release-profile-spec.md" $ts)) { $script:ow = 'the commit holds no docs/release-profile-spec.md'; return }
    $al = @($cp, '--rev', $sha, '--profile', $tp, '--spec', $ts, '--outside'); if ($set) { $al += @('--set', $set) }
    $o = @(& $Python @al 2>&1 | ForEach-Object { "$_" }); $c = $LASTEXITCODE
  } finally { Remove-Item -LiteralPath $tp, $ts -Force -ErrorAction SilentlyContinue }   # this call's own two files, in every case (RB-I22)
  foreach ($l in $o) { Mask "OUTSIDE $l" }
  $mi = @($o | Where-Object { $_.StartsWith('MISS ') }); $fa = @($o | Where-Object { $_.StartsWith('FAIL: ') })
  $pa = @($o | Where-Object { $_.StartsWith('PASS: ') -and $_.Contains(', for devices outside the lab (the set: ') })
  if ($c -eq 0 -and $pa.Count -eq 1 -and -not $fa.Count -and -not $mi.Count) { return }
  if ($c -eq 1 -and $mi.Count -and $fa.Count -eq 1) { $script:ow = "$($mi.Count) miss(es) of $((@($mi | ForEach-Object { $_.Split(' ')[1] }) | Select-Object -Unique) -join ', ')"; return }
  $in = @($o | Where-Object { $_.StartsWith('INPUT: ') })
  if ($c -eq 2 -and $in.Count) { $script:ow = Mask "an input it could not read ($($in[0].Substring(7)))"; return }
  $script:ow = "it ended with exit $c and no verdict line"
}
function Set-Check([string]$at, [string]$sha, [string]$A, [bool]$judge) {   # the DATA lines; judged (-Release, -CheckSet): the set's own checks, every reason in $script:nr
  $ErrorActionPreference = 'Continue'; $script:nr = @()
  $fl = Join-Path $A 'FILES.txt'; $fls = if (Test-Path -LiteralPath $fl -PathType Leaf) { @(Get-Content -LiteralPath $fl) } else { @() }
  foreach ($n in 'beacon.json', 'decoy-seed.txt', 'exam-share.txt') {
    $l = @($fls | Where-Object { $_.StartsWith("$n ") } | Select-Object -First 1)
    if (-not $l.Count) { "DATA $n none"; $script:nr += "$n is not in the CPU set's FILES.txt (RB-I20)"; continue }
    $q = $l[0].Split(' '); "DATA $n $($q[1]) $($q[2])"
    if (-not $judge) { continue }
    $p = Join-Path $A $n
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $script:nr += "$n is on FILES.txt and not in the folder"; continue }
    $fz = (Get-Item -LiteralPath $p).Length; $fh = (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower()
    if ("$fz" -ne $q[1] -or $fh -ne $q[2]) { $script:nr += "$n in the folder is $fz bytes $($fh.Substring(0, 16)).., not its FILES.txt line" }
  }
  if (-not $judge) { return }
  # round 993R (NP-I4): the set's mt-block form, as build-block.ps1's source step wrote it into FILES.txt
  $fm = @($fls | Where-Object { $_ -match "^# mt-block's form \(round 993R, NP-I1\): " } | Select-Object -First 1)
  $fw = if (-not $fm.Count) { 'none named (a set built before round 993R)' } elseif ($fm[0].Contains('the form WITH the pay path')) { 'WITH the pay path' } else { 'without the pay path' }
  "SET mt-block's form: $fw"
  if (-not $Pay -and $fw -eq 'WITH the pay path') { $script:nr += "the set's mt-block holds the pay path and -Pay was not given (decision 297; NP-I4)" }
  if (-not $Pay -and $Release -and $fw -ne 'without the pay path') { $script:nr += "with -Release the set must name the form without the pay path (it names: $fw; NP-I4)" }
  $cm = @($fls | ForEach-Object { [regex]::Match($_, '^# mt-block: commit ([0-9a-f]{40})\b') } | Where-Object { $_.Success } | Select-Object -First 1)
  $cs = if ($cm.Count) { $cm[0].Groups[1].Value } else { '' }
  "SET FILES.txt names the commit: $(if ($cs -eq $sha) { 'yes' } elseif ($cs) { "no ($cs)" } else { 'no (no mt-block commit line)' })"
  if ($cs -ne $sha) { $script:nr += $(if ($cs) { "the set's FILES.txt names the commit $cs, not $sha" } else { "the set's FILES.txt names no commit" }) }
  Outside-Check $at $sha $A
  if ($script:ow) { $script:nr += "check_profile.py --outside --set: $($script:ow)" }
  $G = "$A-cuda"   # build-block.ps1's collect: mt-block-<Name> and mt-block-<Name>-cuda; {bin} on an NVIDIA device holds both (release-profile-spec 4.7)
  if (Test-Path -LiteralPath $G -PathType Container) {
    $an = @{}; Get-ChildItem -LiteralPath $A -File | Where-Object Name -ne 'FILES.txt' | ForEach-Object { $an[$_.Name.ToUpper()] = 1 }
    $gf = @(Get-ChildItem -LiteralPath $G -File | Where-Object Name -ne 'FILES.txt')
    $both = @($gf | Where-Object { $an.ContainsKey($_.Name.ToUpper()) } | ForEach-Object { $_.Name })
    if ($both.Count) { Mask "OUTSIDE the CUDA set ${G}: $($gf.Count) files, $($both.Count) of the CPU set's names: $($both -join ', ')"; $script:nr += "the CUDA set holds $($both -join ', '), the CPU set's name(s): one would replace the other in {bin} on an NVIDIA device" }
    else { Mask "OUTSIDE the CUDA set ${G}: $($gf.Count) files, none of the CPU set's names ({bin} on an NVIDIA device holds the CPU set's files as checked)" }
  } else { Mask "OUTSIDE the CUDA set: none beside $A" }
}
if ($CheckSet) {   # round 854: the end check alone, on a set already built (the signing's last step, E.14 (i); program-spec 85.5)
  $ErrorActionPreference = 'Continue'
  if ($Block) { 'STOP: -CheckSet is a call of its own (not with -Block)'; exit 1 }
  $lab = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
  $sha = "$(& git -C $lab -c gc.auto=0 rev-parse --verify --quiet "$Commit^{commit}" 2>$null)".Trim()
  if ($sha -notmatch '^[0-9a-f]{40}$') { "STOP: $Commit is not a commit"; exit 1 }
  "COMMIT $sha ($Commit)"
  $cs0 = if (Test-Path -LiteralPath $CheckSet -PathType Container) { (Resolve-Path -LiteralPath $CheckSet).Path } else { '' }
  if (-not $cs0) { Mask "NOT A RELEASE SET: no folder $CheckSet"; exit 1 }
  Mask "SET $cs0"
  Set-Check $lab $sha $cs0 $true
  if ($script:nr.Count) { Mask "NOT A RELEASE SET: $($script:nr -join '; ')"; exit 1 }
  Mask "SET OK: $cs0 (commit $sha): C1-C13 for devices outside the lab, FILES.txt the commit's, the data files as their lines, the CUDA set apart"
  exit 0
}
if ($Block) {
  $ErrorActionPreference = 'Continue'   # (round 575's mend: -Block judges each step by its exit code; a child's error-stream line is not a failure)
  if (-not $Name -or -not $Version -or (-not $Log -and -not $Plan)) { 'STOP: -Block needs -Name, -Version and -Log (with -Plan, -Name and -Version)'; exit 1 }
  # round 795 (RB-I18, RB-I20): the commit named once by its full name for both builds; its version and the release's data files read
  # from it before any step (build-block.ps1's source step reads the same, later)
  $lab = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
  $sha = "$(& git -C $lab -c gc.auto=0 rev-parse --verify --quiet "$Commit^{commit}" 2>$null)".Trim()
  if ($sha -notmatch '^[0-9a-f]{40}$') { "STOP: $Commit is not a commit"; exit 1 }
  $vl = @(& git -C $lab -c gc.auto=0 -c core.autocrlf=false show "${sha}:tools/mt-block/mt-block.cpp" 2>$null | Select-String -Pattern 'MT_BLOCK_VERSION = "([^"]+)"' | Select-Object -First 1)
  $vv = if ($vl.Count) { $vl[0].Matches[0].Groups[1].Value } else { '' }
  if (-not ($vv -eq $Version -or $vv.StartsWith("$Version "))) { "STOP: the commit's mt-block is '$vv', not $Version"; exit 1 }
  "COMMIT $sha ($Commit): '$vv'"
  $miss = @()
  foreach ($df in 'tools/release/beacon.json', 'tools/integrity/decoy-seed.txt', 'tools/release/exam-share.txt') {
    $held = [bool](& git -C $lab -c gc.auto=0 ls-tree --name-only $sha $df)
    "COMMIT holds ${df}: $(if ($held) { 'yes' } else { 'no' })"; if (-not $held) { $miss += $df }
  }
  if ($Release -and $miss.Count) { "STOP: -Release, and the commit lacks $($miss -join ', ') (RB-I20: the release's data files in {bin})"; exit 1 }
  $rk = ''
  if ($ReleaseKeys) {   # CK-4's file, checked as build-block.ps1's block step checks it, before any step; the same file to both builds (RB-I18)
    if (-not (Test-Path -LiteralPath $ReleaseKeys -PathType Leaf)) { Mask "STOP: no file $ReleaseKeys"; exit 1 }
    $rk = (Resolve-Path -LiteralPath $ReleaseKeys).Path
    $kl = @(Get-Content -LiteralPath $rk | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($kl.Count -lt 1 -or $kl.Count -gt 16) { Mask "STOP: $rk holds $($kl.Count) keys (1 to 16)"; exit 1 }
    foreach ($x in $kl) { if ($x -cnotmatch '^[0-9a-f]{64}$') { Mask "STOP: $rk holds a line that is not 64 lower-case hex"; exit 1 } }
    Mask "RELEASE KEYS: $($kl.Count) from $rk (SHA-256 $((Get-FileHash -Algorithm SHA256 -LiteralPath $rk).Hash.ToLower())), given to both builds' block step"
  } elseif ($Release) { "RELEASE KEYS: none given (a trial of the release line: its mt-block takes a statement only from the switch; the day's build gives -ReleaseKeys)" }
  # round 796 (RB-I18, RB-I20; release-profile-spec D26): the llama patch both builds' source step applies, checked before any step
  $pf = if ($Patch) { $Patch } else { Join-Path $PSScriptRoot 'llama\llama-8bed7cf-r394.patch' }   # build-block.ps1's default (the two move together)
  if (-not (Test-Path -LiteralPath $pf -PathType Leaf)) { Mask "STOP: no llama patch $pf"; exit 1 }
  $pf = (Resolve-Path -LiteralPath $pf).Path; $pn = Split-Path $pf -Leaf
  $ph = (Get-FileHash -Algorithm SHA256 -LiteralPath $pf).Hash.ToLower()
  $pw = if (Test-Path -LiteralPath "$pf.sha256") { ((Get-Content -LiteralPath "$pf.sha256" -Raw).Trim() -split '\s+')[0].ToLower() } else { '' }
  if ($pw -ne $ph) { Mask "STOP: $pf.sha256 $(if ($pw) { "says $pw, the file is $ph" } else { 'missing' }) (build-block.ps1's source step would stop)"; exit 1 }
  $cb = "$(& git -C $lab -c gc.auto=0 rev-parse --verify --quiet "${sha}:tools/release/llama/$pn" 2>$null)".Trim()
  $fb = "$(& git -C $lab -c gc.auto=0 hash-object --no-filters -- $pf 2>$null)".Trim()
  $own = ($cb -match '^[0-9a-f]{40}$') -and ($cb -eq $fb)
  $pt = [System.IO.File]::ReadAllText($pf)
  $d26 = if ($pt -notmatch 'path_model \+ "\.mt"') { 'no read' } elseif ($pt -match 'getenv\("LLAMA_MT_SETTINGS_FILE"\)') { 'closed (a lab switch''s)' } else { 'open' }
  "PATCH $pn ${ph}: the commit's own: $(if ($own) { 'yes' } else { 'no' })"
  "PATCH D26 (llama.dll's <model>.mt read, release-profile-spec D26): $d26"
  if ($Release -and -not $own) { "STOP: -Release, and the llama patch $pn is not the commit's tools/release/llama/$pn (RB-I20)"; exit 1 }
  if ($Release -and $d26 -eq 'open') { "STOP: -Release, and the llama patch reads <model>.mt with no lab switch (release-profile-spec D26; E.14 (h): r502-llama-unapplied.py, then a new patch by build-block.ps1 -Step patch) (RB-I20)"; exit 1 }
  if ($Release) {   # round 854 (RB-I21, RB-I22): the commit's own checker on its own profile, spec, sources and tools/release, before any step (-Plan too)
    Outside-Check $lab $sha ''
    if ($script:ow) { "STOP: -Release, and check_profile.py --outside on the commit: $($script:ow) (RB-I21)"; exit 1 }
  }
  if (Test-Path 'C:\dn-rel') {
    if ($Plan) { 'PLAN: C:\dn-rel exists: the build would stop here (move it aside first: build-block.ps1 -Step aside -Name <its name>)' }
    else { 'STOP: C:\dn-rel exists (move it aside first: build-block.ps1 -Step aside -Name <its name>)'; exit 1 }
  }
  if (-not $Plan) { New-Item -ItemType Directory -Force $Log | Out-Null }
  $bb = Join-Path $PSScriptRoot 'build-block.ps1'
  $common = @('-Cuda', $Cuda, '-Commit', $sha, '-Version', $Version); if ($Pay) { $common += '-Pay' }   # round 993R
  $heavy = @('-Piece', "$Piece", '-Jobs', "$Jobs"); if ($Lock) { $heavy += @('-Lock', $Lock, '-Who', $Who) }
  foreach ($side in @($Name, "${Name}b")) {
    $blk = @('block'); if ($Lock) { $blk += @('-Lock', $Lock, '-Who', $Who) }; if ($rk) { $blk += @('-ReleaseKeys', $rk) }   # round 795 (RB-I18)
    $steps = @(@('source', '-Patch', $pf), @('toolkit'), (@('cpu-cuda') + $heavy), $blk, @('collect'), @('check'))   # (parentheses: PowerShell's comma binds before +)
    if ($Cuda -ne '12.9.2') { $steps = @($steps | Where-Object { $_[0] -ne 'toolkit' }) }
    if ($side -eq $Name) { $steps += , @('aside') }
    foreach ($st in $steps) {
      $argl = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $bb, '-Step', $st[0], '-Name', $side) + $common + @($st | Select-Object -Skip 1)
      if ($Plan) { Mask ("PLAN {0} {1}: powershell {2}" -f $side, $st[0], (($argl | ForEach-Object { if ("$_" -match "[\s']") { "'" + ("$_" -replace "'", "''") + "'" } else { "$_" } }) -join ' ')); continue }   # round 795 (RB-I19)
      $f = Join-Path $Log ("{0}-{1}.log" -f $side, $st[0])
      & powershell @argl *>&1 | Tee-Object -FilePath $f | Out-Null
      $rc = $LASTEXITCODE
      ("{0:HH:mm:ss} STEP {1} {2}: exit {3} ({4})" -f (Get-Date), $side, $st[0], $rc, (Get-Content $f -Tail 1))
      if ($rc -ne 0) { "STOP: $side's $($st[0]) failed (exit $rc; $f)"; exit 1 }
    }
  }
  if ($Plan) { Mask "PLAN compare: powershell -NoProfile -ExecutionPolicy Bypass -File $bb -Step compare -Name $Name -Other ${Name}b"; 'PLAN: nothing built, nothing written'; exit 0 }
  $f = Join-Path $Log 'compare.log'
  & powershell -NoProfile -ExecutionPolicy Bypass -File $bb -Step compare -Name $Name -Other "${Name}b" *>&1 | Tee-Object -FilePath $f | Out-Null
  $rc = $LASTEXITCODE
  Get-Content $f | Where-Object { $_ -match '^(REPRO|ALL SAME|NOT ALL SAME|COMPARE)' }
  # round 795 (tests owed 280, RB-I20): the release's data files as the CPU set's FILES.txt names them; round 854 (RB-I21): with -Release
  # the set's own checks and check_profile.py --outside --set on the CPU set's folder (Set-Check, -CheckSet's too)
  $cpuSet = Join-Path $PSScriptRoot "out\mt-block-$Name"
  Set-Check $lab $sha $cpuSet ([bool]$Release)
  if ($Release -and $script:nr.Count) { Mask "NOT A RELEASE SET: $($script:nr -join '; ')"; exit 1 }
  if ($Release -and $rc -eq 0) { Mask "RELEASE SET: $cpuSet (commit $sha)" }
  exit $(if ($rc -eq 0) { 0 } else { 1 })
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$root = Join-Path $env:TEMP ('dn-repro-' + (Get-Date -Format 'yyyyMMdd-HHmmss')); New-Item -ItemType Directory -Force $root | Out-Null
$paths = @('tools/mt-link/mt-node.cpp', 'tools/mt-link/mtl3.h', 'tools/mt-link/lz4.c', 'tools/mt-link/lz4.h', 'tools/mt-link/mt-advice.h', 'tools/mt-link/mt-pake.h', 'tools/mt-link/build-msvc.ps1', 'tools/mt-link/utf8.manifest',
           'tools/mt-link/zstd/lib', 'tools/crypto', 'tools/mt-block/mt-minver.h', 'tools/mt-block/mt-id.h', 'tools/mt-dir', 'tools/obs/mt-agg.h', 'tools/obs/agg-sim.cpp',
           'tools/obs/build-agg-sim.ps1', 'tools/release/build-repro.ps1')
$tar = Join-Path $root 'src.tar'
& git -C $repo archive --format=tar -o $tar $Commit -- @paths
if ($LASTEXITCODE -ne 0) { "STOP: git archive of $Commit failed (are these files committed?)"; exit 1 }
$sum = @{}; $formBad = @()   # round 993R (NP-I4)
foreach ($side in 'a', 'b') {
  $d = Join-Path $root $side; New-Item -ItemType Directory -Force $d | Out-Null
  & "$env:SystemRoot\System32\tar.exe" -xf $tar -C $d; if ($LASTEXITCODE -ne 0) { "STOP: tar failed in $d"; exit 1 }
  $nodeRel = @(); if ($Release) { $nodeRel = @('-Release') }   # round 986 (decision 295; link-spec 14a): the release's mt-node gates its test switches
  & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $d 'tools\mt-link\build-msvc.ps1') -Name repro -Repro @nodeRel | Select-Object -Last 3
  & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $d 'tools\release\build-repro.ps1') -What mt-card -Name repro | Select-Object -Last 1
  & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $d 'tools\obs\build-agg-sim.ps1') -Name agg-sim-repro -Repro | Select-Object -Last 1   # (its -Name is the whole file name; round 314)
  $exes = @{ 'mt-node' = (Join-Path $d 'tools\mt-link\out\mt-node-repro.exe'); 'mt-card' = (Join-Path $d 'tools\release\out\mt-card-repro.exe'); 'agg-sim' = (Join-Path $d 'tools\obs\out\agg-sim-repro.exe') }
  foreach ($k in $exes.Keys) { $sum["$side|$k"] = if (Test-Path $exes[$k]) { (Get-FileHash $exes[$k] -Algorithm SHA256).Hash.ToLower() } else { 'missing' } }
  $st = & $exes['mt-node'] --selftest 2>&1; "selftest ($side): exit $LASTEXITCODE, $(($st | Select-Object -First 1))"
  $np = @($st | Where-Object { "$_".Contains('credits path PAY not in this build') }).Count   # round 993R (NP-I4): the form without the pay path
  "mt-node's form ($side): $(if ($np) { 'without the pay path' } else { 'the pay path compiled in, or its line not said' })"
  if ($Release -and -not $Pay -and -not $np) { $formBad += $side }
}
$same = $true
foreach ($k in 'mt-node', 'mt-card', 'agg-sim') {
  $x = $sum["a|$k"]; $y = $sum["b|$k"]
  if ($x -ne 'missing' -and $x -eq $y) { "REPRO $k SAME $x" } else { $same = $false; "REPRO $k DIFFERS $($x.Substring(0, [Math]::Min(16, $x.Length))).. $($y.Substring(0, [Math]::Min(16, $y.Length))).." }
}
"the two folders: $root"
if ($formBad.Count) { "NOT A RELEASE: mt-node's selftest in $($formBad -join ', ') does not say its credits path is not in the build (decision 297; NP-I4)"; exit 1 }
if ($same) { 'ALL SAME'; exit 0 } else { exit 1 }
