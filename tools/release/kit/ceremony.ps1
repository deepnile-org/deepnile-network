# DeepNile's key ceremony (docs\update-trust-spec.md 3c2), run by the founder on the offline computer from the kit
# stick (make-kit.ps1 made it). Each step waits for Enter. The passphrases are typed by him and written nowhere; each
# private key goes onto its own stick; only public halves and root.json are written into the kit's public\ folder.
# DN_KIT_TEST_STICKS (folders standing for the four sticks, ';' between them) and DN_KIT_TEST_ROUTE are for
# tools\release\test_kit.py only (CE1-CE3); DN_KIT_TEST_DRIVE_CASES too (CE7, read only with DN_KIT_TEST_STICKS).
# Round 571 (update-trust-spec 3c3): CK-1 where a key may go, CK-2 no passphrase from the environment, CK-3 FINGERPRINTS.txt.
$ErrorActionPreference = 'Stop'
$K = $PSScriptRoot
$py = Join-Path $K 'python\python.exe'
$rel = Join-Path $K 'tools\release\dn_release.py'
$pub = Join-Path $K 'public'
$test = $env:DN_KIT_TEST_STICKS
$names = @('root1', 'root2', 'root3', 'targets')
$sysDrive = "$env:SystemDrive".TrimEnd('\')
# round 571 (CK-1): where a private key may go, a pure rule of the drive's letter and type, this computer's system drive and
# the kit's drive: '' when the drive may take a key, else the reason
function Stick-Why([string]$letter, [int]$type, [string]$sys, [string]$kit) {
    if ($letter -notmatch '^[A-Za-z]$') { return "'$letter' is not a drive letter" }
    $d = "$($letter.ToUpper()):"
    if ($d -eq $sys.TrimEnd('\').ToUpper()) { return "$d is this computer's system drive: a key goes onto a stick of its own, never onto the computer" }
    if ($d -eq $kit.TrimEnd('\').ToUpper()) { return 'that is the kit stick: each key goes onto a stick of its own' }
    if ($type -ne 2 -and $type -ne 3) { return "$d is not a stick or a disk (its drive type is $type`: a network, CD, RAM or unknown drive)" }
    return ''
}

function Step($t) { Write-Host ''; Write-Host "== $t" -ForegroundColor Cyan }
function Wait-Enter($t) { if ($test) { return }; Read-Host "   $t, then press Enter" | Out-Null }
function Stop-Kit($t) {
    Write-Host ''; Write-Host "STOPPED: $t" -ForegroundColor Red
    if (-not $test) { Read-Host 'Press Enter to close' | Out-Null }
    exit 1
}
function Invoke-Rel {
    & $py -I -B $rel @args
    if ($LASTEXITCODE -ne 0) { Stop-Kit "dn_release.py $($args[0]) failed (above)" }
}
function Get-Stick($n, $i, [switch]$New) {
    if ($test) {
        $s = [IO.Path]::GetFullPath(($test -split ';')[$i - 1]).TrimEnd('\')
        if (($s + '\').ToLower().StartsWith($K.TrimEnd('\').ToLower() + '\')) { Stop-Kit "the folder standing for stick $i is inside the kit: each key goes onto a stick of its own (CK-1)" }
        return (Join-Path $s 'deepnile-keys')
    }
    $letter = (Read-Host "   Stick $i's drive letter (for example E)").Trim().TrimEnd(':').TrimEnd('\')
    if ($letter -match '^[A-Za-z]$' -and -not (Test-Path "${letter}:\")) { Stop-Kit "no drive ${letter}:" }
    $type = 0
    if ($letter -match '^[A-Za-z]$') { try { $type = [int](Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($letter.ToUpper()):'" -ErrorAction Stop).DriveType } catch { $type = 0 } }
    $why = Stick-Why $letter $type $sysDrive (Split-Path -Qualifier $K)
    if ($why) { Stop-Kit $why }
    $d = Join-Path "${letter}:\" 'deepnile-keys'
    if (-not (Test-Path "${letter}:\")) { Stop-Kit "no drive ${letter}:" }
    if ($New -and (Test-Path $d) -and (Get-ChildItem $d -Filter '*.key' | Measure-Object).Count -gt 0) { Stop-Kit "${letter}: holds a key already: each key gets a stick of its own" }
    if (-not $New -and -not (Test-Path (Join-Path $d "$n.key"))) { Stop-Kit "${letter}: has no $n.key: put in the stick labelled $n" }
    return $d
}

if ($test -and $env:DN_KIT_TEST_DRIVE_CASES) {   # a test switch (test_kit.py CE7 only): CK-1's rule on made-up drives, then out
    foreach ($c in $env:DN_KIT_TEST_DRIVE_CASES -split ';') { $p = $c -split ','; $w = Stick-Why $p[0] ([int]$p[1]) $p[2] $p[3]; Write-Host ("DRIVE {0} {1}" -f $c, $(if ($w) { "REFUSED $w" } else { 'ok' })) }
    exit 0
}

Write-Host 'DeepNile: the key ceremony (update-trust-spec 3c2). Nothing here goes on a network.'

Step '1. The checks'
if ($null -ne $env:DN_RELEASE_PASS -and -not $test) { Stop-Kit 'DN_RELEASE_PASS is set in this computer''s environment: a passphrase comes only from the keyboard (CK-2). Remove the variable and start again.' }
$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) + @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
if ($env:DN_KIT_TEST_ROUTE) { $routes = @('a route standing for a connected network (CE2)') }
elseif ($test) { $routes = @() }   # the tests run on a connected computer; the real ceremony never sets DN_KIT_TEST_STICKS
if ($routes.Count -gt 0) { Stop-Kit 'this computer has a route out (a network is connected). Unplug the cable, turn Wi-Fi off, and start again.' }
Write-Host '   No route out: this computer is offline.'
$listed = @{}
foreach ($l in Get-Content (Join-Path $K 'SHA256SUMS.txt')) {
    if (-not $l) { continue }
    $h, $f = $l -split '  ', 2
    $listed[$f.ToLower()] = $true
    $p = Join-Path $K $f
    if (-not (Test-Path -LiteralPath $p) -or (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() -ne $h) { Stop-Kit "the kit's file $f is missing or changed since the kit was made" }
}
foreach ($f in Get-ChildItem $K -Recurse -File) {
    $r = $f.FullName.Substring($K.Length + 1)
    if ($r -like 'public\*' -or $r -like '*__pycache__*' -or $r -eq 'SHA256SUMS.txt') { continue }
    if (-not $listed.ContainsKey($r.ToLower())) { Stop-Kit "the kit holds a file it was not made with: $r" }
}
$top = (Get-FileHash -Algorithm SHA256 (Join-Path $K 'SHA256SUMS.txt')).Hash.ToLower()
Write-Host "   Every file of the kit matches its list. The list's own hash: $top"
Write-Host '   It must be the one written on the paper when the kit was made.'
foreach ($n in 'snapshot', 'timestamp') {
    if (-not (Test-Path (Join-Path $pub "$n.pub.json"))) { Stop-Kit "public\$n.pub.json is missing: the online signer's public half comes on this stick before the day" }
}
foreach ($f in ($names | ForEach-Object { "$_.pub.json" }) + @('root-v1.json')) {
    if (Test-Path (Join-Path $pub $f)) { Stop-Kit "public\$f is there already: this kit was used. Make a new kit." }
}
Wait-Enter 'Compare the hash with the paper'

$i = 0
foreach ($n in $names) {
    $i++
    Step "2.$i The key $n, onto stick $i"
    Wait-Enter "Put in stick $i (an empty one) beside the kit"
    $d = Get-Stick $n $i -New
    Write-Host "   Type a new passphrase for $n, twice. Write it on paper only, never on a computer."
    Invoke-Rel keygen --out $d --name $n
    Copy-Item (Join-Path $d "$n.pub.json") $pub
    Wait-Enter "Take stick $i out and label it '$n'"
}

Step '3. root.json v1: three root keys (two sign), the targets key, the online snapshot and timestamp keys (consistent snapshots, 3c2)'
$root = Join-Path $pub 'root-v1.json'
$rp = ($names[0..2] | ForEach-Object { Join-Path $pub "$_.pub.json" }) -join ','
Invoke-Rel root-new --root $rp --targets (Join-Path $pub 'targets.pub.json') --snapshot (Join-Path $pub 'snapshot.pub.json') --timestamp (Join-Path $pub 'timestamp.pub.json') --out $root --consistent
foreach ($j in 1, 2) {   # (round 571: $j, never $k: PowerShell does not tell $k from $K, the kit's folder)
    $n = "root$j"
    Wait-Enter "Put in stick $j (labelled $n)"
    $d = Get-Stick $n $j
    Write-Host "   $n's passphrase:"
    if ($j -eq 1) { Invoke-Rel sign --file $root --key (Join-Path $d "$n.key") } else { Invoke-Rel sign --file $root --key (Join-Path $d "$n.key") --append }
    Wait-Enter "Take stick $j out"
}
Invoke-Rel verify --root $root
Invoke-Rel release-keys --root $root --out (Join-Path $pub 'release-keys.txt')
$fk = (($names + @('snapshot', 'timestamp')) | ForEach-Object { "$_=" + (Join-Path $pub "$_.pub.json") }) -join ','
Invoke-Rel fingerprints --root $root --keys $fk --out (Join-Path $pub 'FINGERPRINTS.txt')   # CK-3 (round 571)

Step '4. The recovery sheet: copy it onto paper'
$i = 0
foreach ($n in $names + @('snapshot', 'timestamp')) {
    $i++
    $kid = (Get-Content (Join-Path $pub "$n.pub.json") -Raw | ConvertFrom-Json).keyid
    $where = if ($i -le 4) { "stick $i" } else { 'the online signer (the server)' }
    Write-Host ("   {0,-9} {1,-32} id {2}" -f $n, $where, $kid)
}
$rh = (Get-FileHash -Algorithm SHA256 $root).Hash.ToLower()
Write-Host "   root-v1.json's SHA-256: $rh"
Write-Host '   A lost root key: the two others sign a new root without it (dn_release.py root-rotate).'
Write-Host '   A lost targets key: two root keys sign a new root with a new targets key.'
Write-Host '   Keep sticks 1 and 2 in two places, stick 3 with the person you chose, stick 4 where you sign releases.'

Step '5. Done'
Write-Host "   Copy only this kit's public\ folder back to the PC (root-v1.json, release-keys.txt, FINGERPRINTS.txt and the public halves)."
Write-Host '   No private key is in it. The sticks stay offline.'
Wait-Enter 'Finished'
exit 0
