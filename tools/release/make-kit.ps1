# The key ceremony's kit (docs\update-trust-spec.md 3c2): one folder for a USB stick, made from this PC's own Python
# 3.11 (the interpreter tools\release\.venv runs) and only the packages dn_release.py needs. Nothing is downloaded.
# The kit holds no key: the keys are made by the founder on the offline computer, onto their own sticks.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\release\make-kit.ps1 -Out E:\deepnile-kit
param([Parameter(Mandatory = $true)][string]$Out)
$ErrorActionPreference = 'Stop'
$R = $PSScriptRoot
$Lab = (Resolve-Path (Join-Path $R '..\..')).Path
$cfg = Get-Content (Join-Path $R '.venv\pyvenv.cfg')
$pyhome = (($cfg | Where-Object { $_ -match '^home = ' }) -replace '^home = ', '').Trim()
if (-not (Test-Path (Join-Path $pyhome 'python.exe'))) { "no Python at $pyhome"; exit 2 }
if ((Test-Path $Out) -and (Get-ChildItem $Out -Force | Measure-Object).Count -gt 0) { "$Out is not empty: a kit is made into an empty folder"; exit 2 }
$full = [IO.Path]::GetFullPath($Out)
if ($full.ToLower().StartsWith($Lab.ToLower() + '\')) { "a kit is not made inside $Lab"; exit 2 }
New-Item -ItemType Directory -Force $full | Out-Null

# 1. the interpreter: python.exe, its DLLs and the standard library, without site-packages, tests, docs or tools
$py = Join-Path $full 'python'
New-Item -ItemType Directory -Force $py | Out-Null
Get-ChildItem $pyhome -File | Where-Object { $_.Extension -in '.exe', '.dll' -and $_.Name -notlike 'pythonw*' } | Copy-Item -Destination $py
Copy-Item (Join-Path $pyhome 'DLLs') (Join-Path $py 'DLLs') -Recurse
$skip = @('site-packages', 'test', 'idlelib', 'tkinter', 'turtledemo', 'ensurepip', 'lib2to3', '__pycache__')
$lib = Join-Path $py 'Lib'
New-Item -ItemType Directory -Force $lib | Out-Null
Get-ChildItem (Join-Path $pyhome 'Lib') -Force | Where-Object { $skip -notcontains $_.Name } | ForEach-Object { Copy-Item $_.FullName (Join-Path $lib $_.Name) -Recurse }
Get-ChildItem $lib -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force   # made again on the offline computer; not part of the kit's hashes

# 2. the packages dn_release.py imports, and what they import, from wherever the release venv finds them
$venvpy = Join-Path $R '.venv\Scripts\python.exe'
$sp = Join-Path $lib 'site-packages'
New-Item -ItemType Directory -Force $sp | Out-Null
$code = @'
import importlib.metadata as m, os, sys
want, seen, out = ["tuf", "securesystemslib", "cryptography"], set(), []
while want:
    n = want.pop()
    k = n.lower().replace("_", "-")
    if k in seen: continue
    seen.add(k)
    d = m.distribution(n)
    for r in d.requires or []:
        if "extra ==" in r: continue
        want.append(r.split(";")[0].split("[")[0].split("<")[0].split(">")[0].split("=")[0].split("!")[0].split("~")[0].strip())
    for f in d.files or []:
        p = f.locate()
        if os.path.isfile(p) and "__pycache__" not in str(f): out.append(str(f) + "|" + str(p))
print("\n".join(out))
'@
# through a file: Windows PowerShell drops the double quotes of a -c argument given to a native program
$script = Join-Path ([IO.Path]::GetTempPath()) ("dn-kit-list-" + [guid]::NewGuid().ToString('N') + ".py")
[IO.File]::WriteAllText($script, $code)
try { $list = & $venvpy $script } finally { Remove-Item $script -Force }
if ($LASTEXITCODE -ne 0) { "the package list failed"; exit 2 }
foreach ($l in $list) {
    $rel, $src = $l -split '\|', 2
    if ($rel -like '..*') { continue }   # a script beside the interpreter (Scripts\): not needed
    $dst = Join-Path $sp $rel
    New-Item -ItemType Directory -Force (Split-Path $dst) | Out-Null
    Copy-Item $src $dst
}

# 3. the tools, at the paths dn_release.py expects (it finds merkle.py at ..\fetch, and refuses a key inside the kit)
New-Item -ItemType Directory -Force (Join-Path $full 'tools\release'), (Join-Path $full 'tools\fetch'), (Join-Path $full 'public') | Out-Null
Copy-Item (Join-Path $R 'dn_release.py') (Join-Path $full 'tools\release\dn_release.py')
# round 941 (open item G.50 (a)): P98's binread.py beside it (dn_release.py imports it; it needs only os and struct)
Copy-Item (Join-Path $R 'binread.py') (Join-Path $full 'tools\release\binread.py')
Copy-Item (Join-Path $Lab 'tools\fetch\merkle.py') (Join-Path $full 'tools\fetch\merkle.py')
Copy-Item (Join-Path $R 'kit\ceremony.ps1') (Join-Path $full 'ceremony.ps1')
Copy-Item (Join-Path $R 'kit\ceremony.bat') (Join-Path $full 'ceremony.bat')
Copy-Item (Join-Path $R 'kit\README.txt') (Join-Path $full 'README.txt')

# 4. the hashes of every file but public\ (the ceremony writes there) and the list itself
$sums = Get-ChildItem $full -Recurse -File | Where-Object { $_.FullName -notlike (Join-Path $full 'public\*') } | Sort-Object FullName | ForEach-Object {
    $h = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower()
    "$h  " + $_.FullName.Substring($full.Length + 1)
}
[IO.File]::WriteAllText((Join-Path $full 'SHA256SUMS.txt'), (($sums -join "`r`n") + "`r`n"), (New-Object Text.ASCIIEncoding))
$top = (Get-FileHash -Algorithm SHA256 (Join-Path $full 'SHA256SUMS.txt')).Hash.ToLower()
$n = ($sums | Measure-Object).Count
$mb = [math]::Round(((Get-ChildItem $full -Recurse -File | Measure-Object Length -Sum).Sum / 1MB), 1)
"KIT $full : $n files, $mb MB"
"SHA256SUMS.txt $top   (write this on the paper; ceremony.bat shows it again on the offline computer)"
