#!/usr/bin/env python3
"""The key ceremony's kit and the online signer (docs/update-trust-spec.md 3c2): CE1-CE4. Runs with tools\\release\\.venv's
Python. Everything happens in a temporary folder outside the repository, with test passphrases only; folders stand
for the sticks, and the online keys are made in another folder standing for the server.
  tools\\release\\.venv\\Scripts\\python.exe tools\\release\\test_kit.py [CE1 ...]
CE1 the kit end to end: four keys each in its own stick folder, root-v1.json signed by two, a release signed by the
targets key and the online signer's snapshot and timestamp taken by tufclient.exe and dn_update.py; CE2 a route out:
refused at the checks, no key made; CE3 a kit file changed, or a file added: refused; CE4 the online signer: a re-sign
(the timestamp only), a snapshot near its expiry made again, a new release (the log extended): both clients take each.
Round 571 (3c3): CE5 FINGERPRINTS.txt against the root, and a minimum-version statement signed by the stick's targets key,
taken by mt-card with that key only and byte for byte mt-card's own; CE6 nothing private left behind (the kit, the ceremony's
own temporary folder, its output); CE7 a stick folder inside the kit, DN_RELEASE_PASS without the test switch, the drive rule."""
import base64, hashlib, http.server, json, os, shutil, subprocess, sys, tempfile, threading

HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "tools", "engine", "test"))
from engtest import report, run   # noqa: E402
PY = sys.executable
REL = os.path.join(HERE, "dn_release.py"); ONLINE = os.path.join(HERE, "online_sign.py"); MAKEKIT = os.path.join(HERE, "make-kit.ps1")
UPD = os.path.join(REPO, "tools", "fetch", "dn_update.py")
MTCARD = os.environ.get("DN_MTCARD") or os.path.join(REPO, "tools", "mt-dir", "out", "mt-card.exe")   # CE5's other implementation
TUFC = os.environ.get("DN_TUFCLIENT") or os.path.join(REPO, "tools", "engine", "out", "tufclient.exe")
ENV = dict(os.environ); ENV["DN_RELEASE_PASS"] = "a test passphrase, never a real one"
T = tempfile.mkdtemp(prefix="dn-kit-")
assert not os.path.abspath(T).lower().startswith(REPO.lower())
ON = os.path.join(T, "online")   # stands for the server's key folder
S = {}


def rel(*a):
    r = subprocess.run([PY, REL] + list(a), capture_output=True, text=True, env=ENV)
    assert r.returncode == 0, (a, r.stdout + r.stderr)
    return r.stdout


def pristine():
    """the kit as make-kit.ps1 makes it, with the online signer's two public halves put in public\\ (made once)"""
    if "kit" not in S:
        k = os.path.join(T, "kit0")
        r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", MAKEKIT, "-Out", k], capture_output=True, text=True, timeout=600)
        assert r.returncode == 0, r.stdout + r.stderr
        S["made"] = r.stdout.strip().splitlines()
        for n in ("snapshot", "timestamp"):
            rel("keygen", "--out", ON, "--name", n)
            shutil.copy(os.path.join(ON, n + ".pub.json"), os.path.join(k, "public"))
        S["kit"] = k
    return S["kit"]


def ceremony(tag, env=None, change=None, stick1=None):
    """a fresh copy of the kit, its ceremony run with folders for the four sticks (round 571: and a temporary folder of its own)"""
    k = os.path.join(T, "kit-" + tag); shutil.copytree(pristine(), k)
    if change:
        change(k)
    sticks = [os.path.join(T, "%s-stick%d" % (tag, i)) for i in range(1, 5)]
    if stick1:
        sticks[0] = stick1(k)
    for s in sticks:
        os.makedirs(s)
    tmp = os.path.join(T, tag + "-temp"); os.makedirs(tmp); S.setdefault("temps", {})[tag] = tmp   # CE6 searches it
    e = dict(ENV); e["DN_KIT_TEST_STICKS"] = ";".join(sticks); e["TEMP"] = tmp; e["TMP"] = tmp; e.update(env or {})
    r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", os.path.join(k, "ceremony.ps1")], capture_output=True, text=True, env=e, timeout=600)
    return r.returncode, r.stdout + r.stderr, k, sticks


def keys_in(d):
    return sorted(os.path.relpath(os.path.join(a, f), d) for a, _, fs in os.walk(d) for f in fs if f.endswith(".key"))


class Mirror:
    """metadata\\ and targets\\ as the servers lay them out, served on the loopback"""

    def __init__(self, tag, root):
        self.D = os.path.join(T, "mirror-" + tag); self.M = os.path.join(self.D, "metadata"); self.TG = os.path.join(self.D, "targets")
        os.makedirs(os.path.join(self.TG, "windows")); os.makedirs(self.M)
        shutil.copy(root, os.path.join(self.M, "1.root.json")); self.root = root
        self.log = os.path.join(T, "log-%s.json" % tag)
        D = self.D

        class H(http.server.SimpleHTTPRequestHandler):
            def __init__(s, *a, **k): super().__init__(*a, directory=D, **k)
            def log_message(s, *a): pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/" % self.srv.server_address[1]

    def release(self, ver, v, tkey):
        msi = os.path.join(T, "DeepNile-%s.msi" % ver)
        open(msi, "wb").write(("a test payload standing for %s's MSI " % ver).encode() * 300)
        h = hashlib.sha256(open(msi, "rb").read()).hexdigest()   # consistent snapshots: the target under its hashed name (3c2)
        shutil.copy(msi, os.path.join(self.TG, "windows", h + "." + os.path.basename(msi)))
        t = os.path.join(self.M, "targets.json")
        rel("targets", "--files", "windows/%s=%s" % (os.path.basename(msi), msi), "--version", ver, "--pv", "1", "--stage", "1.0", "--out", t, "--meta-version", str(v))
        rel("sign", "--file", t, "--key", tkey)

    def online(self, *extra):
        r = subprocess.run([PY, ONLINE, "--metadata", self.M, "--keys", ON, "--log", self.log] + list(extra), capture_output=True, text=True, env=ENV, timeout=120)
        return r.returncode, r.stdout + r.stderr

    def clients(self, dev):
        """tufclient.exe and dn_update.py, each from its own device folder holding root v1 (kept between calls)"""
        out = {}
        for who in ("tufclient", "dn_update"):
            d = os.path.join(T, "dev-%s-%s" % (dev, who))
            if not os.path.exists(d):
                os.makedirs(d); shutil.copy(self.root, os.path.join(d, "root.json"))
            cmd = [TUFC, "update"] if who == "tufclient" else [PY, UPD]
            cmd += ["--metadata-dir", d, "--mirror", self.url + "metadata/", "--targets-url", self.url + "targets/", "--store", d + "-store", "--require-log"]
            r = subprocess.run(cmd, capture_output=True, text=True, env=ENV, timeout=120)
            tg = [ln.split(":")[0] for ln in (r.stdout + r.stderr).splitlines() if ln.startswith(("TARGET ", "REFUSED"))]   # "TARGETS v1" is the metadata, not a target
            ts = json.load(open(os.path.join(d, "timestamp.json")))["signed"]["version"] if os.path.exists(os.path.join(d, "timestamp.json")) else 0
            out[who] = (r.returncode, tg, ts)
        return out

    def close(self):
        self.srv.shutdown(); self.srv.server_close()


def ce1():
    """the kit end to end: four keys each in its own stick folder and none in the kit; root-v1.json signed by root1 and
    root2; a release signed by the stick's targets key, the online signer's snapshot and timestamp: both clients take it"""
    # round 941 (open item G.50 (a)): CE1 runs once; CE4-CE6 that need it take what it left and report "CE1 gave no ..."
    # when it failed (round 940: each called it again into the kit-ce1 folder it left and broke on FileExistsError)
    if S.get("ce1_tried"):
        return
    S["ce1_tried"] = True
    rc, out, k, sticks = ceremony("ce1")
    if rc == 0:
        S["ce1k"] = (k, sticks, out)   # CE5 and CE6 read it
    root = os.path.join(k, "public", "root-v1.json")
    got = [keys_in(s) for s in sticks]
    want = [[os.path.join("deepnile-keys", n + ".key")] for n in ("root1", "root2", "root3", "targets")]
    sigs = len(json.load(open(root))["signatures"]) if os.path.exists(root) else 0
    cons = json.load(open(root))["signed"].get("consistent_snapshot") if os.path.exists(root) else None
    pubs = sorted(os.listdir(os.path.join(k, "public")))
    m = Mirror("ce1", root) if rc == 0 else None
    try:
        took = {}
        if m:
            m.release("0.1.1", 1, os.path.join(sticks[3], "deepnile-keys", "targets.key"))
            orc, oout = m.online()
            took = m.clients("ce1")
            S["ce1"] = (m, sticks)
        named = sorted(n for n in os.listdir(m.M) if n[0].isdigit()) if m else []
        ok = (rc == 0 and got == want and not keys_in(k) and sigs == 2 and cons is True and named == ["1.root.json", "1.snapshot.json", "1.targets.json"]
              and pubs == ["FINGERPRINTS.txt", "release-keys.txt", "root-v1.json", "root1.pub.json", "root2.pub.json", "root3.pub.json", "snapshot.pub.json", "targets.pub.json", "timestamp.pub.json"]
              and took.get("tufclient", (9,))[0] == 0 and took.get("dn_update", (9,))[0] == 0
              and took["tufclient"][1] == ["TARGET windows/DeepNile-0.1.1.msi"] and took["dn_update"][1] == ["TARGET windows/DeepNile-0.1.1.msi"])
        tail = out.strip().splitlines()[-3:] if rc else []
        report("CE1", ok, f"ceremony exit {rc} {tail}; keys {got}, in the kit {keys_in(k)}; root signatures {sigs}, consistent {cons}; numbered {named}; public {pubs}; the clients {took}; make-kit: {S.get('made', [''])[0]}")
    finally:
        if m and "ce1" not in S:
            m.close()


def ce2():
    """a route out (the test switch stands for a connected network): refused at the checks, no key made"""
    rc, out, k, sticks = ceremony("ce2", env={"DN_KIT_TEST_ROUTE": "1"})
    ok = rc == 1 and "route out" in out and not any(keys_in(s) for s in sticks) and not os.path.exists(os.path.join(k, "public", "root1.pub.json"))
    report("CE2", ok, f"exit {rc}: {[ln for ln in out.splitlines() if 'STOPPED' in ln]}")


def ce3():
    """a kit file changed after make-kit.ps1, or a file added: refused at the checks, no key made"""
    def changed(k):
        with open(os.path.join(k, "tools", "release", "dn_release.py"), "a") as f:
            f.write("\n# a changed byte\n")

    def added(k):
        open(os.path.join(k, "tools", "release", "extra.py"), "w").write("print('not in the kit')\n")
    r1 = ceremony("ce3a", change=changed); r2 = ceremony("ce3b", change=added)
    ok = (r1[0] == 1 and "missing or changed" in r1[1] and not any(keys_in(s) for s in r1[3])
          and r2[0] == 1 and "not made with" in r2[1] and not any(keys_in(s) for s in r2[3]))
    report("CE3", ok, f"changed: exit {r1[0]} {[ln for ln in r1[1].splitlines() if 'STOPPED' in ln]}; added: exit {r2[0]} {[ln for ln in r2[1].splitlines() if 'STOPPED' in ln]}")


def ce4():
    """the online signer on CE1's repository: a re-sign (timestamp v2, the snapshot kept), a snapshot near its expiry
    made again (v2), a new release 0.1.2 (the log extended to 2, snapshot v3): the device of CE1 takes each, both clients"""
    if "ce1" not in S:
        ce1()
    if "ce1" not in S:
        report("CE4", False, "CE1 gave no repository"); return
    m, sticks = S["ce1"]
    try:
        snapv = lambda: json.load(open(os.path.join(m.M, "snapshot.json")))["signed"]["version"]
        a = m.online(); s1 = snapv(); ca = m.clients("ce1")
        b = m.online("--snapshot-left-days", "8"); s2 = snapv(); cb = m.clients("ce1")
        m.release("0.1.2", 2, os.path.join(sticks[3], "deepnile-keys", "targets.key"))
        c = m.online(); s3 = snapv(); cc = m.clients("ce1")
        logs = sorted(os.listdir(os.path.join(m.M, "log")))
        named = sorted(n for n in os.listdir(m.M) if n[0].isdigit())
        ok = (a[0] == 0 and s1 == 1 and all(v[0] == 0 and v[2] == 2 for v in ca.values())
              and b[0] == 0 and s2 == 2 and all(v[0] == 0 and v[2] == 3 for v in cb.values())
              and c[0] == 0 and s3 == 3 and all(v[0] == 0 and v[2] == 4 and v[1] == ["TARGET windows/DeepNile-0.1.2.msi"] for v in cc.values())
              and logs == ["inclusion-1.json", "inclusion-2.json", "proof-1-2.json"]
              and named == ["1.root.json", "1.snapshot.json", "1.targets.json", "2.snapshot.json", "2.targets.json", "3.snapshot.json"])
        report("CE4", ok, f"re-sign: snapshot v{s1}, devices {ca}; snapshot made again: v{s2}, {cb}; release 0.1.2: snapshot v{s3}, {cc}; log/ {logs}; numbered {named}")
    finally:
        m.close()


def ce5():
    """3c3's CK-3 and CK-5: FINGERPRINTS.txt against root-v1.json, the six public halves and release-keys.txt (CK-I3); a
    statement signed by CE1's stick targets key, taken by mt-card with the targets key, refused with root1's, byte for byte
    mt-card's own from the same key and fields (CK-I4); a second statement into the same file refused"""
    if "ce1k" not in S:
        ce1()
    if "ce1k" not in S:
        report("CE5", False, "CE1 gave no ceremony"); return
    from cryptography.hazmat.primitives import serialization
    k, sticks, _ = S["ce1k"]; pub = os.path.join(k, "public")
    root = json.load(open(os.path.join(pub, "root-v1.json")))["signed"]
    fp = open(os.path.join(pub, "FINGERPRINTS.txt")).read().splitlines()
    keys = {ln.split()[1]: ln.split() for ln in fp if ln.startswith("key ")}
    rk = open(os.path.join(pub, "release-keys.txt")).read().split()
    roles = {"root1": "root", "root2": "root", "root3": "root", "targets": "targets", "snapshot": "snapshot", "timestamp": "timestamp"}
    ok_fp = (len(fp) == 9 and fp[0].startswith("#") and fp[1].split()[3] == hashlib.sha256(open(os.path.join(pub, "root-v1.json"), "rb").read()).hexdigest()
             and sorted(keys) == sorted(roles) and fp[-1] == "release-keys " + ",".join(rk) and {f[3] for f in keys.values()} == set(root["keys"]))
    for n, f in keys.items():
        pj = json.load(open(os.path.join(pub, n + ".pub.json")))
        ok_fp = ok_fp and f[3] == pj["keyid"] and f[3] in root["keys"] and f[5] == pj["keyval"]["public"] == root["keys"][f[3]]["keyval"]["public"] and f[7] == roles.get(n)
    tkey = os.path.join(sticks[3], "deepnile-keys", "targets.key"); mv = os.path.join(T, "ce5-minver.hex")
    r1 = subprocess.run([PY, REL, "minver", "--key", tkey, "--seq", "7", "--min", "2", "--deadline", "1900000000", "--issued", "1800000000", "--out", mv], capture_output=True, text=True, env=ENV)
    r2 = subprocess.run([PY, REL, "minver", "--key", tkey, "--seq", "8", "--min", "2", "--deadline", "1900000000", "--out", mv], capture_output=True, text=True, env=ENV)
    tkh, r1h = keys.get("targets", [""] * 8)[5], keys.get("root1", [""] * 8)[5]
    st = subprocess.run([MTCARD, "minver", "show", mv, tkh], capture_output=True, text=True)
    sr = subprocess.run([MTCARD, "minver", "show", mv, r1h], capture_output=True, text=True)
    # the same statement by mt-card from the same key: its seed decrypted here, into the test's own folder (a throwaway key)
    sk = serialization.load_pem_private_key(open(tkey, "rb").read(), password=ENV["DN_RELEASE_PASS"].encode())
    sf = os.path.join(T, "ce5-seed.txt"); open(sf, "w").write(sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()).hex() + "\n")
    mc = os.path.join(T, "ce5-mtcard.hex")
    r3 = subprocess.run([MTCARD, "minver", "make", sf, mc, "7", "2", "1900000000", "1800000000"], capture_output=True, text=True)
    same = os.path.exists(mv) and os.path.exists(mc) and open(mv, "rb").read() == open(mc, "rb").read()
    ok_mv = (r1.returncode == 0 and r2.returncode == 2 and "never written over" in r2.stdout and st.returncode == 0
             and st.stdout.strip() == "OK sequence 7 minimum 2 deadline 1900000000 issued 1800000000" and sr.returncode == 1 and r3.returncode == 0 and same)
    report("CE5", ok_fp and ok_mv, f"FINGERPRINTS {len(fp)} lines, keys {sorted(keys)}, as the root {ok_fp}; minver exit {r1.returncode}, again {r2.returncode}; "
           f"show with targets {st.returncode} {st.stdout.strip()!r}, with root1 {sr.returncode}; mt-card make {r3.returncode}, the same bytes {same}")


def ce6():
    """CK-I1 and CK-I2: after CE1's ceremony no private key in any form and no passphrase in the kit, in the ceremony's own
    temporary folder or in its output; each stick holds its key and its public half only; no key file outside the sticks"""
    if "ce1k" not in S:
        ce1()
    if "ce1k" not in S:
        report("CE6", False, "CE1 gave no ceremony"); return
    from cryptography.hazmat.primitives import serialization
    k, sticks, out = S["ce1k"]; tmp = S["temps"]["ce1"]; pw = ENV["DN_RELEASE_PASS"]
    pats = [pw.encode("utf-8"), pw.encode("utf-16-le"), b"PRIVATE KEY"]
    for i, n in enumerate(("root1", "root2", "root3", "targets")):
        pem = open(os.path.join(sticks[i], "deepnile-keys", n + ".key"), "rb").read()
        raw = serialization.load_pem_private_key(pem, password=pw.encode()).private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        pats += [raw, raw.hex().encode(), raw.hex().upper().encode(), base64.b64encode(raw), base64.b64encode(raw).rstrip(b"=")]
        pats += [ln.strip() for ln in pem.splitlines() if len(ln.strip()) >= 16 and not ln.startswith(b"-----")]
    # the kit's own files (SHA256SUMS.txt's list, which the ceremony checked at its start) must be unchanged: an unchanged file
    # cannot hold a key made after it; every other file of the kit (public\, anything new) and of the temporary folder is searched
    sums = {}
    for ln in open(os.path.join(k, "SHA256SUMS.txt")).read().splitlines():
        if ln:
            h, f = ln.split("  ", 1); sums[os.path.normcase(os.path.join(k, f))] = h
    changed = [f for f, h in sums.items() if not os.path.exists(f) or hashlib.sha256(open(f, "rb").read()).hexdigest() != h]
    files = [p_ for d in (k, tmp) for a, _, fs in os.walk(d) for p_ in (os.path.join(a, x) for x in fs) if os.path.normcase(p_) not in sums]
    hits, nbytes = [], 0
    for f in files:
        b = open(f, "rb").read(); nbytes += len(b)
        hits += [(os.path.relpath(f, T), j) for j, p in enumerate(pats) if p in b]
    ob = out.encode("utf-8", "replace"); out_hits = [j for j, p in enumerate(pats) if p in ob]
    held = [sorted(os.listdir(os.path.join(s, "deepnile-keys"))) for s in sticks]
    want = [[n + ".key", n + ".pub.json"] for n in ("root1", "root2", "root3", "targets")]
    inside = lambda a, roots: any((os.path.abspath(a) + os.sep).lower().startswith(os.path.abspath(x).lower() + os.sep) for x in roots)
    stray = sorted(os.path.relpath(os.path.join(a, f), T) for a, _, fs in os.walk(T) for f in fs if f.endswith(".key") and not inside(a, sticks + [ON]))
    report("CE6", not changed and not hits and not out_hits and held == want and not stray,
           f"the kit's {len(sums)} own files unchanged: {not changed} {changed[:3]}; {len(files)} other files ({nbytes} bytes) of the kit and of its temporary folder, "
           f"and the output, searched for {len(pats)} forms: hits {hits[:5]}, in the output {out_hits}; "
           f"the sticks hold {held}; key files outside the sticks and the online stand-in {stray}")


def ce7():
    """CK-1 and CK-2: a stick folder inside the kit refused; DN_RELEASE_PASS without the test switch stopped at the first
    check (no key made); the drive rule on made-up drives"""
    ra = ceremony("ce7a", stick1=lambda k: os.path.join(k, "stick1"))
    oka = ra[0] == 1 and "inside the kit" in ra[1] and not keys_in(ra[2]) and not any(keys_in(s) for s in ra[3])
    kb = os.path.join(T, "kit-ce7b"); shutil.copytree(pristine(), kb)
    tb = os.path.join(T, "ce7b-temp"); os.makedirs(tb)
    e = dict(ENV); e.pop("DN_KIT_TEST_STICKS", None); e["TEMP"] = tb; e["TMP"] = tb   # ENV holds DN_RELEASE_PASS: the real ceremony's case
    rb = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", os.path.join(kb, "ceremony.ps1")],
                        capture_output=True, text=True, env=e, stdin=subprocess.DEVNULL, timeout=120)
    ob = rb.stdout + rb.stderr
    okb = rb.returncode != 0 and "DN_RELEASE_PASS is set" in ob and "route out" not in ob and not keys_in(kb) and not os.path.exists(os.path.join(kb, "public", "root1.pub.json"))
    cases = {"E,2,C:,F:": "ok", "C,3,C:,F:": "system drive", "F,2,C:,F:": "kit stick", "Z,4,C:,F:": "drive type is 4", "e,3,C:,F:": "ok",
             "EE,2,C:,F:": "not a drive letter", "G,5,C:,F:": "drive type is 5", "H,0,C:,F:": "drive type is 0", "J,6,C:,F:": "drive type is 6"}
    rc_ = ceremony("ce7c", env={"DN_KIT_TEST_DRIVE_CASES": ";".join(cases)})
    got = {ln.split()[1]: ln.split(None, 2)[2] for ln in rc_[1].splitlines() if ln.startswith("DRIVE ") and len(ln.split()) >= 3}
    okc = (rc_[0] == 0 and set(got) == set(cases) and not any(keys_in(s) for s in rc_[3])
           and all((got[c] == "ok") if w == "ok" else (got[c].startswith("REFUSED") and w in got[c]) for c, w in cases.items()))
    report("CE7", oka and okb and okc, f"inside the kit: exit {ra[0]} {[ln for ln in ra[1].splitlines() if 'STOPPED' in ln]}; DN_RELEASE_PASS: exit {rb.returncode} "
           f"{[ln for ln in ob.splitlines() if 'STOPPED' in ln]}; drives: exit {rc_[0]} {got}")


TESTS = {"CE1": ce1, "CE2": ce2, "CE3": ce3, "CE4": ce4, "CE5": ce5, "CE6": ce6, "CE7": ce7}

if __name__ == "__main__":
    try:
        code = run(TESTS, sys.argv)
    finally:
        if "ce1" in S:
            try:
                S["ce1"][0].close()
            except Exception:
                pass
        shutil.rmtree(T, ignore_errors=True)   # its own temporary folder: test keys only, outside the repository
    sys.exit(code)
