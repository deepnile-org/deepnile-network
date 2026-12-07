"""The online signer (docs\\update-trust-spec.md 3c2): on the server, beside the updates' metadata, with only the snapshot
and timestamp keys (they can sign nothing else, 3b). A timer runs it every 6 hours; the release step runs it once more
after a new signed targets.json was staged.
  python online_sign.py --metadata DIR --keys DIR --log LOG.json [--pass-file FILE] [--snapshot-left-days 4]
Each run:
  - a targets.json newer than the one the snapshot names (a release): the log gains its leaf (log.json), the inclusion
    proof and the consistency proof from the previous head are written under log/, and a new snapshot is made;
  - otherwise a new snapshot only when the current one expires within --snapshot-left-days (7 days each);
  - always a new timestamp (1 day), carrying the log's head.
When the newest N.root.json says consistent_snapshot (3c2), the targets and the snapshot are also written as
N.targets.json and N.snapshot.json, never rewritten (the plain names are kept as "the current one" for this script and
for tools). Every file is written beside its place and renamed in, the timestamp last, so a client never sees a
timestamp naming a snapshot or a log head that is not there yet. Exit 0 done, 2 refused (one line "REFUSED <why>")."""
import argparse, json, os, sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dn_release as R   # noqa: E402
from tuf.api.metadata import Metadata   # noqa: E402


def put(path, write):
    """write through a temporary beside it, then rename in (the old file stays whole if anything fails)"""
    tmp = path + ".tmp"
    write(tmp)
    os.replace(tmp, path)


def newest(M, kind):
    """the highest N of the N.<kind>.json files in M, or 0"""
    best = 0
    for n in os.listdir(M):
        p = n.split(".")
        if len(p) == 3 and p[1] == kind and p[2] == "json" and p[0].isdigit():
            best = max(best, int(p[0]))
    return best


def numbered(M, name, v, src):
    """N.name, never rewritten: the same bytes are fine, others refused"""
    dst = os.path.join(M, "%d.%s" % (v, name))
    b = open(src, "rb").read()
    if os.path.exists(dst):
        if open(dst, "rb").read() != b:
            raise R.Refused("rewritten: %s holds other bytes (consistent snapshots never rewrite a numbered file)" % dst)
        return
    put(dst, lambda tmp: open(tmp, "wb").write(b))


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--metadata", required=True); ap.add_argument("--keys", required=True); ap.add_argument("--log", required=True)
    ap.add_argument("--pass-file", default=""); ap.add_argument("--snapshot-left-days", type=float, default=4.0)
    ap.add_argument("--timestamp-days", type=int, default=1); ap.add_argument("--snapshot-days", type=int, default=7)   # 3b's; longer only for a test repository
    A = ap.parse_args(argv)
    if A.pass_file:
        os.environ["DN_RELEASE_PASS"] = open(A.pass_file, encoding="utf-8").read().rstrip("\r\n")
    M = A.metadata
    tp, sp, tsp = (os.path.join(M, n) for n in ("targets.json", "snapshot.json", "timestamp.json"))
    if not os.path.exists(tp):
        print("REFUSED no_targets: %s has no targets.json" % M); return 2
    rv = newest(M, "root")
    if not rv:
        print("REFUSED no_root: %s has no N.root.json" % M); return 2
    consistent = bool(Metadata.from_file(os.path.join(M, "%d.root.json" % rv)).signed.consistent_snapshot)
    tg = Metadata.from_file(tp).signed
    snap = Metadata.from_file(sp).signed if os.path.exists(sp) else None
    ts = Metadata.from_file(tsp).signed if os.path.exists(tsp) else None
    now = datetime.now(timezone.utc)
    named = snap.meta["targets.json"].version if snap else 0
    if tg.version < named:
        print("REFUSED older_targets: targets.json v%d is older than the snapshot's v%d" % (tg.version, named)); return 2
    release = tg.version > named
    left = (snap.expires - now).total_seconds() / 86400 if snap else -1
    new_snap = release or snap is None or left < A.snapshot_left_days
    os.makedirs(os.path.join(M, "log"), exist_ok=True)
    if release:   # the public log first (4d): the leaf, the proofs a device asks for, then the snapshot naming it
        before = len(R.log_load(A.log)["leaves"])
        R.log_append(A.log, tp)   # itself through a temporary and a rename
        size = before + 1
        put(os.path.join(M, "log", "inclusion-%d.json" % size), lambda tmp: R.log_inclusion(A.log, tp, tmp))
        if before:
            put(os.path.join(M, "log", "proof-%d-%d.json" % (before, size)), lambda tmp: R.log_proof(A.log, before, tmp))
        print("LOG targets v%d appended: head %d" % (tg.version, size))
    if consistent:
        numbered(M, "targets.json", tg.version, tp)
    if new_snap:
        v = (snap.version if snap else 0) + 1
        put(sp, lambda tmp: (R.snapshot(tp, tmp, v, A.snapshot_days), R.sign(tmp, os.path.join(A.keys, "snapshot.key"), False)))
    sv = Metadata.from_file(sp).signed.version
    if consistent:
        numbered(M, "snapshot.json", sv, sp)
    v = (ts.version if ts else 0) + 1
    put(tsp, lambda tmp: (R.timestamp(sp, tmp, v, A.timestamp_days, A.log), R.sign(tmp, os.path.join(A.keys, "timestamp.key"), False)))
    print("SIGNED timestamp v%d (snapshot v%d%s)" % (v, sv, ", new" if new_snap else ""))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except R.Refused as e:
        print("REFUSED %s" % e); sys.exit(2)
