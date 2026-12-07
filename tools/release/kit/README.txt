DeepNile's key ceremony kit (docs\update-trust-spec.md 3c2 in the lab).

Run it on a computer with no network (cable out, Wi-Fi off): double click ceremony.bat.
It checks that the computer is offline and that no file of this kit changed, then makes the four keys,
each onto its own stick (root1, root2, root3, targets), each encrypted by a passphrase you type twice.
It then makes root.json v1, signed by root1 and root2, and shows the recovery sheet to copy onto paper.
It also writes public\FINGERPRINTS.txt: each key's id and public half, and the release keys the programs carry.
Later, the network's minimum-version statement is signed here with stick 4: tools\release\dn_release.py minver.

What you need: this kit stick, four empty sticks, paper and a pen, and the online signer's two public
halves (public\snapshot.pub.json and public\timestamp.pub.json), put on this stick before the day.

Afterwards only the public\ folder goes back to the PC. No private key is ever written to this stick.
python\ is a copy of the lab PC's own Python 3.11 with the three packages the tool needs; nothing was downloaded.
