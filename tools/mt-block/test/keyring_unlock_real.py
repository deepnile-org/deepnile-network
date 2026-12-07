# Round 400 (test_keyring_real.sh's KRR2b): the owner's login unlocking gnome-keyring's collection in a headless session, as a
# login's PAM module gives the password: one D-Bus connection opens a plain session and calls gnome-keyring's own
# UnlockWithMasterPassword (a Secret Service session lives only as long as the connection that opened it, so two gdbus calls cannot
# do it: round 400's run 2). The password comes on stdin and is never printed.
#   printf '%s' "$PW" | python3 keyring_unlock_real.py /org/freedesktop/secrets/collection/login
import sys
import dbus
coll = sys.argv[1]; pw = sys.stdin.buffer.read()
bus = dbus.SessionBus(); svc = bus.get_object('org.freedesktop.secrets', '/org/freedesktop/secrets')
_, session = dbus.Interface(svc, 'org.freedesktop.Secret.Service').OpenSession('plain', dbus.String('', variant_level=1))
secret = dbus.Struct((session, dbus.ByteArray(b''), dbus.ByteArray(pw), 'text/plain'), signature='oayays')
dbus.Interface(svc, 'org.gnome.keyring.InternalUnsupportedGuiltRiddenInterface').UnlockWithMasterPassword(dbus.ObjectPath(coll), secret)
locked = bus.get_object('org.freedesktop.secrets', coll).Get('org.freedesktop.Secret.Collection', 'Locked', dbus_interface='org.freedesktop.DBus.Properties')
print('unlocked' if not locked else 'still locked')
