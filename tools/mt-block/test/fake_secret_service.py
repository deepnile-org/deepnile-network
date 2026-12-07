#!/usr/bin/env python3
# fake_secret_service.py: a small Secret Service (freedesktop.org's Secret Service API) for test_keyring.sh alone
# (link-security-spec 9e, round 377). It owns org.freedesktop.secrets on the test's private session bus
# (dbus-run-session), so the system's own libsecret talks to it as to gnome-keyring. It is not a keyring: its items are
# a JSON file in the clear, one collection ("login", the alias "default"), the "plain" session only (libsecret falls back
# to it when the other algorithm is not supported). Every call is written to the log, so a case can check what was asked.
#   FAKE_SECRET_STORE=FILE  the items (kept between starts, so a case can seal, stop it, and read under another mode)
#   FAKE_SECRET_LOG=FILE    one line a call
#   FAKE_SECRET_LOCKED=1    every item and the collection locked: GetSecret(s) refused (IsLocked), CreateItem refused
#   FAKE_SECRET_WRONG=1     every secret given back is another one (64 zeros' hex)
#   FAKE_SECRET_HANG=1      (round P93, link-security-spec 9e) the name owned, then the main loop blocked: no call answered
#   FAKE_SECRET_PROMPT_S=N  (P93) CreateItem returns a prompt; its Prompt completes N s later, every other call answered
#                           meanwhile (the owner at the system's dialog)
#   FAKE_SECRET_HANG_AFTER=N  (P93, with PROMPT_S) N s after the prompt starts, the main loop blocked (the service hung
#                           while its dialog was open)
#   python3 fake_secret_service.py
import json, os, sys, time
import dbus, dbus.service, dbus.exceptions
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

STORE = os.environ['FAKE_SECRET_STORE']
LOG = os.environ.get('FAKE_SECRET_LOG', os.devnull)
LOCKED = os.environ.get('FAKE_SECRET_LOCKED') == '1'
WRONG = os.environ.get('FAKE_SECRET_WRONG') == '1'
HANG = os.environ.get('FAKE_SECRET_HANG') == '1'
PROMPT_S = float(os.environ.get('FAKE_SECRET_PROMPT_S') or 0)
HANG_AFTER = float(os.environ.get('FAKE_SECRET_HANG_AFTER') or 0)
BASE = '/org/freedesktop/secrets'
COLL = BASE + '/collection/login'
SESS = BASE + '/session/s1'
SVC, CIF, IIF, SIF, PIF = ('org.freedesktop.Secret.Service', 'org.freedesktop.Secret.Collection',
                           'org.freedesktop.Secret.Item', 'org.freedesktop.Secret.Session', 'org.freedesktop.DBus.Properties')
PRIF = 'org.freedesktop.Secret.Prompt'

def log(*a):
    with open(LOG, 'a') as f: f.write(' '.join(str(x) for x in a) + '\n')
def err(name, msg): return dbus.exceptions.DBusException(msg, name=name)
def load(): return json.load(open(STORE)) if os.path.exists(STORE) else {}
def save(): json.dump(ITEMS, open(STORE, 'w'), indent=1)
ITEMS = load()   # name -> {"label", "attrs", "secret": hex of the bytes, "ctype", "t"}
OBJS = {}

def matches(attrs): return sorted(n for n, it in ITEMS.items() if all(it['attrs'].get(k) == v for k, v in attrs.items()))
def path(n): return dbus.ObjectPath(COLL + '/' + n)
def secret_of(n):
    it = ITEMS[n]; val = bytes.fromhex(it['secret'])
    if WRONG: val = b'0' * 64
    return dbus.Struct((dbus.ObjectPath(SESS), dbus.ByteArray(b''), dbus.ByteArray(val), dbus.String(it.get('ctype', 'text/plain'))), signature='oayays')

class Props(dbus.service.Object):
    def props(self, iface): return {}
    @dbus.service.method(PIF, in_signature='ss', out_signature='v')
    def Get(self, iface, name):
        log('Get', self.__dbus_object_path__, iface, name); p = self.props(iface)
        if name not in p: raise err('org.freedesktop.DBus.Error.InvalidArgs', 'no property ' + name)
        return p[name]
    @dbus.service.method(PIF, in_signature='s', out_signature='a{sv}')
    def GetAll(self, iface):
        log('GetAll', self.__dbus_object_path__, iface); return dbus.Dictionary(self.props(iface), signature='sv')
    @dbus.service.method(PIF, in_signature='ssv')
    def Set(self, iface, name, value):
        log('Set', self.__dbus_object_path__, iface, name)
        raise err('org.freedesktop.DBus.Error.PropertyReadOnly', 'read only here')

class Service(Props):
    def props(self, iface):
        return {'Collections': dbus.Array([dbus.ObjectPath(COLL)], signature='o')} if iface == SVC else {}
    @dbus.service.method(SVC, in_signature='sv', out_signature='vo')
    def OpenSession(self, algorithm, inp):
        log('OpenSession', algorithm)
        if algorithm != 'plain': raise err('org.freedesktop.DBus.Error.NotSupported', 'plain only here')
        if SESS not in OBJS: OBJS[SESS] = Session(BUS, SESS)
        return dbus.String('', variant_level=1), dbus.ObjectPath(SESS)
    @dbus.service.method(SVC, in_signature='a{ss}', out_signature='aoao')
    def SearchItems(self, attrs):
        m = [path(n) for n in matches(dict(attrs))]; log('SearchItems', dict(attrs), len(m), 'locked' if LOCKED else 'unlocked')
        return (dbus.Array([], signature='o'), dbus.Array(m, signature='o')) if LOCKED else (dbus.Array(m, signature='o'), dbus.Array([], signature='o'))
    @dbus.service.method(SVC, in_signature='ao', out_signature='aoo')
    def Unlock(self, objs):   # (no prompt here: what a real keyring would ask its owner, this one grants at once)
        global LOCKED
        log('Unlock', list(objs)); LOCKED = False
        return dbus.Array([dbus.ObjectPath(o) for o in objs], signature='o'), dbus.ObjectPath('/')
    @dbus.service.method(SVC, in_signature='ao', out_signature='aoo')
    def Lock(self, objs):
        log('Lock', list(objs)); return dbus.Array([], signature='o'), dbus.ObjectPath('/')
    @dbus.service.method(SVC, in_signature='aoo', out_signature='a{o(oayays)}', byte_arrays=True)
    def GetSecrets(self, items, session):
        log('GetSecrets', len(items))
        out = {}
        for p in items:
            n = str(p).rsplit('/', 1)[-1]
            if n in ITEMS and not LOCKED: out[dbus.ObjectPath(p)] = secret_of(n)
        return dbus.Dictionary(out, signature='o(oayays)')
    @dbus.service.method(SVC, in_signature='s', out_signature='o')
    def ReadAlias(self, name):
        log('ReadAlias', name); return dbus.ObjectPath(COLL if name == 'default' else '/')
    @dbus.service.method(SVC, in_signature='so')
    def SetAlias(self, name, coll):
        log('SetAlias', name); raise err('org.freedesktop.DBus.Error.NotSupported', 'one alias here')
    @dbus.service.method(SVC, in_signature='a{sv}s', out_signature='oo')
    def CreateCollection(self, props, alias):
        log('CreateCollection', alias); return dbus.ObjectPath(COLL), dbus.ObjectPath('/')

class Collection(Props):
    def props(self, iface):
        if iface != CIF: return {}
        return {'Items': dbus.Array([path(n) for n in sorted(ITEMS)], signature='o'), 'Label': dbus.String('login'),
                'Locked': dbus.Boolean(LOCKED), 'Created': dbus.UInt64(0), 'Modified': dbus.UInt64(0)}
    @dbus.service.method(CIF, in_signature='a{sv}(oayays)b', out_signature='oo', byte_arrays=True)
    def CreateItem(self, props, secret, replace):
        attrs = dict(props.get(IIF + '.Attributes', {})); label = str(props.get(IIF + '.Label', ''))
        log('CreateItem', attrs, 'replace' if replace else 'new', 'prompt' if PROMPT_S else '')
        if LOCKED: raise err('org.freedesktop.Secret.Error.IsLocked', 'the collection is locked')
        if PROMPT_S:   # P93: the item is made when the owner's dialog completes
            secret = (secret[0], bytes(secret[1]), bytes(secret[2]), str(secret[3]))
            pp = BASE + '/prompt/p%d' % (len([k for k in OBJS if '/prompt/' in k]) + 1)
            OBJS[pp] = Prompt(BUS, pp, lambda: self.make(attrs, label, secret, replace))
            return dbus.ObjectPath('/'), dbus.ObjectPath(pp)
        return self.make(attrs, label, secret, replace), dbus.ObjectPath('/')
    def make(self, attrs, label, secret, replace):
        same = [n for n, it in ITEMS.items() if it['attrs'] == {str(k): str(v) for k, v in attrs.items()}] if replace else []
        n = same[0] if same else 'i%d' % (max([int(k[1:]) for k in ITEMS] + [0]) + 1)
        ITEMS[n] = {'label': label, 'attrs': {str(k): str(v) for k, v in attrs.items()}, 'secret': bytes(secret[2]).hex(), 'ctype': str(secret[3]), 't': time.time()}
        save()
        if COLL + '/' + n not in OBJS: OBJS[COLL + '/' + n] = Item(BUS, COLL + '/' + n)
        return path(n)
    @dbus.service.method(CIF, in_signature='a{ss}', out_signature='ao')
    def SearchItems(self, attrs):
        log('Collection.SearchItems', dict(attrs)); return dbus.Array([path(n) for n in matches(dict(attrs))], signature='o')
    @dbus.service.method(CIF, in_signature='', out_signature='o')
    def Delete(self):
        log('Collection.Delete'); raise err('org.freedesktop.DBus.Error.NotSupported', 'kept here')

class Item(Props):
    def name(self): return self.__dbus_object_path__.rsplit('/', 1)[-1]
    def props(self, iface):
        it = ITEMS.get(self.name())
        if iface != IIF or it is None: return {}
        return {'Locked': dbus.Boolean(LOCKED), 'Attributes': dbus.Dictionary(it['attrs'], signature='ss'), 'Label': dbus.String(it['label']),
                'Created': dbus.UInt64(int(it['t'])), 'Modified': dbus.UInt64(int(it['t']))}
    @dbus.service.method(IIF, in_signature='o', out_signature='(oayays)', byte_arrays=True)
    def GetSecret(self, session):
        log('GetSecret', self.name())
        if self.name() not in ITEMS: raise err('org.freedesktop.Secret.Error.NoSuchObject', 'gone')
        if LOCKED: raise err('org.freedesktop.Secret.Error.IsLocked', 'the item is locked')
        return secret_of(self.name())
    @dbus.service.method(IIF, in_signature='(oayays)', byte_arrays=True)
    def SetSecret(self, secret):
        log('SetSecret', self.name()); ITEMS[self.name()]['secret'] = bytes(secret[2]).hex(); save()
    @dbus.service.method(IIF, in_signature='', out_signature='o')
    def Delete(self):
        log('Delete', self.name())
        if LOCKED: raise err('org.freedesktop.Secret.Error.IsLocked', 'the item is locked')
        ITEMS.pop(self.name(), None); save(); return dbus.ObjectPath('/')

def hang():   # P93: the service stops answering, its name still owned
    log('hang'); time.sleep(36000); return False

class Prompt(dbus.service.Object):   # P93: what a real keyring shows its owner; this one completes PROMPT_S s after it is asked
    def __init__(self, bus, p, done):
        super().__init__(bus, p); self.done = done; self.asked = False
    @dbus.service.method(PRIF, in_signature='s')
    def Prompt(self, window_id):
        log('Prompt', self.__dbus_object_path__)
        if not self.asked:
            self.asked = True
            GLib.timeout_add(int(PROMPT_S * 1000), self.finish)
            if HANG_AFTER: GLib.timeout_add(int(HANG_AFTER * 1000), hang)
    def finish(self):
        p = self.done(); log('Prompt.Completed', p); self.Completed(False, dbus.ObjectPath(p, variant_level=1)); return False
    @dbus.service.method(PRIF, in_signature='')
    def Dismiss(self):
        log('Prompt.Dismiss'); self.Completed(True, dbus.String('', variant_level=1))
    @dbus.service.signal(PRIF, signature='bv')
    def Completed(self, dismissed, result): pass

class Session(dbus.service.Object):
    @dbus.service.method(SIF, in_signature='', out_signature='')
    def Close(self): log('Session.Close')

DBusGMainLoop(set_as_default=True)
BUS = dbus.SessionBus()
NAME = dbus.service.BusName('org.freedesktop.secrets', BUS, do_not_queue=True)
ALIAS = BASE + '/aliases/default'   # (libsecret writes to the alias's path first, as gnome-keyring exports it)
OBJS[BASE] = Service(BUS, BASE); OBJS[COLL] = Collection(BUS, COLL); OBJS[ALIAS] = Collection(BUS, ALIAS)
for n in ITEMS: OBJS[COLL + '/' + n] = Item(BUS, COLL + '/' + n)
log('started', 'locked' if LOCKED else 'unlocked', 'wrong' if WRONG else 'right', len(ITEMS), 'items',
    'hung' if HANG else '', ('prompt %g s' % PROMPT_S) if PROMPT_S else '', ('hang after %g s' % HANG_AFTER) if HANG_AFTER else '')
if HANG: GLib.idle_add(hang)
GLib.MainLoop().run()
