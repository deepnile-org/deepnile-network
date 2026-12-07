"""What the release's checks read from a program or library file: ELF (Linux) and Mach-O (the Mac). Python's standard
library only, so the Mac's own Python (Xcode's 3.9) and Ubuntu's run it (docs/program-spec.md 98.3; round P98).

    probe(path)  -> 'elf', 'macho', 'macho-other' (32-bit or big-endian), 'fat' (universal) or None
    elf(path)    -> {'bits', 'little', 'machine', 'needed', 'soname', 'rpath', 'runpath'}; needed and the paths only for
                    a 64-bit little-endian file (BinErr otherwise, as for a file cut short or malformed)
    macho(path)  -> {'cpu', 'filetype', 'id', 'deps', 'rpaths'} for a thin 64-bit little-endian Mach-O

Every offset is checked against the file's length: a damaged file is a BinErr, never a crash or a read past its end.
"""
import os
import struct

EM_X86_64 = 62
EM_AARCH64 = 183
CPU_TYPE_ARM64 = 0x0100000c
_PT_LOAD, _PT_DYNAMIC = 1, 2
_DT_NULL, _DT_NEEDED, _DT_STRTAB, _DT_STRSZ, _DT_SONAME, _DT_RPATH, _DT_RUNPATH = 0, 1, 5, 10, 14, 15, 29
_LC_DYLIBS = {0xc, 0x80000018, 0x8000001f, 0x20, 0x80000023}   # LOAD, LOAD_WEAK, REEXPORT, LAZY_LOAD, LOAD_UPWARD
_LC_ID_DYLIB, _LC_RPATH = 0xd, 0x8000001c


class BinErr(Exception):
    pass


class _F:
    def __init__(self, path):
        self.f = open(path, 'rb')
        self.n = os.fstat(self.f.fileno()).st_size

    def at(self, off, k):
        if off < 0 or k < 0 or off + k > self.n:
            raise BinErr('a read past the file\'s end (offset %d, %d bytes, the file %d)' % (off, k, self.n))
        self.f.seek(off)
        b = self.f.read(k)
        if len(b) != k:
            raise BinErr('the file was cut short while read')
        return b

    def cstr(self, off, limit):   # a NUL-ended string from off, at most limit bytes, inside the file
        end = min(self.n, off + limit)
        if off < 0 or off >= end:
            raise BinErr('a string outside the file (offset %d)' % off)
        b = self.at(off, end - off)
        z = b.find(b'\0')
        if z < 0:
            raise BinErr('a string with no end (offset %d)' % off)
        return b[:z].decode('utf-8', 'replace')

    def close(self):
        self.f.close()


def probe(path):
    with open(path, 'rb') as f:
        h = f.read(8)
    if h[:4] == b'\x7fELF':
        return 'elf'
    if h[:4] == b'\xcf\xfa\xed\xfe':
        return 'macho'
    if h[:4] in (b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf'):
        return 'macho-other'
    if h[:4] in (b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf') and len(h) == 8 and 0 < struct.unpack('>I', h[4:8])[0] < 64:
        return 'fat'   # a universal file (its count of architectures small: a Java class file has a version there)
    return None


def elf(path):
    f = _F(path)
    try:
        ident = f.at(0, 16)
        if ident[:4] != b'\x7fELF':
            raise BinErr('not an ELF file')
        bits = {1: 32, 2: 64}.get(ident[4])
        little = {1: True, 2: False}.get(ident[5])
        if bits is None or little is None:
            raise BinErr('an ELF file of an unknown class or byte order')
        machine = struct.unpack('<H' if little else '>H', f.at(18, 2))[0]
        out = {'bits': bits, 'little': little, 'machine': machine, 'needed': [], 'soname': None, 'rpath': [], 'runpath': []}
        if bits != 64 or not little:
            return out   # its kind is all a check needs of it: such a file is refused before its links are read
        (e_phoff,) = struct.unpack('<Q', f.at(32, 8))
        e_phentsize, e_phnum = struct.unpack('<HH', f.at(54, 4))
        if e_phnum and e_phentsize < 56:
            raise BinErr('an ELF program header smaller than its form')
        loads, dyn = [], None
        for i in range(e_phnum):
            p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack('<IIQQQQQQ', f.at(e_phoff + i * e_phentsize, 56))
            if p_type == _PT_LOAD:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == _PT_DYNAMIC:
                dyn = (p_offset, p_filesz)
        if dyn is None:
            return out   # linked statically: it needs nothing
        tags = []
        for i in range(dyn[1] // 16):
            tag, val = struct.unpack('<qQ', f.at(dyn[0] + i * 16, 16))
            if tag == _DT_NULL:
                break
            tags.append((tag, val))
        strtab = [v for t, v in tags if t == _DT_STRTAB]
        strsz = [v for t, v in tags if t == _DT_STRSZ]
        if not strtab:
            if any(t in (_DT_NEEDED, _DT_SONAME, _DT_RPATH, _DT_RUNPATH) for t, _ in tags):
                raise BinErr('an ELF dynamic section with names and no string table')
            return out
        base = None
        for va, off, sz in loads:   # the string table's address mapped to its place in the file by the segment holding it
            if va <= strtab[0] < va + sz:
                base = off + (strtab[0] - va)
                break
        if base is None:
            raise BinErr('the ELF string table lies in no loaded segment')
        limit = strsz[0] if strsz else f.n - base

        def s(v):
            if v >= limit:
                raise BinErr('an ELF name outside its string table')
            return f.cstr(base + v, limit - v)
        for t, v in tags:
            if t == _DT_NEEDED:
                out['needed'].append(s(v))
            elif t == _DT_SONAME:
                out['soname'] = s(v)
            elif t == _DT_RPATH:
                out['rpath'] += [x for x in s(v).split(':') if x]
            elif t == _DT_RUNPATH:
                out['runpath'] += [x for x in s(v).split(':') if x]
        return out
    finally:
        f.close()


def macho(path):
    f = _F(path)
    try:
        magic, cpu, _sub, filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack('<IiiIIIII', f.at(0, 32))
        if magic != 0xfeedfacf:
            raise BinErr('not a thin 64-bit little-endian Mach-O file')
        if 32 + sizeofcmds > f.n:
            raise BinErr('the Mach-O load commands run past the file\'s end')
        out = {'cpu': cpu & 0xffffffff, 'filetype': filetype, 'id': None, 'deps': [], 'rpaths': []}
        off, end = 32, 32 + sizeofcmds
        for _ in range(ncmds):
            if off + 8 > end:
                raise BinErr('a Mach-O load command past the commands\' end')
            cmd, size = struct.unpack('<II', f.at(off, 8))
            if size < 8 or off + size > end:
                raise BinErr('a Mach-O load command of a bad size')
            if cmd in _LC_DYLIBS or cmd in (_LC_ID_DYLIB, _LC_RPATH):
                if size < 12:
                    raise BinErr('a Mach-O path command too short')
                (so,) = struct.unpack('<I', f.at(off + 8, 4))
                if so < 12 or so >= size:
                    raise BinErr('a Mach-O path outside its command')
                name = f.cstr(off + so, size - so)
                if cmd == _LC_RPATH:
                    out['rpaths'].append(name)
                elif cmd == _LC_ID_DYLIB:
                    out['id'] = name
                else:
                    out['deps'].append(name)
            off += size
        return out
    finally:
        f.close()
