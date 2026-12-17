"""PE32+ (x86_64 Windows) reader for the lifter, the image descriptor generator and the census.

Addresses are virtual addresses at the preferred image base (ImageBase + RVA), like the Mach-O
reader works with link addresses. read() raises KeyError outside the mapped image, as macho.py does.
"""
import struct
import collections

Section = collections.namedtuple('Section', 'name addr vsize rawoff rawsize flags')
Import = collections.namedtuple('Import', 'slot dll name ordinal delay')   # slot = VA of the IAT entry

SCN_CODE, SCN_EXEC, SCN_READ, SCN_WRITE = 0x20, 0x20000000, 0x40000000, 0x80000000
DIR_EXPORT, DIR_IMPORT, DIR_EXCEPTION, DIR_BASERELOC, DIR_TLS, DIR_LOADCFG, DIR_IAT, DIR_DELAY = 0, 1, 3, 5, 9, 10, 12, 13
UNW_EHANDLER, UNW_UHANDLER, UNW_CHAININFO = 1, 2, 4


def dll_key(name):
    """'KERNEL32.dll' -> 'kernel32' (the name shims and symbols use)."""
    n = name.lower()
    return n[:-4] if n.endswith('.dll') else n


def apiset_host(key):
    """API set contract -> the DLL that implements it when that DLL is a lifted image (the UCRT)."""
    return 'ucrtbase' if key.startswith('api-ms-win-crt-') else key


class PE:
    def __init__(self, path):
        self.path = path
        self.data = d = open(path, 'rb').read()
        if d[:2] != b'MZ':
            raise ValueError('not an MZ file')
        pe = struct.unpack_from('<I', d, 0x3c)[0]
        if d[pe:pe + 4] != b'PE\0\0':
            raise ValueError('no PE signature')
        machine, nsect, _, _, _, opt_size, self.characteristics = struct.unpack_from('<HHIIIHH', d, pe + 4)
        if machine != 0x8664:
            raise ValueError(f'machine {machine:#x} is not x86_64')
        o = pe + 24
        if struct.unpack_from('<H', d, o)[0] != 0x20b:
            raise ValueError('not PE32+')
        self.entry_rva = struct.unpack_from('<I', d, o + 16)[0]
        self.base = struct.unpack_from('<Q', d, o + 24)[0]
        self.sect_align, self.file_align = struct.unpack_from('<II', d, o + 32)
        self.size_of_image, self.size_of_headers = struct.unpack_from('<II', d, o + 56)
        self.subsystem, self.dll_characteristics = struct.unpack_from('<HH', d, o + 68)
        self.stack_reserve, self.stack_commit = struct.unpack_from('<QQ', d, o + 72)
        ndir = struct.unpack_from('<I', d, o + 108)[0]
        self.dirs = [struct.unpack_from('<II', d, o + 112 + 8 * k) for k in range(min(ndir, 16))]
        self.dirs += [(0, 0)] * (16 - len(self.dirs))
        so = o + opt_size
        self.sections = []
        for k in range(nsect):
            name, vsize, va, rawsize, rawoff = struct.unpack_from('<8sIIII', d, so + 40 * k)
            flags = struct.unpack_from('<I', d, so + 40 * k + 36)[0]
            self.sections.append(Section(name.rstrip(b'\0').decode('latin1'), self.base + va, vsize, rawoff, rawsize, flags))
        self.entry = self.base + self.entry_rva if self.entry_rva else 0
        self.imports = self._imports() + self._delay_imports()
        self.slot2imp = {i.slot: i for i in self.imports}
        self.exports = self._exports()
        self.relocs = self._relocs()
        self.pdata = self._pdata()
        self.tls = self._tls()

    # ---- raw access
    def rva(self, rva, size):
        return self.read(self.base + rva, size)

    def read(self, addr, size):
        if self.base <= addr and addr + size <= self.base + self.size_of_headers:
            off = addr - self.base
            return self.data[off:off + size]
        for s in self.sections:
            span = max(s.vsize, s.rawsize)
            if s.addr <= addr and addr + size <= s.addr + span:
                off = addr - s.addr
                raw = self.data[s.rawoff + off:s.rawoff + min(off + size, s.rawsize)] if off < s.rawsize else b''
                return raw + b'\0' * (size - len(raw))
        raise KeyError(f'{addr:#x}+{size} outside the image')

    def u32(self, addr):
        return struct.unpack('<I', self.read(addr, 4))[0]

    def u64(self, addr):
        return struct.unpack('<Q', self.read(addr, 8))[0]

    def cstr(self, addr, limit=4096):
        out = bytearray()
        while len(out) < limit:
            b = self.read(addr + len(out), 1)
            if b == b'\0':
                break
            out += b
        return out.decode('latin1')

    def section_of(self, addr):
        for s in self.sections:
            if s.addr <= addr < s.addr + max(s.vsize, s.rawsize):
                return s
        return None

    def code_sections(self):
        return [s for s in self.sections if s.flags & SCN_EXEC]

    # ---- directories
    def _imports(self):
        rva, size = self.dirs[DIR_IMPORT]
        out = []
        if not rva:
            return out
        a = self.base + rva
        while True:
            ilt, _, _, name_rva, iat = struct.unpack('<IIIII', self.read(a, 20))
            if not name_rva and not iat:
                break
            dll = dll_key(self.cstr(self.base + name_rva))
            out += self._thunks(dll, ilt or iat, iat, False)
            a += 20
        return out

    def _thunks(self, dll, names_rva, iat_rva, delay):
        out = []
        k = 0
        while True:
            e = self.u64(self.base + names_rva + 8 * k)
            if not e:
                break
            slot = self.base + iat_rva + 8 * k
            if e >> 63:
                out.append(Import(slot, dll, None, e & 0xffff, delay))
            else:
                out.append(Import(slot, dll, self.cstr(self.base + (e & 0x7fffffff) + 2), None, delay))
            k += 1
        return out

    def _delay_imports(self):
        rva, size = self.dirs[DIR_DELAY]
        out = []
        if not rva:
            return out
        a = self.base + rva
        while True:
            attrs, name, hmod, iat, int_, bound, unload, ts = struct.unpack('<8I', self.read(a, 32))
            if not name:
                break
            if not attrs & 1:   # pre-VC7 delay descriptors hold VAs
                name, iat, int_ = name - self.base, iat - self.base, int_ - self.base
            out += self._thunks(dll_key(self.cstr(self.base + name)), int_, iat, True)
            a += 32
        return out

    def _exports(self):
        rva, size = self.dirs[DIR_EXPORT]
        out = {}
        if not rva:
            return out
        e = self.rva(rva, 40)
        nfun, nname, afun, aname, aord = struct.unpack_from('<IIIII', e, 20)
        base_ord = struct.unpack_from('<I', e, 16)[0]
        funcs = [self.u32(self.base + afun + 4 * k) for k in range(nfun)]
        for k in range(nname):
            n = self.cstr(self.base + self.u32(self.base + aname + 4 * k))
            o = struct.unpack('<H', self.rva(aord + 2 * k, 2))[0]
            f = funcs[o]
            if rva <= f < rva + size:
                continue      # forwarder string, not code
            out[n] = self.base + f
        for k, f in enumerate(funcs):
            if f and not (rva <= f < rva + size):
                out.setdefault(f'#{base_ord + k}', self.base + f)
        return out

    def _relocs(self):
        """VAs of every DIR64 base relocation (absolute pointers the loader rebases)."""
        rva, size = self.dirs[DIR_BASERELOC]
        out = []
        p, end = rva, rva + size
        while p + 8 <= end:
            page, bsize = struct.unpack('<II', self.rva(p, 8))
            if bsize < 8:
                break
            ents = self.rva(p + 8, bsize - 8)
            for k in range(0, len(ents) - 1, 2):
                v = struct.unpack_from('<H', ents, k)[0]
                t, off = v >> 12, v & 0xfff
                if t == 10:
                    out.append(self.base + page + off)
                elif t != 0:
                    raise ValueError(f'relocation type {t} at {page + off:#x}')
            p += bsize
        return out

    def _pdata(self):
        """RUNTIME_FUNCTION entries: (begin VA, end VA, unwind info VA, unwind flags)."""
        rva, size = self.dirs[DIR_EXCEPTION]
        out = []
        for k in range(size // 12):
            b, e, u = struct.unpack('<III', self.rva(rva + 12 * k, 12))
            if not b:
                continue
            flags = self.rva(u & ~1, 1)[0] >> 3 if not u & 1 else 0
            out.append((self.base + b, self.base + e, self.base + (u & ~1), flags))
        return out

    def chain_parent(self, unwind_va):
        """Begin VA of the RUNTIME_FUNCTION that chained unwind info continues (None if not chained).
        The parent entry follows the unwind code array (padded to an even count)."""
        hdr = self.read(unwind_va, 4)
        if not (hdr[0] >> 3) & UNW_CHAININFO:
            return None
        off = 4 + 2 * ((hdr[2] + 1) & ~1)
        b = struct.unpack('<I', self.read(unwind_va + off, 4))[0]
        return self.base + b

    def _tls(self):
        rva, size = self.dirs[DIR_TLS]
        if not rva:
            return None
        start, end, index, callbacks, zero_fill, chars = struct.unpack('<QQQQII', self.rva(rva, 40))
        cbs = []
        if callbacks:
            a = callbacks
            while True:
                v = self.u64(a)
                if not v:
                    break
                cbs.append(v)
                a += 8
        return {'start': start, 'end': end, 'index': index, 'callbacks': cbs, 'zero_fill': zero_fill}

    def function_starts(self):
        """Function entries known without disassembly: .pdata begins (non-leaf functions and their
        chained fragments), the entry point, exports, TLS callbacks. Leaf functions have no .pdata
        entry; direct calls and relocated pointers into code (vtables, callbacks) find those."""
        st = {b for b, e, u, f in self.pdata}
        if self.entry:
            st.add(self.entry)
        st |= set(self.exports.values())
        if self.tls:
            st |= set(self.tls['callbacks'])
        return st

    def code_pointers(self):
        """Targets of relocated 64-bit pointers that land in executable sections (vtables, function
        pointer tables, callbacks): function entries in practice, except for the rare pointer into
        the middle of a function (the lifter checks each against the decoded instruction grid)."""
        lo_hi = [(s.addr, s.addr + max(s.vsize, s.rawsize)) for s in self.code_sections()]
        out = set()
        for r in self.relocs:
            try:
                v = self.u64(r)
            except KeyError:
                continue
            if any(lo <= v < hi for lo, hi in lo_hi):
                out.add(v)
        return out


if __name__ == '__main__':
    import sys
    p = PE(sys.argv[1])
    print(f'base {p.base:#x} entry {p.entry:#x} image {p.size_of_image:#x} subsystem {p.subsystem}')
    for s in p.sections:
        print(f'  {s.name:8} {s.addr:#x} vsize {s.vsize:#x} raw {s.rawsize:#x} flags {s.flags:#x}')
    print(f'pdata {len(p.pdata)}, relocs {len(p.relocs)}, exports {len(p.exports)}, tls {p.tls}')
    by = collections.defaultdict(list)
    for i in p.imports:
        by[i.dll].append(i.name or f'#{i.ordinal}')
    for dll, names in by.items():
        print(f'{dll}: {len(names)}')
