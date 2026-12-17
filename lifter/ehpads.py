"""Landing pads of MSVC x64 exception handling (docs/EH_DESIGN.md section 8), without symbols.

scan(img) -> (pads, census, entries, guarded): pads = {pad VA: kind}, every address the runtime's
unwinder can transfer control to inside a lifted function (entries: code only EH data names; guarded:
the [begin, end) ranges of __try blocks with an __except):
  - FH4 catch continuations (HandlerType4 continuation addresses)
  - addresses a catch funclet returns (`lea rax,[rip+X]` in the funclet: FH3 always, FH4 with more
    than two continuations)
  - SEH __except bodies (scope record JumpTarget)
  - _local_unwind targets (the `lea rdx,[rip+X]` before the call)
  - setjmp return addresses (longjmp lands there)
Language handlers are classified by the shape of their handler data (FH3 FuncInfo magic, scope
table, FH4 FuncInfo4), or by import name when the CRT is a DLL. Over-approximation only adds block
leaders; a missed pad is a clean fatal at run time ("no lifted frame claimed landing pad").
Reference prototype: docs/eh/tests/ehscan.py.
"""
import bisect
import collections
import struct

import iced_x86 as ix

NEG_LEN = [1, 2, 1, 3, 1, 2, 1, 4, 1, 2, 1, 3, 1, 2, 1, 5]
SHIFT = [25, 18, 25, 11, 25, 18, 25, 4, 25, 18, 25, 11, 25, 18, 25, 0]
HANDLER_NAMES = {'__CxxFrameHandler4': 'fh4', '__GSHandlerCheck_EH4': 'fh4',
                 '__CxxFrameHandler3': 'fh3', '__CxxFrameHandler2': 'fh3', '__CxxFrameHandler': 'fh3',
                 '__GSHandlerCheck_EH': 'fh3',
                 '__C_specific_handler': 'seh', '__GSHandlerCheck_SEH': 'seh', '_C_specific_handler': 'seh'}
IMP_LU = {'_local_unwind'}
IMP_SJ = {'_setjmp', '_setjmpex', '__intrinsic_setjmp', '__intrinsic_setjmpex', 'setjmp'}
# static CRT routines found by their code
SIG_LU = bytes.fromhex('4889542410 48894c2408 4883ec28 4533c9 4533c0')   # _local_unwind
SIG_SJ = bytes.fromhex('488911 48895908 48896918')                      # __intrinsic_setjmp(ex)


def unwind_info(m, va):
    """-> (flags, handler VA or 0, handler data VA or 0, chain parent begin VA or None)."""
    b0, _prolog, count, _fr = m.read(va, 4)
    flags = b0 >> 3
    p = va + 4 + 2 * ((count + 1) & ~1)
    if flags & 4:
        return flags, 0, 0, m.base + m.u32(p)
    if flags & 3:
        return flags, m.base + m.u32(p), p + 4, None
    return flags, 0, 0, None


class Buf:
    def __init__(self, m, va):
        self.m, self.va = m, va

    def u8(self):
        v = self.m.read(self.va, 1)[0]
        self.va += 1
        return v

    def i32(self):
        v = struct.unpack('<i', self.m.read(self.va, 4))[0]
        self.va += 4
        return v

    def cint(self):
        """Compressed unsigned (ehdata4_export.h ReadUnsigned): length in the low 4 bits of the first
        byte; the value is the 4 bytes that END at the last byte of the encoding, shifted."""
        b0 = self.m.read(self.va, 1)[0]
        n = NEG_LEN[b0 & 15]
        raw = self.m.read(self.va + n - 4, 4) if n >= 4 else (b'\0' * (4 - n) + self.m.read(self.va, n))
        self.va += n
        return struct.unpack('<I', raw)[0] >> SHIFT[b0 & 15]


def fh4_decode(m, data_va, func_begin):
    fi = m.base + m.u32(data_va)
    sec = m.section_of(fi)
    if sec is None or sec.flags & 0x20000000 or fi - m.base < m.size_of_headers:
        raise ValueError('FuncInfo4 not in a data section')
    b = Buf(m, fi)
    hdr = b.u8()
    if hdr & 0x80:
        raise ValueError('reserved bit')
    if hdr & 4:
        b.cint()
    actions = []
    if hdr & 8:
        ub = Buf(m, m.base + b.i32())
        n = ub.cint()
        if n > 100000:
            raise ValueError('unwind map count')
        for _ in range(n):
            t = ub.cint() & 3
            if t in (1, 2):              # destructor with object / pointer to object
                actions.append(m.base + ub.i32())
                ub.cint()
            elif t == 3:                 # RVA of an unwind funclet
                actions.append(m.base + ub.i32())
    try_rva = b.i32() if hdr & 16 else 0
    ip2state = b.i32()
    if ip2state and not hdr & 2:
        ib = Buf(m, m.base + ip2state)
        n = ib.cint()
        if n > 100000:
            raise ValueError('ip map count')
        ip = 0
        for _ in range(n):
            ip += ib.cint()
            st = ib.cint()
            if ip > 0x4000000 or st > 100000:
                raise ValueError('ip map entry')
    tries = []
    if try_rva:
        t = Buf(m, m.base + try_rva)
        n = t.cint()
        if n > 4096:
            raise ValueError('try count')
        for _ in range(n):
            t.cint(); t.cint(); t.cint()
            hb = Buf(m, m.base + t.i32())
            hn = hb.cint()
            if hn > 4096:
                raise ValueError('handler count')
            hs = []
            for _ in range(hn):
                hh = hb.u8()
                if hh & 1:
                    hb.cint()
                if hh & 2:
                    hb.i32()
                if hh & 4:
                    hb.cint()
                handler = m.base + hb.i32()
                nc = (hh >> 4) & 3
                if nc == 3:
                    raise ValueError('continuation count')
                cont = [m.base + hb.i32() if hh & 8 else func_begin + hb.cint() for _ in range(nc)]
                hs.append((handler, cont))
            tries.append(hs)
    return tries, actions


def fh3_decode(m, data_va):
    fi = m.base + m.u32(data_va)
    magic, max_state, p_unwind, ntry, p_try = struct.unpack('<IiIII', m.read(fi, 20))
    if magic & 0x1fffffff not in (0x19930520, 0x19930521, 0x19930522):
        raise ValueError('magic')
    if ntry > 4096 or not 0 <= max_state <= 100000:
        raise ValueError('try count')
    actions = []
    for k in range(max_state):           # UnwindMapEntry {toState, action RVA}
        a = struct.unpack('<i', m.read(m.base + p_unwind + 8 * k + 4, 4))[0]
        if a:
            actions.append(m.base + a)
    tries = []
    for k in range(ntry):
        _lo, _hi, _ch, nc, harr = struct.unpack('<iiiiI', m.read(m.base + p_try + 20 * k, 20))
        if not 0 <= nc <= 4096:
            raise ValueError('catch count')
        tries.append([(m.base + struct.unpack('<IIiII', m.read(m.base + harr + 20 * j, 20))[3], [])
                      for j in range(nc)])
    return tries, actions


def scope_decode(m, data_va, in_code):
    n = m.u32(data_va)
    if not 0 < n < 4096:
        raise ValueError('count')
    recs = []
    for k in range(n):
        b, e, h, j = struct.unpack('<IIII', m.read(data_va + 4 + 16 * k, 16))
        b, e = m.base + b, m.base + e
        if not (b <= e and in_code(b) and in_code(e - 1 if e > b else e)):
            raise ValueError('range')
        if h > 1 and not in_code(m.base + h):
            raise ValueError('handler')
        if j and not in_code(m.base + j):
            raise ValueError('target')
        recs.append((b, e, h, m.base + j if j else 0))
    return recs


def _decode(img, lo, hi):
    """Linear sweep of [lo, hi): MSVC x64 keeps jump tables out of .text, so this is exact for
    .pdata functions."""
    o0, o1 = lo - img.text.addr, hi - img.text.addr
    if o0 < 0 or o1 > len(img.code) or o0 >= o1:
        return []
    d = ix.Decoder(64, img.code[o0:o1], ip=lo)
    return list(d)


def scan(img):
    m = img.m
    census = collections.Counter()
    pads = {}
    ents = sorted((b, e, u) for b, e, u, f in m.pdata)
    begins = [b for b, e, u in ents]

    def entry_of(a):
        k = bisect.bisect_right(begins, a) - 1
        return ents[k] if k >= 0 and ents[k][0] <= a < ents[k][1] else None

    # language handlers and the functions using them
    by_handler = collections.defaultdict(list)
    chained = set()
    for b, e, u in ents:
        try:
            flags, h, data, parent = unwind_info(m, u)
        except KeyError:
            continue
        if parent is not None:
            chained.add(b)
        if h:
            by_handler[h].append((b, e, data))
    names = {}
    for h in by_handler:
        sym = img.stubs.get(h)
        if sym:
            names[h] = sym.split('!', 1)[1]
    kinds = {}
    for h, fs in by_handler.items():
        kind = HANDLER_NAMES.get(names.get(h, ''))
        if kind is None:
            score = collections.Counter()
            for b, e, data in fs:
                for k, fn in (('fh3', lambda: fh3_decode(m, data)),
                              ('seh', lambda: scope_decode(m, data, img.in_code)),
                              ('fh4', lambda: fh4_decode(m, data, b))):
                    try:
                        fn()
                        score[k] += 1
                    except (ValueError, KeyError, struct.error, IndexError):
                        pass
            kind = next((k for k in ('fh3', 'seh', 'fh4') if score[k] == len(fs)), 'other')
            if kind == 'other' and len(fs) >= 4:   # a real handler that missed by a few functions is worth seeing
                census[f'handler {h:#x} unclassified, used by {len(fs)}: shape matches '
                       + ', '.join(f'{k} {score[k]}' for k in ('fh3', 'seh', 'fh4'))] = 1
        kinds[h] = kind
        census[f'handlers {kind}'] += 1

    def add(pad, kind):
        if not img.in_code(pad):
            census[f'pad outside code ({kind})'] += 1
            return
        ent = entry_of(pad)
        if ent and ent[0] in chained and ent[0] in img.pdata_end:   # merged fragments are not in pdata_end
            census['pads inside a non-contiguous fragment'] += 1
        pads.setdefault(pad, kind)

    funclets = set()
    guarded = []     # __try ranges (scope records): hardware faults there become exceptions
    entries = {}     # code reached only through RVAs in EH data: must be lifted functions
    for h in by_handler:
        entries.setdefault(h, 'language handler')
    for h, fs in by_handler.items():
        kind = kinds[h]
        for b, e, data in fs:
            try:
                if kind == 'seh':
                    for rb, re_, rh, rj in scope_decode(m, data, img.in_code):
                        if rj:
                            guarded.append((rb, re_))
                            add(rj, 'seh except')
                        if rh > 1:
                            entries.setdefault(m.base + rh, 'seh filter/finally')
                elif kind in ('fh4', 'fh3'):
                    tries, actions = fh4_decode(m, data, b) if kind == 'fh4' else fh3_decode(m, data)
                    for a in actions:
                        entries.setdefault(a, 'unwind action')
                    for hs in tries:
                        for handler, cont in hs:
                            funclets.add(handler)
                            for ca in cont:
                                add(ca, 'fh4 continuation')
            except (ValueError, KeyError, struct.error, IndexError):
                census[f'undecodable {kind} data'] += 1
    # catch funclets: every `lea rax,[rip+X]` with X in code is a continuation
    for fb in funclets:
        ent = entry_of(fb)
        if not ent or ent[0] != fb:
            census['catch funclet without its own .pdata entry'] += 1
            continue
        for i in _decode(img, fb, ent[1]):
            if i.mnemonic == ix.Mnemonic.LEA and i.op0_register == ix.Register.RAX and i.is_ip_rel_memory_operand:
                if img.in_code(i.ip_rel_memory_address):
                    add(i.ip_rel_memory_address, 'funclet return')
    census['catch funclets'] = len(funclets)
    for fb in funclets:
        entries.setdefault(fb, 'catch funclet')
    for a, k in throw_info_functions(img).items():
        entries.setdefault(a, k)
    # _local_unwind and setjmp: routines by code (static CRT) or import name (CRT DLL)
    lu, sj = set(), set()
    for sig, dst in ((SIG_LU, lu), (SIG_SJ, sj)):
        k = img.code.find(sig)
        while k >= 0:
            if img.in_code(img.text.addr + k):
                dst.add(img.text.addr + k)
            k = img.code.find(sig, k + 1)
    for t, sym in img.stubs.items():
        nm = sym.split('!', 1)[1]
        if nm in IMP_LU:
            lu.add(t)
        elif nm in IMP_SJ:
            sj.add(t)
    slots_lu = {i.slot for i in m.imports if i.name in IMP_LU}
    slots_sj = {i.slot for i in m.imports if i.name in IMP_SJ}
    census['_local_unwind routines'] = len(lu) + len(slots_lu)
    census['setjmp routines'] = len(sj) + len(slots_sj)
    if lu or sj or slots_lu or slots_sj:
        for b, e, u in ents:
            ins = _decode(img, b, e)
            for n, i in enumerate(ins):
                if i.flow_control != ix.FlowControl.CALL and i.flow_control != ix.FlowControl.INDIRECT_CALL:
                    continue
                if i.flow_control == ix.FlowControl.CALL:
                    t = i.near_branch_target
                    kind = 'lu' if t in lu else 'sj' if t in sj else None
                elif i.is_ip_rel_memory_operand:
                    s = i.ip_rel_memory_address
                    kind = 'lu' if s in slots_lu else 'sj' if s in slots_sj else None
                else:
                    kind = None
                if kind == 'sj':
                    add(i.next_ip, 'setjmp return')
                elif kind == 'lu':
                    for p in reversed(ins[max(0, n - 8):n]):
                        if p.ip < i.ip - 24:
                            break
                        if p.mnemonic == ix.Mnemonic.LEA and p.op0_register == ix.Register.RDX and p.is_ip_rel_memory_operand:
                            add(p.ip_rel_memory_address, 'local unwind target')
                            break
                    else:
                        census['_local_unwind call without a lea rdx'] += 1
    for k in collections.Counter(pads.values()).items():
        census[f'pads {k[0]}'] = k[1]
    entries = {a: k for a, k in entries.items() if img.in_code(a)}
    for k in collections.Counter(entries.values()).items():
        census[f'entries {k[0]}'] = k[1]
    census['guarded __try ranges'] = len(guarded)
    return pads, census, entries, sorted(set(guarded))


def throw_info_functions(img):
    """Destructors and copy constructors of thrown types: ThrowInfo.pmfnUnwind and
    CatchableType.copyFunction (image-relative, so no relocation names them). Found by shape in the
    data sections: CatchableType = {properties, pType -> TypeDescriptor ("." name at +16),
    PMD {mdisp, pdisp, vdisp}, sizeOrOffset, copyFunction}; ThrowInfo = {attributes, pmfnUnwind,
    pForwardCompat, pCatchableTypeArray -> {count, CatchableType RVAs}}."""
    m = img.m
    out = {}
    data = [s for s in m.sections if not s.flags & 0x20000000 and s.flags & 0x40000000]   # readable, not code
    lo_img, hi_img = m.base, m.base + m.size_of_image

    def rva_ok(r):
        return 0 < r < m.size_of_image

    def type_desc(r):
        try:
            nm = m.read(m.base + r + 16, 2)
        except KeyError:
            return False
        return nm[:1] == b'.' and 0x21 <= nm[1] < 0x7f

    def catchable(r):
        try:
            props, ptype, mdisp, pdisp, vdisp, size, copyf = struct.unpack('<IIiiiiI', m.read(m.base + r, 28))
        except KeyError:
            return None
        if props > 0x1f or not rva_ok(ptype) or not type_desc(ptype) or size < 0 or size > 0x1000000:
            return None
        if copyf and not img.in_code(m.base + copyf):
            return None
        return copyf
    for sct in data:
        raw = m.read(sct.addr, max(sct.vsize, sct.rawsize))
        for o in range(0, len(raw) - 16, 4):
            attr, unwind, fwd, cta = struct.unpack_from('<IIII', raw, o)
            if attr > 0x1f or not rva_ok(cta) or fwd:
                continue
            if unwind and not img.in_code(m.base + unwind):
                continue
            try:
                n = m.u32(m.base + cta)
                if not 0 < n <= 64:
                    continue
                cts = struct.unpack(f'<{n}I', m.read(m.base + cta + 4, 4 * n))
            except KeyError:
                continue
            copies = [catchable(r) if rva_ok(r) else None for r in cts]
            if any(cp is None for cp in copies):
                continue
            if unwind:
                out.setdefault(m.base + unwind, 'thrown type destructor')
            for cp in copies:
                if cp:
                    out.setdefault(m.base + cp, 'thrown type copy')
    return out
