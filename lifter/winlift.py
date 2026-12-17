"""x86_64 Windows PE -> C++ lifter (mxwin). Forked from the Mad Max Mach-O lifter (D:\\MadMaxPort\\lifter\\lift.py):
the instruction emitter is shared in spirit; the image model is PE (.pdata, base relocations, IAT imports,
MSVC RVA jump tables).

usage: python -I winlift.py <exe/dll> <outdir> [--only ADDR,ADDR..] [--per-file N] [--tag T]
Writes outdir/f_XXXX.cpp files, funcs.h, table.cpp, imports.txt and lift_report.txt.
Imports become calls to I_<dll>_<name>(Cpu *) (rt/shims, rt/win64.h).
"""
import sys, os, re, collections, struct, bisect, types
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe import PE, UNW_CHAININFO
import ehpads
import iced_x86 as ix

R, OK, M = ix.Register, ix.OpKind, ix.Mnemonic
RE = ix.RegisterExt
# per-image settings (main(): --tag / --guest-syms). The game keeps TAG '' so its names stay F_<addr>.
BASE = 0x140000000      # preferred image base (main(): from the PE header)
TAG = ''                # name prefix for F_ functions, e.g. 'cxx_'
GBV = 'rt_gb'           # host base variable of this image
GUARDED = []            # __try ranges with an __except (ehpads): hardware faults there raise exceptions
GUEST = set()           # imported symbols another lifted image defines: called through the GOT
CFSTR = (0, 0)          # __cfstring section range of the image
MNAME = {v: k for k, v in M.__dict__.items() if not k.startswith('_') and isinstance(v, int)}
FL_OF, FL_SF, FL_ZF, FL_AF, FL_CF, FL_PF = 1, 2, 4, 8, 16, 32
FL_ALL = 63
FLNAME = {FL_OF: 'of', FL_SF: 'sf', FL_ZF: 'zf', FL_AF: 'af', FL_CF: 'cf', FL_PF: 'pf'}
GPR = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
U = {1: 'uint8_t', 2: 'uint16_t', 4: 'uint32_t', 8: 'uint64_t', 16: 'u128'}
S = {1: 'int8_t', 2: 'int16_t', 4: 'int32_t', 8: 'int64_t', 16: 'i128'}
MASK = {1: '0xffull', 2: '0xffffull', 4: '0xffffffffull', 8: '0xffffffffffffffffull'}
NORETURN = {'_abort', '_exit', '__exit', '___cxa_throw', '___cxa_rethrow', '___stack_chk_fail', '__Unwind_Resume',
            '___assert_rtn', '_objc_exception_throw', '_longjmp', '_siglongjmp', '_pthread_exit', '___cxa_bad_cast',
            '___cxa_bad_typeid', '__ZSt9terminatev', '___cxa_pure_virtual', '__ZSt17__throw_bad_allocv',
            # Windows imports (symbol = <dll>!<name>)
            'kernel32!ExitProcess', 'kernel32!ExitThread', 'kernel32!FatalExit', 'kernel32!FatalAppExitA',
            'kernel32!FatalAppExitW', 'kernel32!RaiseFailFastException', 'ntdll!RtlExitUserProcess',
            'ntdll!RtlExitUserThread', 'vcruntime140!_CxxThrowException', 'ucrtbase!abort', 'ucrtbase!exit',
            'ucrtbase!_exit', 'ucrtbase!quick_exit', 'ucrtbase!_invalid_parameter_noinfo_noreturn',
            'api-ms-win-crt-runtime-l1-1-0!abort', 'api-ms-win-crt-runtime-l1-1-0!exit',
            'api-ms-win-crt-runtime-l1-1-0!_exit', 'api-ms-win-crt-runtime-l1-1-0!_invalid_parameter_noinfo_noreturn',
            'api-ms-win-crt-runtime-l1-1-0!quick_exit'}
CC = {  # condition code -> C expression over flag locals
    ix.ConditionCode.O: 'of', ix.ConditionCode.NO: '!of', ix.ConditionCode.B: 'cf', ix.ConditionCode.AE: '!cf',
    ix.ConditionCode.E: 'zf', ix.ConditionCode.NE: '!zf', ix.ConditionCode.BE: '(cf|zf)', ix.ConditionCode.A: '(!cf&&!zf)',
    ix.ConditionCode.S: 'sf', ix.ConditionCode.NS: '!sf', ix.ConditionCode.P: 'pf', ix.ConditionCode.NP: '!pf',
    ix.ConditionCode.L: '(sf!=of)', ix.ConditionCode.GE: '(sf==of)', ix.ConditionCode.LE: '(zf||(sf!=of))',
    ix.ConditionCode.G: '(!zf&&(sf==of))'}
HIGH8 = {R.AH: 0, R.CH: 1, R.DH: 2, R.BH: 3}


def flags_of(mask):
    return [FLNAME[b] for b in (FL_CF, FL_PF, FL_AF, FL_ZF, FL_SF, FL_OF) if mask & b]


def fl_mask(ix_bits):
    # iced RflagsBits: OF=1 SF=2 ZF=4 AF=8 CF=16 PF=32 DF=64 -> same low bits
    return ix_bits & FL_ALL


class Unimpl(Exception):
    pass


# ----------------------------------------------------------------------------------------- analysis
class Image:
    """A PE image as the analysis sees it. Attribute names follow the Mach-O lifter: text (code range
    over every executable section), stubs (import thunk address -> symbol: `jmp [rip+IAT]`), slot2sym
    (IAT/delay-IAT slot -> symbol), starts (known function entries)."""
    def __init__(self, path):
        self.m = m = PE(path)
        cs = m.code_sections()
        lo = min(s.addr for s in cs)
        hi = max(s.addr + max(s.vsize, s.rawsize) for s in cs)
        self.text = types.SimpleNamespace(addr=lo, size=hi - lo)
        # code is only inside an executable section: with several, the data between them is not code
        self.exec_ranges = sorted((s.addr, s.addr + max(s.vsize, s.rawsize)) for s in cs)
        code = bytearray(hi - lo)
        for sct in cs:
            n = max(sct.vsize, sct.rawsize)
            code[sct.addr - lo:sct.addr - lo + n] = m.read(sct.addr, n)
        self.code = bytes(code)
        self.slot2sym = {i.slot: f'{i.dll}!{i.name if i.name else "#%d" % i.ordinal}' for i in m.imports}
        self.stubs = self._thunks()
        self.stub_range = (0, 0)
        # function ranges from .pdata. MSVC gives separate prolog regions of one function their own
        # RUNTIME_FUNCTION with chained unwind info; a chained fragment contiguous with the function it
        # continues is merged into that function (not a start: no cut, flags and jump tables stay
        # inside one lifted function). Non-contiguous fragments (PGO cold chunks) stay separate.
        by_begin = {}
        for b_, e_, u_, f_ in m.pdata:
            by_begin.setdefault(b_, (e_, u_, f_))

        def primary(b, depth=0):
            e_, u_, f_ = by_begin[b]
            if f_ & UNW_CHAININFO and depth < 32:
                try:
                    p = m.chain_parent(u_)
                except KeyError:
                    p = None
                if p in by_begin and p != b:
                    return primary(p, depth + 1)
            return b
        groups = collections.defaultdict(list)
        for b_, (e_, u_, f_) in by_begin.items():
            groups[primary(b_)].append((b_, e_))
        merged = set()
        self.pdata_end = {}
        for p, rs in groups.items():
            end = by_begin[p][0]
            for b_, e_ in sorted(rs):
                if p < b_ <= end:
                    end = max(end, e_)
                    merged.add(b_)
            self.pdata_end[p] = end
        for b_, (e_, u_, f_) in by_begin.items():
            if b_ not in merged and b_ not in self.pdata_end:
                self.pdata_end[b_] = e_
        self.chain_merged = len(merged)
        self.chain_separate = sum(1 for b_, (e_, u_, f_) in by_begin.items() if f_ & UNW_CHAININFO and b_ not in merged)
        # the rest of a function's chained entries (not contiguous with it): extra ranges of its lifted function
        self.fragments = collections.defaultdict(list)
        for p, rs in groups.items():
            for b_, e_ in rs:
                if b_ != p and b_ not in merged:
                    self.fragments[p].append((b_, e_))
        frag_begins = {b_ for rs in self.fragments.values() for b_, e_ in rs}
        self.pranges = sorted(self.pdata_end.items())
        starts = set(m.function_starts()) - merged - frag_begins
        self.code_ptrs = 0
        for v in m.code_pointers():
            if v in frag_begins:
                continue
            if v in starts or not self.inside_pdata(v):
                if v not in starts:
                    self.code_ptrs += 1
                starts.add(v)
        starts -= set(self.stubs)
        self.starts = sorted(a for a in starts if self.in_code(a))

    def in_code(self, a):
        k = bisect.bisect_right(self.exec_ranges, (a, 1 << 64)) - 1
        return k >= 0 and self.exec_ranges[k][0] <= a < self.exec_ranges[k][1]

    def section_end(self, a):
        k = bisect.bisect_right(self.exec_ranges, (a, 1 << 64)) - 1
        return self.exec_ranges[k][1] if k >= 0 and a < self.exec_ranges[k][1] else a

    def inside_pdata(self, a):
        """True when a lies strictly inside a .pdata function range (not at its start)."""
        k = bisect.bisect_right(self.pranges, (a, 1 << 64)) - 1
        return k >= 0 and self.pranges[k][0] < a < self.pranges[k][1]

    def _thunks(self):
        """Import thunks: `jmp qword [rip+disp32]` through an IAT slot, reached by direct calls/jumps.
        Found from every rel32 call/jmp target in the code (a stray E8/E9 inside another instruction
        can only add a real thunk, never a wrong one: the target bytes are checked)."""
        out = {}
        code, lo = self.code, self.text.addr
        n = len(code)
        cand = set()
        for op in (0xE8, 0xE9):
            k = code.find(bytes([op]))
            while k >= 0:
                if k + 5 <= n:
                    t = lo + k + 5 + struct.unpack_from('<i', code, k + 1)[0]
                    if lo <= t < lo + n - 6 and self.in_code(t) and self.in_code(lo + k):
                        cand.add(t)
                k = code.find(bytes([op]), k + 1)
        for t in cand:
            o = t - lo
            if code[o] == 0xFF and code[o + 1] == 0x25:
                slot = t + 6 + struct.unpack_from('<i', code, o + 2)[0]
                if slot in self.slot2sym:
                    out[t] = self.slot2sym[slot]
        return out

    def decode_at(self, addr, end):
        off = addr - self.text.addr
        d = ix.Decoder(64, self.code[off:end - self.text.addr], ip=addr)
        return d


class Func:
    def __init__(self, img, start, end, fragments=()):
        self.img, self.start, self.end = img, start, end
        # address ranges: the function itself, then its non-contiguous chained fragments (PGO / LTCG
        # cold code): one lifted function, so flags, jump tables and landing pads cross the split
        self.ranges = [(start, end)] + sorted(fragments)
        self.ins = {}            # addr -> Instruction
        self.tables = {}         # jmp addr -> [targets]
        self.extra_entries = set()
        self.landing = []        # landing pads (from the LSDA): entered by the exception unwinder
        self.outside_jumps = set()
        self.table_outside = set()   # bounded jump table targets in other functions: tail calls
        self.notes = []

    def inside(self, a):
        for lo, hi in self.ranges:
            if lo <= a < hi:
                return True
        return False

    def range_end(self, a):
        for lo, hi in self.ranges:
            if lo <= a < hi:
                return hi
        return self.end

    def _decode_from(self, addr):
        if addr in self.ins:
            return
        for i in self.img.decode_at(addr, self.range_end(addr)):
            if i.ip in self.ins:
                break
            self.ins[i.ip] = i
            if i.is_invalid:
                break
            fc = i.flow_control
            if fc in (ix.FlowControl.RETURN, ix.FlowControl.UNCONDITIONAL_BRANCH, ix.FlowControl.INDIRECT_BRANCH,
                      ix.FlowControl.INTERRUPT, ix.FlowControl.EXCEPTION):
                break
            if i.mnemonic in (M.UD2, M.HLT, M.INT3):
                break
            if fc in (ix.FlowControl.CALL, ix.FlowControl.INDIRECT_CALL) and self.call_noreturn(i):
                break

    def call_noreturn(self, i):
        if i.flow_control == ix.FlowControl.INDIRECT_CALL:
            if i.op0_kind == OK.MEMORY and i.is_ip_rel_memory_operand:
                return self.img.slot2sym.get(i.ip_rel_memory_address) in NORETURN
            return False
        t = i.near_branch_target
        return self.img.stubs.get(t) in NORETURN

    def analyze(self):
        """Decode everything reachable. Indirect jumps are resolved only once all other code is decoded,
        so a table's guard search sees every path into it; tables are then rechecked until stable
        (a table's targets can add code that enters another table's path)."""
        work = [self.start] + list(self.landing)
        seen = set()
        pending = set()
        for _ in range(8):
            self._walk(work, seen, pending)
            changed = False
            for ip in sorted(pending | set(self.tables)):
                tg = self.jump_table_msvc(self.ins[ip]) or self.jump_table(self.ins[ip])
                if tg and tg != self.tables.get(ip):
                    self.tables[ip] = tg
                    work.extend(tg)
                    changed = True
            pending.clear()
            if not changed and not work:
                break
        self.notes = list(dict.fromkeys(self.notes))   # rechecks repeat a table's note
        self.reach = self._reachable()

    def _walk(self, work, seen, pending):
        while work:
            a = work.pop()
            if a in seen or not self.inside(a):
                continue
            seen.add(a)
            self._decode_from(a)
            # follow from a until a terminator
            x = a
            while x in self.ins:
                i = self.ins[x]
                if i.is_invalid:
                    break
                fc = i.flow_control
                if fc == ix.FlowControl.CONDITIONAL_BRANCH:
                    t = i.near_branch_target
                    if self.inside(t):
                        work.append(t)
                    else:
                        self.outside_jumps.add(t)
                elif fc == ix.FlowControl.UNCONDITIONAL_BRANCH:
                    t = i.near_branch_target
                    if self.inside(t):
                        work.append(t)
                    else:
                        self.outside_jumps.add(t)
                    break
                elif fc == ix.FlowControl.INDIRECT_BRANCH:
                    pending.add(i.ip)   # resolved after the rest is decoded (analyze)
                    break
                elif fc in (ix.FlowControl.RETURN, ix.FlowControl.INTERRUPT, ix.FlowControl.EXCEPTION):
                    break
                elif i.mnemonic in (M.UD2, M.HLT, M.INT3):
                    break
                elif fc in (ix.FlowControl.CALL, ix.FlowControl.INDIRECT_CALL) and self.call_noreturn(i):
                    break
                elif fc == ix.FlowControl.XBEGIN_XABORT_XEND and i.mnemonic == M.XBEGIN:
                    work.append(i.near_branch_target)
                x = i.next_ip
                if not self.inside(x):
                    break
                if x not in self.ins:
                    self._decode_from(x)

    def _reachable(self):
        # instructions reachable from entry (address-ordered blocks)
        reach = set()
        work = [self.start] + list(self.landing)
        while work:
            a = work.pop()
            while a in self.ins and a not in reach:
                i = self.ins[a]
                reach.add(a)
                if i.is_invalid:
                    break
                fc = i.flow_control
                if fc in (ix.FlowControl.CONDITIONAL_BRANCH, ix.FlowControl.UNCONDITIONAL_BRANCH):
                    t = i.near_branch_target
                    if self.inside(t):
                        work.append(t)
                    if fc == ix.FlowControl.UNCONDITIONAL_BRANCH:
                        break
                if fc == ix.FlowControl.XBEGIN_XABORT_XEND and i.mnemonic == M.XBEGIN:
                    work.append(i.near_branch_target)
                if fc == ix.FlowControl.INDIRECT_BRANCH:
                    work.extend(self.tables.get(a, []))
                    break
                if fc in (ix.FlowControl.RETURN, ix.FlowControl.INTERRUPT, ix.FlowControl.EXCEPTION):
                    break
                if i.mnemonic in (M.UD2, M.HLT, M.INT3):
                    break
                if fc in (ix.FlowControl.CALL, ix.FlowControl.INDIRECT_CALL) and self.call_noreturn(i):
                    break
                a = i.next_ip
        return reach

    def _writes(self, i, reg):
        info = ix.InstructionInfoFactory()
        return any(RE.full_register(u.register) == reg and u.access in (ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE,
                   ix.OpAccess.COND_WRITE, ix.OpAccess.READ_COND_WRITE) for u in info.info(i).used_registers())

    def _preds(self):
        """branch target -> [branch instructions that reach it] (tables included), built once."""
        if getattr(self, '_bpreds_n', -1) != len(self.ins):   # rebuilt when more code has been decoded
            self._bpreds_n = len(self.ins)
            self._bpreds = collections.defaultdict(list)
            for i in self.ins.values():
                if i.flow_control in (ix.FlowControl.CONDITIONAL_BRANCH, ix.FlowControl.UNCONDITIONAL_BRANCH):
                    self._bpreds[i.near_branch_target].append(i)
            self._order = sorted(self.ins)
        return self._bpreds

    def _flag_cmp(self, pos, regs):
        """The `cmp reg, imm` (reg in regs) that sets the flags for the branch at order[pos], or None."""
        order = self._order
        k, nxt = pos, order[pos]
        for _ in range(4):
            if k == 0:
                return None
            k -= 1
            p = self.ins[order[k]]
            if p.next_ip != nxt:
                return None
            if p.mnemonic == M.CMP and p.op0_kind == OK.REGISTER and RE.full_register(p.op0_register) in regs \
                    and p.op1_kind not in (OK.REGISTER, OK.MEMORY):
                return p.immediate(1) & 0xffffffff
            if p.rflags_modified:
                return None
            nxt = p.ip
        return None

    def _cmp_bound(self, upto, regs, depth=0):
        """Index bound (entry count) proven on every path into the table load at `upto`, or None.
        Walks back from the load following the index through register copies; any other write to it,
        a call or a gap ends the search unsuccessfully. A bound comes from a branch on `cmp idx, imm`:
        ja/jae not taken, jne not taken (idx == imm), or jbe/jb/je taken into the path. Where another
        branch enters the path, that path must give a bound too (the result is the largest)."""
        preds = self._preds()
        order = self._order
        regs = set(regs)
        pos = bisect.bisect_left(order, upto)
        if pos >= len(order) or order[pos] != upto or depth > 4:
            return None
        cur, best = upto, 0
        for _ in range(64):
            if preds.get(cur):
                # other branches into the path at cur (the load included): each needs its own bound
                for br in preds.get(cur, ()):
                    bpos = bisect.bisect_left(order, br.ip)
                    if br.flow_control == ix.FlowControl.CONDITIONAL_BRANCH and br.mnemonic in (M.JBE, M.JB, M.JE):
                        v = self._flag_cmp(bpos, regs)
                        if v is not None:
                            best = max(best, v + (0 if br.mnemonic == M.JB else 1))
                            continue
                    sub = self._cmp_bound_from(bpos, regs, depth + 1)
                    if sub is None:
                        return None
                    best = max(best, sub)
            entered = bool(preds.get(cur))      # every branch into cur gave a bound (else returned above)
            if pos == 0:
                return best if entered else None
            pos -= 1
            i = self.ins[order[pos]]
            fc = i.flow_control
            if i.next_ip != cur or fc not in (ix.FlowControl.NEXT, ix.FlowControl.CONDITIONAL_BRANCH, ix.FlowControl.CALL):
                return best if entered else None   # no fallthrough into cur: the branches were all the entries
            if fc == ix.FlowControl.CALL:
                return None
            if fc == ix.FlowControl.CONDITIONAL_BRANCH and i.mnemonic in (M.JA, M.JAE, M.JNE) \
                    and not (i.ip < i.near_branch_target <= upto):
                v = self._flag_cmp(pos, regs)
                if v is not None:
                    return max(best, v + (0 if i.mnemonic == M.JAE else 1))
            if fc == ix.FlowControl.NEXT:
                if i.mnemonic in (M.MOV, M.MOVSXD, M.MOVZX) and i.op0_kind == OK.REGISTER and i.op1_kind == OK.REGISTER \
                        and RE.full_register(i.op0_register) in regs:
                    regs.discard(RE.full_register(i.op0_register))
                    regs.add(RE.full_register(i.op1_register))
                elif i.mnemonic == M.CDQE and R.RAX in regs:
                    pass   # rax = sext(eax): the unsigned bound on eax that guards the table also bounds rax
                elif i.mnemonic == M.AND and i.op0_kind == OK.REGISTER and RE.full_register(i.op0_register) in regs \
                        and RE.size(i.op0_register) >= 4 and i.op1_kind not in (OK.REGISTER, OK.MEMORY) \
                        and 0 <= (i.immediate(1) & 0xffffffff) < 0x10000:
                    return max(best, (i.immediate(1) & 0xffffffff) + 1)   # and idx, mask: idx <= mask
                elif any(self._writes(i, r) for r in regs):
                    return None
            cur = i.ip
        return None

    def _cmp_bound_from(self, bpos, regs, depth):
        """Bound along the path that ends with the branch at order[bpos] (the branch itself checks
        nothing on this path: unconditional, or a condition that says nothing about the index)."""
        br = self.ins[self._order[bpos]]
        return self._cmp_bound(br.ip, regs, depth) if br.ip in self.ins else None

    def _holds_base(self, reg, at, before=None, memo=None, start=None):
        """On every path into `at`, the last write of reg is lea reg, [__ImageBase] (a must-analysis
        over the function's code). Walks back through fallthroughs; each branch
        into the path must hold it too (bink: the lea sits before a je that skips over a jmp into the
        table code). A path back into one being walked (a loop) adds no write of its own: it agrees,
        and if that walk fails the whole query fails with it."""
        preds = self._preds()
        order = self._order
        if memo is None:
            memo, start = {}, at
        if at in memo:
            return memo[at] is not False   # None: on the walk now (a cycle)
        if len(memo) > 256:
            return False
        memo[at] = None
        pos = bisect.bisect_left(order, at)
        res = False
        if pos < len(order) and order[pos] == at:
            cur = at
            for _ in range(4096):
                if any(not self._holds_base(reg, br.ip, None, memo, start) for br in preds.get(cur, ())):
                    break
                if pos == 0:
                    break
                pos -= 1
                i = self.ins[order[pos]]
                if i.next_ip != cur or i.flow_control not in (ix.FlowControl.NEXT, ix.FlowControl.CONDITIONAL_BRANCH):
                    res = bool(preds.get(cur))   # no fallthrough: the branches (all checked) are the entries
                    break
                if self._writes(i, reg):
                    res = i.mnemonic == M.LEA and i.is_ip_rel_memory_operand and i.ip_rel_memory_address == BASE
                    break
                cur = i.ip
        memo[at] = res
        return res

    def jump_table_msvc(self, j):
        """MSVC x64 table of 32-bit RVAs:
             lea rB, [__ImageBase]            (rip-relative to the image base)
             cmp eI, N ; ja default
             [movzx eI, byte [rB + rI + RVA1]]  (optional byte index table)
             mov eX, [rB + rI*4 + RVA2] ; add rX, rB ; jmp rX"""
        if j.op0_kind != OK.REGISTER:
            return None
        before = sorted(a for a in self.ins if a < j.ip)
        near = [self.ins[a] for a in before[-10:]]
        jr = RE.full_register(j.op0_register)
        add = next((i for i in reversed(near) if i.mnemonic == M.ADD and i.op0_kind == OK.REGISTER
                    and RE.full_register(i.op0_register) == jr and i.op1_kind == OK.REGISTER), None)
        if add is None or any(i.ip > add.ip and self._writes(i, jr) for i in near):
            return None
        breg = RE.full_register(add.op1_register)
        load = next((i for i in reversed(near) if i.ip < add.ip and i.mnemonic in (M.MOV, M.MOVSXD)
                     and i.op0_kind == OK.REGISTER and RE.full_register(i.op0_register) == jr
                     and i.op1_kind == OK.MEMORY and i.memory_index_scale == 4
                     and i.memory_base != R.NONE), None)
        if load is None:
            # the operands swapped (ucrtbase 10.0.22000 memset): mov eX,[rB+rI*4+T] ; add rB,rX ; jmp rB
            xreg = breg
            load = next((i for i in reversed(near) if i.ip < add.ip and i.mnemonic in (M.MOV, M.MOVSXD)
                         and i.op0_kind == OK.REGISTER and RE.full_register(i.op0_register) == xreg
                         and i.op1_kind == OK.MEMORY and i.memory_index_scale == 4
                         and i.memory_base != R.NONE and RE.full_register(i.memory_base) == jr), None)
            if load is None or any(load.ip < i.ip < add.ip and (self._writes(i, xreg) or self._writes(i, jr))
                                   for i in near):
                return None
            breg = jr
        if load is None or not load.memory_displacement:
            return None
        lb = RE.full_register(load.memory_base)
        if lb == breg:
            # the base register must hold the image base: lea rB, [rip+X] with X == BASE
            lea = None
            for a in reversed(before):
                i = self.ins[a]
                if a < load.ip and i.mnemonic == M.LEA and i.is_ip_rel_memory_operand and i.op0_kind == OK.REGISTER \
                        and RE.full_register(i.op0_register) == breg:
                    lea = i
                    break
                if j.ip - a > 4096:
                    break
            if lea is None:
                cands = {i.ip_rel_memory_address for i in self.ins.values()
                         if i.mnemonic == M.LEA and i.is_ip_rel_memory_operand and i.op0_kind == OK.REGISTER
                         and RE.full_register(i.op0_register) == breg}
                if cands != {BASE}:
                    return None
            elif lea.ip_rel_memory_address != BASE:
                return None
        # the image base loaded twice: lea rC,[base]; mov eX,[rC+rI*4+T]; lea rB,[base]; add rX,rB; jmp rX
        elif not (self._holds_base(lb, load.ip, before) and self._holds_base(breg, add.ip, before)):
            return None
        T = BASE + (load.memory_displacement & 0xffffffff)
        idx = RE.full_register(load.memory_index)
        # optional byte index table feeding the dword table
        btab = None
        for a in reversed(before):
            if a >= load.ip:
                continue
            i = self.ins[a]
            if self._writes(i, idx):
                if i.mnemonic == M.MOVZX and i.op1_kind == OK.MEMORY and i.memory_index_scale == 1 \
                        and i.memory_base != R.NONE and RE.full_register(i.memory_base) == lb \
                        and ix.MemorySizeExt.size(i.memory_size) == 1:
                    btab = (i, BASE + (i.memory_displacement & 0xffffffff))
                break
            if load.ip - a > 64:
                break
        if btab:
            bi, BT = btab
            nb = self._cmp_bound(bi.ip, {RE.full_register(bi.memory_index)})
            if nb is None or nb > 4096:   # (index from memory): scan the dword table like any unbounded one
                self.notes.append(f'table {j.ip:#x} byte index without bound')
                bound = None
            else:
                bound = max(self.img.m.read(BT, nb)) + 1
        else:
            bound = self._cmp_bound(load.ip, {idx})
        out = []
        limit = bound if bound is not None and bound < 100000 else 4096
        # a table placed in the code right after the jmp (ucrtbase 10.0.10240 memcpy): the linear sweep
        # decodes its bytes as instructions, so the grid says nothing about the targets. It ends where
        # the lowest target past it starts (the code it jumps to follows it).
        inline = bound is None and j.next_ip <= T < j.next_ip + 16 and self.inside(T) \
            and all(self.img.m.read(a, 1) in (b'\xcc', b'\x90') for a in range(j.next_ip, T))
        end = None
        for k in range(limit):
            if bound is None and k and (T + 4 * k) in self.ins:
                break
            if inline and end is not None and T + 4 * k >= end:
                break
            try:
                e = struct.unpack('<I', self.img.m.read(T + 4 * k, 4))[0]
            except KeyError:
                break
            t = BASE + e
            why = self.bad_target(t, strict=bound is None and not inline)
            if inline and not why and t < T + 4 * (k + 1):
                why = 'in-table'
            if inline and not why and t > T:
                end = t if end is None else min(end, t)
            if why == 'outside' and bound is not None and self.img.in_code(t):
                # a proven bound and an RVA table: a target in other code is real (PGO cold code without
                # .pdata dispatching into its hot part); it becomes a tail call
                self.table_outside.add(t)
                why = ''
            if why:
                if bound is None:
                    break
                if k == 0:
                    self.notes.append(f'table {j.ip:#x} entry 0 -> {t:#x} {why}: table rejected')
                    return None
                self.notes.append(f'table {j.ip:#x} entry {k} -> {t:#x} {why}: truncated')
                break
            out.append(t)
        if bound is None:
            self.notes.append(f'table {j.ip:#x} {"inline" if inline else "unbounded"}, {len(out)} entries')
        return sorted(set(out))

    def jump_table(self, j):
        """clang PIC table: lea rB,[rip+T] ... movsxd rX,[rB+rI*4]; add rX,rB; jmp rX"""
        if j.op0_kind != OK.REGISTER:
            return None
        before = sorted(a for a in self.ins if a < j.ip)
        # clang may schedule unrelated instructions between the add and the jmp: look back up to
        # 10 instructions, but nothing after the add may write the jump register
        near = [self.ins[a] for a in before[-10:]]
        jr = RE.full_register(j.op0_register)
        add = next((i for i in reversed(near) if i.mnemonic == M.ADD and i.op0_kind == OK.REGISTER
                    and RE.full_register(i.op0_register) == jr), None)
        if add is None:
            return None
        info = ix.InstructionInfoFactory()
        for i in near:
            if i.ip > add.ip and any(RE.full_register(u.register) == jr and u.access in (ix.OpAccess.WRITE, ix.OpAccess.READ_WRITE,
                                     ix.OpAccess.COND_WRITE, ix.OpAccess.READ_COND_WRITE)
                                     for u in info.info(i).used_registers()):
                return None
        load = next((i for i in reversed(near) if i.ip < add.ip and i.mnemonic == M.MOVSXD and i.op1_kind == OK.MEMORY
                     and i.memory_index_scale == 4 and i.memory_base != R.NONE), None)
        if load is None:
            return None
        base = RE.full_register(load.memory_base)
        idx = RE.full_register(load.memory_index)
        T = None
        bound = None
        # registers the index was copied from just before (mov ecx, edx; cmp edx, N; ja; ...)
        # same for the base (lea rax, [T]; mov rdx, rax; movsxd rax, [rdx + rcx*4])
        idxs, bases = {idx}, {base}
        for a in reversed(before[-12:]):
            i = self.ins[a]
            if a < load.ip and i.mnemonic == M.MOV and i.op0_kind == OK.REGISTER and i.op1_kind == OK.REGISTER:
                d, s_ = RE.full_register(i.op0_register), RE.full_register(i.op1_register)
                if d in idxs:
                    idxs.add(s_)
                if d in bases:
                    bases.add(s_)
        for a in reversed(before):
            i = self.ins[a]
            if a >= load.ip:
                continue
            if T is None and i.mnemonic == M.LEA and i.is_ip_rel_memory_operand and i.op0_kind == OK.REGISTER \
                    and RE.full_register(i.op0_register) in bases:
                T = i.ip_rel_memory_address
            if bound is None and i.mnemonic == M.CMP and i.op0_kind == OK.REGISTER \
                    and RE.full_register(i.op0_register) in idxs and i.op1_kind != OK.REGISTER and i.op1_kind != OK.MEMORY:
                # the ja may follow after instructions that leave the flags alone (spills, movs)
                nxt = self.ins.get(i.next_ip)
                for _ in range(3):
                    if nxt is None or nxt.mnemonic in (M.JA, M.JAE) or nxt.rflags_modified:
                        break
                    nxt = self.ins.get(nxt.next_ip)
                if nxt is not None and nxt.mnemonic in (M.JA, M.JAE):
                    bound = i.immediate(1) + (1 if nxt.mnemonic == M.JA else 0)
            if T is not None and bound is not None:
                break
            if j.ip - a > 4096:
                break
        if T is None:
            # base register loaded once for the whole function (interpreter loops): use it when every
            # lea into that register in the function names the same address
            cands = {i.ip_rel_memory_address for i in self.ins.values()
                     if i.mnemonic == M.LEA and i.is_ip_rel_memory_operand and i.op0_kind == OK.REGISTER
                     and RE.full_register(i.op0_register) == base}
            if len(cands) == 1:
                T = cands.pop()
                self.notes.append(f'table {j.ip:#x} base {T:#x} from the function')
        if T is None:
            self.notes.append(f'table {j.ip:#x} no base')
            return None
        out = []
        limit = bound if bound is not None and bound < 100000 else 4096
        for k in range(limit):
            if bound is None and k and (T + 4 * k) in self.ins:
                break  # ran into code
            try:
                e = struct.unpack('<i', self.img.m.read(T + 4 * k, 4))[0]
            except KeyError:
                break
            t = (T + e) & 0xffffffffffffffff
            why = self.bad_target(t, strict=bound is None)
            if why:
                if bound is None:
                    break
                if k == 0:   # the first entry is impossible: the base is wrong, use none of it
                    self.notes.append(f'table {j.ip:#x} entry 0 -> {t:#x} {why}: table rejected')
                    return None
                # later entries impossible: the bound belonged to another compare; keep the prefix
                self.notes.append(f'table {j.ip:#x} entry {k} -> {t:#x} {why}: truncated')
                break
            out.append(t)
        if bound is None:
            self.notes.append(f'table {j.ip:#x} unbounded, {len(out)} entries')
        return sorted(set(out))

    def bad_target(self, t, strict):
        """Why t cannot be a jump table target ('' if it can): outside the function, inside an
        instruction already decoded, or (strict, for unbounded tables) off the linear-sweep grid."""
        if not self.inside(t):
            return 'outside'
        if t in self.ins:
            return ''
        for k in range(1, 16):
            i = self.ins.get(t - k)
            if i is not None and t < i.next_ip:
                return 'mid-instruction'
        if strict:
            if not hasattr(self, '_sweep'):
                self._sweep = set()
                for lo, hi in self.ranges:
                    for i in self.img.decode_at(lo, hi):
                        self._sweep.add(i.ip)
            if t not in self._sweep:
                return 'off-grid'
        return ''


# ----------------------------------------------------------------------------------------- emission
# ----------------------------------------------------------------------------------------- AVX (VEX)
# 256-bit memory sizes -> their 128-bit form (one 16-byte half of the operand)
MS128 = {getattr(ix.MemorySize, n): getattr(ix.MemorySize, n.replace('256', '128'))
         for n in dir(ix.MemorySize) if '256' in n and hasattr(ix.MemorySize, n.replace('256', '128'))}
VVVV = {ix.OpCodeOperandKind.XMM_VVVV, ix.OpCodeOperandKind.YMM_VVVV}
# 256-bit forms whose last operand stays a 128-bit count (xmm/m128) in both halves
VEX_SHIFT_COUNT = {M.VPSLLW, M.VPSLLD, M.VPSLLQ, M.VPSRLW, M.VPSRLD, M.VPSRLQ, M.VPSRAW, M.VPSRAD}
# 256-bit forms whose immediate has separate bits for the upper half
VEX_IMM_HI = {M.VSHUFPD: lambda v: v >> 2, M.VBLENDPS: lambda v: v >> 4, M.VBLENDPD: lambda v: v >> 2,
              M.VPBLENDD: lambda v: v >> 4, M.VMPSADBW: lambda v: v >> 3}
FMA_RE = re.compile(r'VF(N?)(MADD|MSUB|MADDSUB|MSUBADD)(132|213|231)(PS|PD|SS|SD)$')


class VexView:
    """A VEX instruction as its legacy SSE form, for the SSE handlers. View operand k is real operand
    m[k]; None is the scratch register vt (XMM16), which stands for the destination (it starts as the
    VEX first source). The lower pass (hi False) names ymm operands by their low halves (XMMk -> xk);
    the upper pass names them ZMMk -> hk and reads 256-bit memory 16 bytes further on. 128-bit
    operands (a shift count) stay as they are in both passes."""

    def __init__(self, i, m, hi, imm_hi=None):
        self._i, self._m, self._hi, self._imm_hi = i, m, hi, imm_hi

    def __getattr__(self, n):
        return getattr(self._i, n)

    @property
    def op_count(self):
        return len(self._m)

    def op_kind(self, n):
        o = self._m[n]
        return OK.REGISTER if o is None else self._i.op_kind(o)

    def op_register(self, n):
        o = self._m[n]
        if o is None:
            return R.XMM16
        r = self._i.op_register(o)
        if RE.is_ymm(r):
            return (R.ZMM0 if self._hi else R.XMM0) + (r - R.YMM0)
        return r

    def immediate(self, n):
        v = self._i.immediate(self._m[n])
        return self._imm_hi(v) if self._hi and self._imm_hi else v

    def _up(self):
        return 16 if self._hi and ix.MemorySizeExt.size(self._i.memory_size) == 32 else 0

    @property
    def memory_size(self):
        ms = self._i.memory_size
        return MS128.get(ms, ms)

    @property
    def memory_displacement(self):
        return (self._i.memory_displacement + self._up()) & ((1 << 64) - 1)

    @property
    def ip_rel_memory_address(self):
        return self._i.ip_rel_memory_address + self._up()


for _k in range(5):
    setattr(VexView, f'op{_k}_kind', property(lambda s, k=_k: s.op_kind(k)))
    setattr(VexView, f'op{_k}_register', property(lambda s, k=_k: s.op_register(k)))


class Emit:
    def __init__(self, img, f, funcset):
        self.img, self.f, self.funcset = img, f, funcset
        self.lines = []
        self.rd_g, self.wr_g = set(), set()
        self.rd_x, self.wr_x = set(), set()
        self.rd_m, self.wr_m = set(), set()
        self.rd_h, self.wr_h = set(), set()     # ymm upper halves (AVX)
        self.use_vt = self.vt_w = False        # VEX scratch register
        self.unimpl = collections.Counter()
        self.calls = set()
        self.imports = set()
        self.tmp = 0

    # ---- registers
    def greg(self, reg):
        if reg in HIGH8:
            return HIGH8[reg], 1, True
        full = RE.full_register(reg)
        return full - R.RAX, RE.size(reg), False

    def _xn(self, reg, w):
        """Name of a vector register half. XMM0-15: low 128 bits (x0..x15); ZMM0-15 (only from a VexView,
        upper pass): bits 128-255 (h0..h15); XMM16: the VEX scratch `vt`."""
        if RE.is_zmm(reg):
            k = reg - R.ZMM0
            self.rd_h.add(k)
            if w:
                self.wr_h.add(k)
            return f'h{k}'
        k = reg - R.XMM0
        if k == 16:
            self.use_vt = True
            if w:
                self.vt_w = True
            return 'vt'
        if k > 16:
            raise Unimpl('xmm16+')
        self.rd_x.add(k)
        if w:
            self.wr_x.add(k)
        return f'x{k}'

    def rd_reg(self, reg):
        if RE.is_xmm(reg) or RE.is_zmm(reg):
            return self._xn(reg, False)
        if reg == R.RIP:
            raise Unimpl('rip read')
        if RE.is_mm(reg):
            k = reg - R.MM0
            self.rd_m.add(k)
            return f'(v128)(u64x2){{mm{k}, 0}}'
        if not RE.is_gpr(reg):
            raise Unimpl('reg ' + ('mmx' if RE.is_mm(reg) else 'ymm' if RE.is_ymm(reg) else 'other'))
        k, s, hi = self.greg(reg)
        self.rd_g.add(k)
        n = GPR[k]
        if hi:
            return f'(uint8_t)({n}>>8)'
        return n if s == 8 else f'({U[s]}){n}'

    def wr_reg(self, reg, v):
        if RE.is_xmm(reg) or RE.is_zmm(reg):
            return f'{self._xn(reg, True)} = {v};'
        if RE.is_mm(reg):
            k = reg - R.MM0
            self.wr_m.add(k); self.rd_m.add(k)
            return f'mm{k} = ((u64x2)({v}))[0];'
        if not RE.is_gpr(reg):
            raise Unimpl('reg ' + ('mmx' if RE.is_mm(reg) else 'ymm' if RE.is_ymm(reg) else 'other'))
        k, s, hi = self.greg(reg)
        self.wr_g.add(k); self.rd_g.add(k)
        n = GPR[k]
        if hi:
            return f'{n} = ({n} & ~0xff00ull) | ((uint64_t)(uint8_t)({v}) << 8);'
        if s == 8:
            return f'{n} = {v};'
        if s == 4:
            return f'{n} = (uint32_t)({v});'
        return f'{n} = ({n} & ~{MASK[s]}) | ({U[s]})({v});'

    # ---- memory operands
    def addr(self, i):
        if i.is_ip_rel_memory_operand:
            a = i.ip_rel_memory_address
            if a >= BASE:
                if CFSTR[0] <= a < CFSTR[1]:   # constant CFString: the host build maps it to a native one
                    return f'rt_cfstr(G({a - BASE:#x}))'
                return f'G({a - BASE:#x})'
            return f'{a:#x}ull'
        parts = []
        if i.memory_base != R.NONE:
            if i.memory_base == R.RIP:
                raise Unimpl('rip base')
            parts.append(self.rd_reg(i.memory_base) if RE.size(i.memory_base) == 8 else f'(uint64_t){self.rd_reg(i.memory_base)}')
        if i.memory_index != R.NONE:
            ir = self.rd_reg(i.memory_index)
            sc = i.memory_index_scale
            parts.append(ir if sc == 1 else f'{ir}*{sc}')
        d = i.memory_displacement
        if d:
            if d >= 1 << 63:
                parts.append(f'(uint64_t){d - (1 << 64)}ll')
            else:
                parts.append(f'{d:#x}ull')
        seg = i.memory_segment
        if seg == R.GS:
            parts.append('c->gs_base')
        elif seg == R.FS:
            parts.append('c->fs_base')
        if not parts:
            return '0ull'
        return '(' + ' + '.join(parts) + ')'

    def msize(self, i):
        return ix.MemorySizeExt.size(i.memory_size)

    # ---- generic operand read/write (GPR/imm/mem) with explicit size
    def opsize(self, i, n):
        k = i.op_kind(n)
        if k == OK.REGISTER:
            return RE.size(i.op_register(n))
        if k == OK.MEMORY:
            return self.msize(i)
        return None

    def rd(self, i, n, size=None):
        k = i.op_kind(n)
        if k == OK.REGISTER:
            return self.rd_reg(i.op_register(n))
        if k == OK.MEMORY:
            s = size or self.msize(i)
            return f'ld{s * 8}({self.addr(i)})'
        if k in (OK.IMMEDIATE8, OK.IMMEDIATE16, OK.IMMEDIATE32, OK.IMMEDIATE64, OK.IMMEDIATE8TO16, OK.IMMEDIATE8TO32,
                 OK.IMMEDIATE8TO64, OK.IMMEDIATE32TO64, OK.IMMEDIATE8_2ND):
            v = i.immediate(n)
            s = size or 8
            v &= (1 << (s * 8)) - 1
            return f'({U[s]}){v:#x}ull'
        raise Unimpl(f'op kind {k}')

    def wr(self, i, n, v, size=None):
        k = i.op_kind(n)
        if k == OK.REGISTER:
            return self.wr_reg(i.op_register(n), v)
        if k == OK.MEMORY:
            s = size or self.msize(i)
            return f'st{s * 8}({self.addr(i)}, ({U[s]})({v}));'
        raise Unimpl('write to non reg/mem')

    def t(self):
        self.tmp += 1
        return f't{self.tmp}'

    # ---- flag helpers: return list of C statements
    def fl_logic(self, need, r, s):
        o = []
        if need & FL_CF: o.append('cf = 0;')
        if need & FL_OF: o.append('of = 0;')
        if need & FL_AF: o.append('af = 0;')
        o += self.fl_szp(need, r, s)
        return o

    def fl_szp(self, need, r, s):
        o = []
        if need & FL_ZF: o.append(f'zf = ({r}) == 0;')
        if need & FL_SF: o.append(f'sf = (({r}) >> {s * 8 - 1}) & 1;')
        if need & FL_PF: o.append(f'pf = par8({r});')
        return o

    def fl_add(self, need, a, b, r, s, carry=None):
        o = []
        if need & FL_CF:
            if carry is None:
                o.append(f'cf = {r} < {a};')
            else:
                o.append(f'cf = {carry} ? ({r} <= {a}) : ({r} < {a});')
        if need & FL_OF: o.append(f'of = ((~({a} ^ {b}) & ({a} ^ {r})) >> {s * 8 - 1}) & 1;')
        if need & FL_AF: o.append(f'af = (({a} ^ {b} ^ {r}) >> 4) & 1;')
        return o + self.fl_szp(need, r, s)

    def fl_sub(self, need, a, b, r, s, borrow=None):
        o = []
        if need & FL_CF:
            if borrow is None:
                o.append(f'cf = {a} < {b};')
            else:
                o.append(f'cf = {borrow} ? ({a} <= {b}) : ({a} < {b});')
        if need & FL_OF: o.append(f'of = ((({a} ^ {b}) & ({a} ^ {r})) >> {s * 8 - 1}) & 1;')
        if need & FL_AF: o.append(f'af = (({a} ^ {b} ^ {r}) >> 4) & 1;')
        return o + self.fl_szp(need, r, s)

    # ---- per instruction
    def emit_ins(self, i, need, nxt):
        mn = MNAME.get(i.mnemonic, str(i.mnemonic))
        h = getattr(self, 'i_' + mn.lower(), None)
        if h is None and mn.startswith('CMOV'):
            h = self.i_cmovcc
        if h is None and mn.startswith('SET'):
            h = self.i_setcc
        if h is None and i.encoding == ix.EncodingKind.VEX and mn.startswith('V'):
            if FMA_RE.match(mn):
                return self.vex_fma(i, mn)
            if mn.startswith(('VPMOVZX', 'VPMOVSX')) and RE.is_ymm(i.op0_register):
                return self._vpmovx(mn, i, need)
            base = getattr(self, 'i_' + mn[1:].lower(), None)
            if base is not None:
                return self.vex(i, need, base, mn)
        if h is None:
            raise Unimpl(mn)
        return h(i, need)

    # AVX (VEX) ------------------------------------------------------------------------------
    def vex(self, i, need, h, mn):
        """VEX form through the legacy SSE handler h (see VexView). 128-bit forms zero the upper half
        of a written destination; 256-bit forms run h once per 128-bit half (lane-wise operations)."""
        n = i.op_count
        oc = i.op_code()
        vv = [k for k in range(n) if oc.op_kind(k) in VVVV]
        vec = lambda r: RE.is_xmm(r) or RE.is_ymm(r)
        vec0 = i.op0_kind == OK.REGISTER and vec(i.op0_register)
        regs = [i.op_register(k) for k in range(n) if i.op_kind(k) == OK.REGISTER]
        mem = any(i.op_kind(k) == OK.MEMORY for k in range(n))
        wide = any(RE.is_ymm(r) for r in regs) or (mem and self.msize(i) == 32)
        if wide:
            cnt = i.mnemonic in VEX_SHIFT_COUNT
            for k in range(n):
                if i.op_kind(k) == OK.REGISTER and RE.is_xmm(i.op_register(k)) and not (cnt and k == n - 1):
                    raise Unimpl(mn + ' ymm')
                if i.op_kind(k) == OK.MEMORY and self.msize(i) != 32 and not cnt:
                    raise Unimpl(mn + ' ymm')
        if vv and vv[0] > 1:
            raise Unimpl(mn + ' vvvv')
        if vv:                 # dst, src1(vvvv), src2.. or dst(vvvv), src, imm: vt starts as operand 1
            src, m = 1, [None] + list(range(2, n))
        elif vec0:             # dst, src..: vt starts as dst (a merge keeps its bits)
            src, m = 0, [None] + list(range(1, n))
        else:                  # store / GPR / flags destination
            src, m = None, list(range(n))
        out = []
        for hi in ((False, True) if wide else (False,)):
            view = VexView(i, m, hi, VEX_IMM_HI.get(i.mnemonic) if wide else None)
            if src is not None:
                out.append(f'vt = {self.rd_reg(self.yhalf(i.op_register(src), hi))};')
            self.vt_w = False
            out += h(view, need)
            if src is not None and self.vt_w:
                out.append(self.wr_reg(self.yhalf(i.op0_register, hi), 'vt'))
                if not wide:
                    out.append(self.wr_reg(self.yhalf(i.op0_register, True), '(v128){}'))
        return out

    def yhalf(self, r, hi):
        k = (r - R.YMM0) if RE.is_ymm(r) else (r - R.XMM0)
        return (R.ZMM0 if hi else R.XMM0) + k

    def ysrc(self, i, n):
        """(low, high) v128 expressions of a vector operand: xmm/ymm register or 128/256-bit memory."""
        if i.op_kind(n) == OK.REGISTER:
            r = i.op_register(n)
            return self.rd_reg(self.yhalf(r, False)), (self.rd_reg(self.yhalf(r, True)) if RE.is_ymm(r) else '(v128){}')
        a = self.addr(i)
        return f'ld128({a})', (f'ld128({a} + 16)' if self.msize(i) == 32 else '(v128){}')

    def yset(self, r, lo, hi=None):
        """write a vector register: an xmm destination zeroes the upper half"""
        return [self.wr_reg(self.yhalf(r, False), lo), self.wr_reg(self.yhalf(r, True), hi or '(v128){}')]

    def ywide(self, i):
        return any(i.op_kind(k) == OK.REGISTER and RE.is_ymm(i.op_register(k)) for k in range(i.op_count))

    def ytmp(self, *vals):
        """copy expressions to fresh v128 temporaries (sources read before the destination is written)"""
        names = [self.t() for _ in vals]
        return names, 'v128 ' + ', '.join(f'{nm} = {v}' for nm, v in zip(names, vals)) + ';'

    def i_vzeroupper(self, i, need):
        return [self.wr_reg(R.ZMM0 + k, '(v128){}') for k in range(16)]

    def i_vzeroall(self, i, need):
        return [self.wr_reg(R.XMM0 + k, '(v128){}') for k in range(16)] + self.i_vzeroupper(i, need)

    def _vbroadcast(self, i, size):
        T, E = {1: ('u8x16', 'uint8_t'), 2: ('u16x8', 'uint16_t'), 4: ('u32x4', 'uint32_t'), 8: ('u64x2', 'uint64_t')}[size]
        if i.op1_kind == OK.MEMORY:
            v = f'ld{size * 8}({self.addr(i)})'
        else:
            v = f'(({T}){self.rd_reg(self.yhalf(i.op1_register, False))})[0]'
        t = self.t()
        splat = f'(v128)({T}){{' + ', '.join([t] * (16 // size)) + '}'
        return [f'{E} {t} = {v};'] + self.yset(i.op0_register, splat, splat if RE.is_ymm(i.op0_register) else None)
    def i_vbroadcastss(self, i, need): return self._vbroadcast(i, 4)
    def i_vbroadcastsd(self, i, need): return self._vbroadcast(i, 8)
    def i_vpbroadcastb(self, i, need): return self._vbroadcast(i, 1)
    def i_vpbroadcastw(self, i, need): return self._vbroadcast(i, 2)
    def i_vpbroadcastd(self, i, need): return self._vbroadcast(i, 4)
    def i_vpbroadcastq(self, i, need): return self._vbroadcast(i, 8)

    def i_vbroadcastf128(self, i, need):
        t = self.t()
        return [f'v128 {t} = ld128({self.addr(i)});'] + self.yset(i.op0_register, t, t)
    i_vbroadcasti128 = i_vbroadcastf128

    def i_vinsertf128(self, i, need):
        (a_lo, a_hi), (b, _) = self.ysrc(i, 1), self.ysrc(i, 2)
        (tl, th, tb), decl = self.ytmp(a_lo, a_hi, b)
        up = i.immediate(3) & 1
        return [decl] + self.yset(i.op0_register, tl if up else tb, tb if up else th)
    i_vinserti128 = i_vinsertf128

    def i_vextractf128(self, i, need):
        lo, hi = self.ysrc(i, 1)
        v = hi if i.immediate(2) & 1 else lo
        if i.op0_kind == OK.MEMORY:
            return [f'st128({self.addr(i)}, {v});']
        (t,), decl = self.ytmp(v)
        return [decl] + self.yset(i.op0_register, t)
    i_vextracti128 = i_vextractf128

    def i_vperm2f128(self, i, need):
        (al, ah), (bl, bh) = self.ysrc(i, 1), self.ysrc(i, 2)
        names, decl = self.ytmp(al, ah, bl, bh)
        m = i.immediate(3)
        pick = lambda c: '(v128){}' if c & 8 else names[c & 3]
        return [decl] + self.yset(i.op0_register, pick(m & 15), pick(m >> 4))
    i_vperm2i128 = i_vperm2f128

    def _vpermil(self, i, ps):
        if i.op_kind(i.op_count - 1) in (OK.IMMEDIATE8,):          # dst, src, imm
            lo, hi = self.ysrc(i, 1)
            m = i.immediate(2)
            if ps:
                idx = ', '.join(str((m >> (2 * k)) & 3) for k in range(4))
                f = lambda v, h: f'(v128)__builtin_shufflevector((u32x4){v}, (u32x4){v}, {idx})'
            else:
                f = lambda v, h: (f'(v128)__builtin_shufflevector((u64x2){v}, (u64x2){v}, '
                                  f'{(m >> (2 if h else 0)) & 1}, {(m >> (3 if h else 1)) & 1})')
            names, decl = self.ytmp(lo, hi)
            wide = RE.is_ymm(i.op0_register)
            return [decl] + self.yset(i.op0_register, f(names[0], False), f(names[1], True) if wide else None)
        (al, ah), (cl, ch) = self.ysrc(i, 1), self.ysrc(i, 2)           # dst, src(vvvv), control
        names, decl = self.ytmp(al, ah, cl, ch)
        fn = 'vpermilps_v' if ps else 'vpermilpd_v'
        wide = RE.is_ymm(i.op0_register)
        return [decl] + self.yset(i.op0_register, f'{fn}({names[0]}, {names[2]})',
                                  f'{fn}({names[1]}, {names[3]})' if wide else None)
    def i_vpermilps(self, i, need): return self._vpermil(i, True)
    def i_vpermilpd(self, i, need): return self._vpermil(i, False)

    def _vmaskmov(self, i, s):
        fn = 'maskld32' if s == 4 else 'maskld64'
        wide = self.ywide(i)
        if i.op0_kind == OK.MEMORY:                                        # mem, mask(vvvv), src
            a = self.addr(i)
            (ml, mh), (vl, vh) = self.ysrc(i, 1), self.ysrc(i, 2)
            o = [f'mask{"st32" if s == 4 else "st64"}({a}, {ml}, {vl});']
            if wide:
                o.append(f'mask{"st32" if s == 4 else "st64"}({a} + 16, {mh}, {vh});')
            return o
        a = self.addr(i)                                                   # dst, mask(vvvv), mem
        ml, mh = self.ysrc(i, 1)
        names, decl = self.ytmp(ml, mh)
        return [decl] + self.yset(i.op0_register, f'{fn}({a}, {names[0]})', f'{fn}({a} + 16, {names[1]})' if wide else None)
    def i_vmaskmovps(self, i, need): return self._vmaskmov(i, 4)
    def i_vmaskmovpd(self, i, need): return self._vmaskmov(i, 8)
    def i_vpmaskmovd(self, i, need): return self._vmaskmov(i, 4)
    def i_vpmaskmovq(self, i, need): return self._vmaskmov(i, 8)

    def _vblendv(self, i, IT):
        (al, ah), (bl, bh), (ml, mh) = self.ysrc(i, 1), self.ysrc(i, 2), self.ysrc(i, 3)
        nm, decl = self.ytmp(al, ah, bl, bh, ml, mh)
        f = lambda a, b, m: f'(v128)((({IT}){m} < 0) ? ({IT}){b} : ({IT}){a})'
        wide = RE.is_ymm(i.op0_register)
        return [decl] + self.yset(i.op0_register, f(nm[0], nm[2], nm[4]), f(nm[1], nm[3], nm[5]) if wide else None)
    def i_vblendvps(self, i, need): return self._vblendv(i, 'i32x4')
    def i_vblendvpd(self, i, need): return self._vblendv(i, 'i64x2')
    def i_vpblendvb(self, i, need): return self._vblendv(i, 'i8x16')

    def _vtest(self, i, need, sign):
        (al, ah), (bl, bh) = self.ysrc(i, 0), self.ysrc(i, 1)
        nm, decl = self.ytmp(al, ah, bl, bh)
        m = {None: '~0ull', 4: '0x8000000080000000ull', 8: '0x8000000000000000ull'}[sign]
        z = ' | '.join(f'(((u64x2){a})[{k}] & ((u64x2){b})[{k}])' for a, b in ((nm[0], nm[2]), (nm[1], nm[3])) for k in (0, 1))
        c = ' | '.join(f'(~((u64x2){a})[{k}] & ((u64x2){b})[{k}])' for a, b in ((nm[0], nm[2]), (nm[1], nm[3])) for k in (0, 1))
        return [decl, f'zf = (({z}) & {m}) == 0;', f'cf = (({c}) & {m}) == 0;', 'of = 0; sf = 0; af = 0; pf = 0;']
    def i_vptest(self, i, need): return self._vtest(i, need, None)
    def i_vtestps(self, i, need): return self._vtest(i, need, 4)
    def i_vtestpd(self, i, need): return self._vtest(i, need, 8)

    def _vmovmsk(self, i, fn, shift):
        lo, hi = self.ysrc(i, 1)
        v = f'{fn}({lo})' + (f' | ({fn}({hi}) << {shift})' if RE.is_ymm(i.op1_register) else '')
        return [self.wr(i, 0, f'(uint32_t)({v})', 4)]
    def i_vmovmskps(self, i, need): return self._vmovmsk(i, 'movmskps', 4)
    def i_vmovmskpd(self, i, need): return self._vmovmsk(i, 'movmskpd', 2)
    def i_vpmovmskb(self, i, need): return self._vmovmsk(i, 'pmovmskb', 16)

    # widening conversions: 4 x 32-bit (xmm/m128) -> 4 x 64-bit (ymm); xmm form: 2 (xmm/m64)
    def _vcvt_up(self, i, T, E):
        if i.op1_kind == OK.MEMORY:
            a = self.addr(i)
            src = f'ld128({a})' if RE.is_ymm(i.op0_register) else f'(v128)(u64x2){{ld64({a}), 0}}'
        else:
            src = self.rd_reg(self.yhalf(i.op1_register, False))
        t = self.t()
        lo = f'(v128)(f64x2){{({E}){t}[0], ({E}){t}[1]}}'
        hi = f'(v128)(f64x2){{({E}){t}[2], ({E}){t}[3]}}' if RE.is_ymm(i.op0_register) else None
        return [f'{T} {t} = ({T}){src};'] + self.yset(i.op0_register, lo, hi)
    def i_vcvtps2pd(self, i, need): return self._vcvt_up(i, 'f32x4', 'double')
    def i_vcvtdq2pd(self, i, need): return self._vcvt_up(i, 'i32x4', 'double')

    # narrowing conversions: 4 x f64 (ymm/m256) or 2 (xmm/m128) -> xmm
    def _vcvt_down(self, i, lane):
        wide = (i.op1_kind == OK.REGISTER and RE.is_ymm(i.op1_register)) or (i.op1_kind == OK.MEMORY and self.msize(i) == 32)
        lo, hi = self.ysrc(i, 1)
        a, b = self.t(), self.t()
        o = [f'f64x2 {a} = (f64x2){lo}, {b} = (f64x2){hi if wide else "(v128){}"};']
        v = ', '.join(lane(x) for x in (f'{a}[0]', f'{a}[1]'))
        v += ', ' + (', '.join(lane(x) for x in (f'{b}[0]', f'{b}[1]')) if wide else '0, 0')
        return o + self.yset(i.op0_register, f'(v128)(f32x4){{{v}}}' if lane('x').startswith('(float)')
                             else f'(v128)(i32x4){{{v}}}')
    def i_vcvtpd2ps(self, i, need): return self._vcvt_down(i, lambda x: f'(float){x}')
    def i_vcvttpd2dq(self, i, need): return self._vcvt_down(i, lambda x: f'cvtt_f64_i32({x})')
    def i_vcvtpd2dq(self, i, need): return self._vcvt_down(i, lambda x: f'cvt_f64_i32({x})')

    # AVX2 ----------------------------------------------------------------------------------
    # lane-wise, through vex(): variable shifts and vpblendd (no legacy form; these are their halves)
    def i_psllvd(self, i, need): return [self.wr_reg(i.op0_register, f'psllvd({self.rd_reg(i.op0_register)}, {self.xr(i, 1)})')]
    def i_psrlvd(self, i, need): return [self.wr_reg(i.op0_register, f'psrlvd({self.rd_reg(i.op0_register)}, {self.xr(i, 1)})')]
    def i_psravd(self, i, need): return [self.wr_reg(i.op0_register, f'psravd({self.rd_reg(i.op0_register)}, {self.xr(i, 1)})')]
    def i_psllvq(self, i, need): return [self.wr_reg(i.op0_register, f'psllvq({self.rd_reg(i.op0_register)}, {self.xr(i, 1)})')]
    def i_psrlvq(self, i, need): return [self.wr_reg(i.op0_register, f'psrlvq({self.rd_reg(i.op0_register)}, {self.xr(i, 1)})')]
    def i_pblendd(self, i, need): return self._blend_imm(i, 'u32x4', 4)

    def _vperm8(self, i, need, idx_op, src_op):
        """vpermd / vpermps: dst[k] = src[idx[k] & 7] across both halves"""
        (il, ih), (sl, sh) = self.ysrc(i, idx_op), self.ysrc(i, src_op)
        nm, decl = self.ytmp(il, ih, sl, sh)
        return [decl] + self.yset(i.op0_register, f'vpermd_half({nm[2]}, {nm[3]}, {nm[0]})', f'vpermd_half({nm[2]}, {nm[3]}, {nm[1]})')
    def i_vpermd(self, i, need): return self._vperm8(i, need, 1, 2)
    def i_vpermps(self, i, need): return self._vperm8(i, need, 1, 2)

    def i_vpermq(self, i, need):
        sl, sh = self.ysrc(i, 1)
        nm, decl = self.ytmp(sl, sh)
        m = i.immediate(2)
        q = lambda k: f'((u64x2){nm[(m >> (2 * k) & 3) >> 1]})[{(m >> (2 * k)) & 1}]'
        return [decl] + self.yset(i.op0_register, f'(v128)(u64x2){{{q(0)}, {q(1)}}}', f'(v128)(u64x2){{{q(2)}, {q(3)}}}')
    i_vpermpd = i_vpermq

    def _vpmovx(self, mn, i, need):
        """vpmovzx/vpmovsx with a ymm destination: 2n elements from xmm/m(2 * n * in)"""
        sx = mn[5] == 'S'   # VPMOV[SZ]X..
        a, b = mn[-2], mn[-1]
        size = {'B': 1, 'W': 2, 'D': 4, 'Q': 8}
        si, so = size[a.upper()], size[b.upper()]
        ST = {1: 'i8x16', 2: 'i16x8', 4: 'i32x4'}[si] if sx else {1: 'u8x16', 2: 'u16x8', 4: 'u32x4'}[si]
        DT = ({2: 'i16x8', 4: 'i32x4', 8: 'i64x2'} if sx else {2: 'u16x8', 4: 'u32x4', 8: 'u64x2'})[so]
        DE = ({2: 'int16_t', 4: 'int32_t', 8: 'int64_t'} if sx else {2: 'uint16_t', 4: 'uint32_t', 8: 'uint64_t'})[so]
        n = 16 // so          # elements per half
        nbytes = 2 * n * si
        if i.op1_kind == OK.MEMORY:
            ad = self.addr(i)
            src = {4: f'(v128)(u64x2){{ld32({ad}), 0}}', 8: f'(v128)(u64x2){{ld64({ad}), 0}}', 16: f'ld128({ad})'}[nbytes]
        else:
            src = self.rd_reg(self.yhalf(i.op1_register, False))
        t = self.t()
        lo = f'(v128)({DT}){{' + ', '.join(f'({DE}){t}[{k}]' for k in range(n)) + '}'
        hi = f'(v128)({DT}){{' + ', '.join(f'({DE}){t}[{n + k}]' for k in range(n)) + '}'
        return [f'{ST} {t} = ({ST}){src};'] + self.yset(i.op0_register, lo, hi)

    def _gather(self, i, need, es, isz):
        """vgather / vpgather (dst, vsib memory, mask(vvvv)): element k loads when its mask sign bit is set;
        the mask ends as zero; xmm forms zero the upper halves of dst and mask."""
        dst, msk = i.op0_register, i.op2_register
        xi = i.memory_index
        dw, iw = RE.is_ymm(dst), RE.is_ymm(xi)
        n = min((32 if dw else 16) // es, (32 if iw else 16) // isz)
        parts = []
        if i.memory_base != R.NONE:
            parts.append(self.rd_reg(i.memory_base))
        d = i.memory_displacement
        parts.append(f'(uint64_t){d - (1 << 64)}ll' if d >= 1 << 63 else f'{d:#x}ull')
        base = ' + '.join(parts)
        g = self.t()
        rdv = lambda r, hi: self.rd_reg(self.yhalf(r, hi)) if (hi and RE.is_ymm(r)) or not hi else '(v128){}'
        o = [f'v128 {g}d[2] = {{{rdv(dst, False)}, {rdv(dst, True)}}}, {g}m[2] = {{{rdv(msk, False)}, {rdv(msk, True)}}}, '
             f'{g}i[2] = {{{rdv(xi, False)}, {rdv(xi, True)}}};',
             f'rt_gather({g}d, {g}m, {g}i, {base}, {i.memory_index_scale}, {es}, {isz}, {n});']
        o += self.yset(dst, f'{g}d[0]', f'{g}d[1]' if dw else None)
        o += self.yset(msk, '(v128){}')
        return o
    def i_vgatherdps(self, i, need): return self._gather(i, need, 4, 4)
    def i_vgatherqps(self, i, need): return self._gather(i, need, 4, 8)
    def i_vgatherdpd(self, i, need): return self._gather(i, need, 8, 4)
    def i_vgatherqpd(self, i, need): return self._gather(i, need, 8, 8)
    i_vpgatherdd, i_vpgatherqd, i_vpgatherdq, i_vpgatherqq = i_vgatherdps, i_vgatherqps, i_vgatherdpd, i_vgatherqpd

    # BMI1 / BMI2 (VEX-encoded GPR operations) --------------------------------------------------
    def _bmi_flags(self, need, r, s, cf=None, zf=True):
        o = []
        if need & FL_CF: o.append(f'cf = {cf or 0};')
        if need & FL_OF: o.append('of = 0;')
        if need & FL_ZF: o.append(f'zf = ({r}) == 0;' if zf else 'zf = 0;')
        if need & FL_SF: o.append(f'sf = (({r}) >> {s * 8 - 1}) & 1;')
        if need & FL_PF: o.append(f'pf = par8({r});')
        if need & FL_AF: o.append('af = 0;')
        return o

    def i_andn(self, i, need):
        s = self.opsize(i, 0); T = U[s]; r = self.t()
        return [f'{T} {r} = ({T})(~({T}){self.rd(i, 1)} & ({T}){self.rd(i, 2)});', self.wr(i, 0, r)] + self._bmi_flags(need, r, s)

    def i_bextr(self, i, need):
        s = self.opsize(i, 0); T = U[s]; r, c = self.t(), self.t()
        o = [f'{T} {c} = ({T}){self.rd(i, 2)};', f'{T} {r} = ({c} & 0xff) >= {s * 8} ? 0 : ({T}){self.rd(i, 1)} >> ({c} & 0xff);',
             f'if ((({c} >> 8) & 0xff) < {s * 8}) {r} &= ({T})((1ull << (({c} >> 8) & 0xff)) - 1);', self.wr(i, 0, r)]
        return o + self._bmi_flags(need, r, s)

    def _bls(self, i, need, expr, cf, zf=True):
        s = self.opsize(i, 0); T = U[s]; a, r = self.t(), self.t()
        return [f'{T} {a} = ({T}){self.rd(i, 1)};', f'{T} {r} = ({T})({expr.format(a=a)});', self.wr(i, 0, r)] +             self._bmi_flags(need, r, s, cf.format(a=a), zf)
    def i_blsi(self, i, need): return self._bls(i, need, '{a} & -{a}', '{a} != 0')
    def i_blsmsk(self, i, need): return self._bls(i, need, '{a} ^ ({a} - 1)', '{a} == 0', zf=False)
    def i_blsr(self, i, need): return self._bls(i, need, '{a} & ({a} - 1)', '{a} == 0')

    def i_bzhi(self, i, need):
        s = self.opsize(i, 0); T = U[s]; a, n, r = self.t(), self.t(), self.t()
        o = [f'{T} {a} = ({T}){self.rd(i, 1)};', f'unsigned {n} = (unsigned)({self.rd(i, 2)} & 0xff);',
             f'{T} {r} = {n} < {s * 8} ? ({T})({a} & ((1ull << {n}) - 1)) : {a};', self.wr(i, 0, r)]
        return o + self._bmi_flags(need, r, s, f'{n} > {s * 8 - 1}')

    def _shx(self, i, need, op):
        s = self.opsize(i, 0); T = U[s]
        c = f'({self.rd(i, 2)} & {s * 8 - 1})'
        v = f'({S[s]}){self.rd(i, 1)} >> {c}' if op == 'sar' else f'({T}){self.rd(i, 1)} {"<<" if op == "shl" else ">>"} {c}'
        return [self.wr(i, 0, f'({T})({v})')]
    def i_shlx(self, i, need): return self._shx(i, need, 'shl')
    def i_shrx(self, i, need): return self._shx(i, need, 'shr')
    def i_sarx(self, i, need): return self._shx(i, need, 'sar')

    def i_rorx(self, i, need):
        s = self.opsize(i, 0); T = U[s]; a = self.t()
        k = i.immediate(2) & (s * 8 - 1)
        v = a if k == 0 else f'({T})(({a} >> {k}) | ({a} << {s * 8 - k}))'
        return [f'{T} {a} = ({T}){self.rd(i, 1)};', self.wr(i, 0, v)]

    def i_pdep(self, i, need):
        s = self.opsize(i, 0)
        return [self.wr(i, 0, f'({U[s]})rt_pdep({self.rd(i, 1)}, {self.rd(i, 2)})')]
    def i_pext(self, i, need):
        s = self.opsize(i, 0)
        return [self.wr(i, 0, f'({U[s]})rt_pext({self.rd(i, 1)}, {self.rd(i, 2)})')]

    def i_mulx(self, i, need):
        s = self.opsize(i, 0); p = self.t()
        if s == 8:
            o = [f'u128 {p} = (u128){self.rd_reg(R.RDX)} * (u128)(uint64_t){self.rd(i, 2)};',
                 self.wr(i, 1, f'(uint64_t){p}'), self.wr(i, 0, f'(uint64_t)({p} >> 64)')]
        else:
            o = [f'uint64_t {p} = (uint64_t)(uint32_t){self.rd_reg(R.RDX)} * (uint32_t){self.rd(i, 2)};',
                 self.wr(i, 1, f'(uint32_t){p}'), self.wr(i, 0, f'(uint32_t)({p} >> 32)')]
        return o

    # F16C
    def i_vcvtph2ps(self, i, need):
        wide = RE.is_ymm(i.op0_register)
        if i.op1_kind == OK.MEMORY:
            a = self.addr(i)
            src = f'ld128({a})' if wide else f'(v128)(u64x2){{ld64({a}), 0}}'
        else:
            src = self.rd_reg(self.yhalf(i.op1_register, False))
        (t,), decl = self.ytmp(src)
        return [decl] + self.yset(i.op0_register, f'cvtph2ps({t}, 0)', f'cvtph2ps({t}, 1)' if wide else None)

    def i_vcvtps2ph(self, i, need):
        lo, hi = self.ysrc(i, 1)
        wide = RE.is_ymm(i.op1_register)
        v = f'cvtps2ph({lo}, {hi if wide else "(v128){}"})'
        if i.op0_kind == OK.MEMORY:
            return [f'st128({self.addr(i)}, {v});'] if wide else [f'st64({self.addr(i)}, ((u64x2){v})[0]);']
        return self.yset(i.op0_register, v)

    # FMA3: dst(a), b(vvvv), c(r/m). 132: a*c+b, 213: b*a+c, 231: b*c+a
    def vex_fma(self, i, mn):
        neg, kind, order, ty = FMA_RE.match(mn).groups()
        scalar = ty in ('SS', 'SD')
        s = 4 if ty in ('PS', 'SS') else 8
        T, E = ('f32x4', 'float') if s == 4 else ('f64x2', 'double')
        n = 16 // s
        fma = 'fmaf' if s == 4 else 'fma'
        wide = RE.is_ymm(i.op0_register)
        out = []
        for hi in ((False, True) if wide else (False,)):
            a = self.rd_reg(self.yhalf(i.op0_register, hi))
            b = self.rd_reg(self.yhalf(i.op1_register, hi))
            if i.op2_kind == OK.REGISTER:
                c = self.rd_reg(self.yhalf(i.op2_register, hi))
            elif scalar:
                c = f'(v128)({T}){{ld{"f32" if s == 4 else "f64"}({self.addr(i)})}}'
            else:
                c = f'ld128({self.addr(i)}{" + 16" if hi else ""})'
            ta, tb, tc, tr = self.t(), self.t(), self.t(), self.t()
            out.append(f'{T} {ta} = ({T}){a}, {tb} = ({T}){b}, {tc} = ({T}){c}, {tr} = {ta};')
            x, y, z = {'132': (ta, tc, tb), '213': (tb, ta, tc), '231': (tb, tc, ta)}[order]
            for k in range(1 if scalar else n):
                sub = {'MADD': False, 'MSUB': True, 'MADDSUB': k % 2 == 0, 'MSUBADD': k % 2 == 1}[kind]
                out.append(f'{tr}[{k}] = {fma}({"-" if neg else ""}{x}[{k}], {y}[{k}], {"-" if sub else ""}{z}[{k}]);')
            out.append(self.wr_reg(self.yhalf(i.op0_register, hi), f'(v128){tr}'))
        if not wide:
            out.append(self.wr_reg(self.yhalf(i.op0_register, True), '(v128){}'))
        return out

    # integer ALU ------------------------------------------------------------------------------
    def _alu(self, i, need, op, kind):
        s = self.opsize(i, 0)
        a, b, r = self.t(), self.t(), self.t()
        T = U[s]
        if i.has_lock_prefix and i.op0_kind == OK.MEMORY:
            ad = self.t()
            fn = {'+': '__atomic_fetch_add', '-': '__atomic_fetch_sub', '&': '__atomic_fetch_and',
                  '|': '__atomic_fetch_or', '^': '__atomic_fetch_xor'}[op]
            o = [f'uint64_t {ad} = {self.addr(i)};', f'{T} {b} = {self.rd(i, 1, s)};',
                 f'{T} {a} = {fn}(({T} *){ad}, {b}, __ATOMIC_SEQ_CST);', f'{T} {r} = ({T})({a} {op} {b});']
        else:
            o = [f'{T} {a} = {self.rd(i, 0)};', f'{T} {b} = {self.rd(i, 1, s)};', f'{T} {r} = ({T})({a} {op} {b});']
            if kind != 'cmp':
                o.append(self.wr(i, 0, r))
        if op == '+':
            o += self.fl_add(need, a, b, r, s)
        elif op == '-':
            o += self.fl_sub(need, a, b, r, s)
        else:
            o += self.fl_logic(need, r, s)
        return o

    def i_add(self, i, need): return self._alu(i, need, '+', 'w')
    def i_sub(self, i, need): return self._alu(i, need, '-', 'w')
    def i_and(self, i, need): return self._alu(i, need, '&', 'w')
    def i_or(self, i, need): return self._alu(i, need, '|', 'w')
    def i_cmp(self, i, need): return self._alu(i, need, '-', 'cmp')
    def i_test(self, i, need): return self._alu(i, need, '&', 'cmp')

    def i_xor(self, i, need):
        if i.op0_kind == OK.REGISTER and i.op1_kind == OK.REGISTER and i.op0_register == i.op1_register:
            s = self.opsize(i, 0)
            o = [self.wr(i, 0, '0')]
            return o + self.fl_logic(need, '0', s)
        return self._alu(i, need, '^', 'w')

    def _adcsbb(self, i, need, op):
        s = self.opsize(i, 0)
        T = U[s]
        a, b, r = self.t(), self.t(), self.t()
        o = [f'{T} {a} = {self.rd(i, 0)};', f'{T} {b} = {self.rd(i, 1, s)};', f'bool cin{r} = cf;',
             f'{T} {r} = ({T})({a} {op} {b} {op} cin{r});', self.wr(i, 0, r)]
        if op == '+':
            o += self.fl_add(need, a, b, r, s, carry=f'cin{r}')
        else:
            o += self.fl_sub(need, a, b, r, s, borrow=f'cin{r}')
        return o

    def i_adc(self, i, need): return self._adcsbb(i, need, '+')
    def i_sbb(self, i, need): return self._adcsbb(i, need, '-')

    def _incdec(self, i, need, op):
        s = self.opsize(i, 0)
        T = U[s]
        a, r = self.t(), self.t()
        if i.has_lock_prefix:
            ad = self.t()
            fn = '__atomic_fetch_add' if op == '+' else '__atomic_fetch_sub'
            o = [f'uint64_t {ad} = {self.addr(i)};', f'{T} {a} = {fn}(({T} *){ad}, ({T})1, __ATOMIC_SEQ_CST);',
                 f'{T} {r} = ({T})({a} {op} 1);']
        else:
            o = [f'{T} {a} = {self.rd(i, 0)};', f'{T} {r} = ({T})({a} {op} 1);', self.wr(i, 0, r)]
        need &= ~FL_CF
        if op == '+':
            o += self.fl_add(need, a, f'({T})1', r, s)
        else:
            o += self.fl_sub(need, a, f'({T})1', r, s)
        return o

    def i_inc(self, i, need): return self._incdec(i, need, '+')
    def i_dec(self, i, need): return self._incdec(i, need, '-')

    def i_neg(self, i, need):
        s = self.opsize(i, 0); T = U[s]
        a, r = self.t(), self.t()
        o = [f'{T} {a} = {self.rd(i, 0)};', f'{T} {r} = ({T})(0 - {a});', self.wr(i, 0, r)]
        o += self.fl_sub(need & ~FL_CF, f'({T})0', a, r, s)
        if need & FL_CF: o.append(f'cf = {a} != 0;')
        return o

    def i_not(self, i, need):
        s = self.opsize(i, 0)
        return [self.wr(i, 0, f'~{self.rd(i, 0)}')]

    def i_mov(self, i, need):
        s = self.opsize(i, 0)
        if i.op0_kind == OK.REGISTER and i.op1_kind == OK.REGISTER and (RE.is_segment_register(i.op0_register) or RE.is_segment_register(i.op1_register)):
            raise Unimpl('mov seg')
        return [self.wr(i, 0, self.rd(i, 1, s))]

    def i_movzx(self, i, need):
        return [self.wr(i, 0, f'(uint64_t){self.rd(i, 1)}')]

    def i_movsx(self, i, need):
        s1 = self.opsize(i, 1)
        return [self.wr(i, 0, f'(uint64_t)(int64_t)({S[s1]}){self.rd(i, 1)}')]

    i_movsxd = i_movsx

    def i_lea(self, i, need):
        s = self.opsize(i, 0)
        return [self.wr(i, 0, self.addr(i))]

    def i_nop(self, i, need): return []
    # pause: a real delay (rt.h rt_pause). Spin loops count pauses as their time budget before they sleep:
    # as a no-op the spin ended tens of times sooner and every short wait became a kernel sleep and wake
    def i_pause(self, i, need): return ['rt_pause();']
    i_prefetcht0 = i_prefetcht1 = i_prefetcht2 = i_prefetchnta = i_prefetchw = i_nop
    i_lfence = i_sfence = i_nop

    def i_mfence(self, i, need): return ['__atomic_thread_fence(__ATOMIC_SEQ_CST);']

    def i_xchg(self, i, need):
        s = self.opsize(i, 0); T = U[s]
        a, b = self.t(), self.t()
        if i.op0_kind == OK.MEMORY or i.op1_kind == OK.MEMORY:
            mi, ri = (0, 1) if i.op0_kind == OK.MEMORY else (1, 0)
            ad = self.t()
            return [f'uint64_t {ad} = {self.addr(i)};', f'{T} {b} = {self.rd(i, ri)};',
                    f'{T} {a} = __atomic_exchange_n(({T} *){ad}, {b}, __ATOMIC_SEQ_CST);', self.wr(i, ri, a)]
        return [f'{T} {a} = {self.rd(i, 0)};', f'{T} {b} = {self.rd(i, 1)};', self.wr(i, 0, b), self.wr(i, 1, a)]

    def i_xadd(self, i, need):
        s = self.opsize(i, 0); T = U[s]
        a, b, r = self.t(), self.t(), self.t()
        if i.op0_kind == OK.MEMORY:
            ad = self.t()
            o = [f'uint64_t {ad} = {self.addr(i)};', f'{T} {b} = {self.rd(i, 1)};',
                 f'{T} {a} = __atomic_fetch_add(({T} *){ad}, {b}, __ATOMIC_SEQ_CST);', f'{T} {r} = ({T})({a} + {b});',
                 self.wr(i, 1, a)]
        else:
            o = [f'{T} {a} = {self.rd(i, 0)};', f'{T} {b} = {self.rd(i, 1)};', f'{T} {r} = ({T})({a} + {b});',
                 self.wr(i, 1, a), self.wr(i, 0, r)]
        return o + self.fl_add(need, a, b, r, s)

    def i_cmpxchg(self, i, need):
        s = self.opsize(i, 0); T = U[s]
        acc = {1: R.AL, 2: R.AX, 4: R.EAX, 8: R.RAX}[s]
        e, n, ok, old = self.t(), self.t(), self.t(), self.t()
        o = [f'{T} {e} = {self.rd_reg(acc)};', f'{T} {n} = {self.rd(i, 1)};']
        if i.op0_kind == OK.MEMORY:
            # x86's locked read idiom (`mov rcx, rax; lock cmpxchg [m], rcx`): with the new value equal to
            # the expected one memory cannot change, so an aligned one is a full fence and a load. A
            # compare-exchange there takes the cache line exclusively on every read (ARM), and the game's
            # job counters are read that way by every thread at once. Misaligned: as before (an atomic
            # load faults on some of those).
            ad = self.t()
            o += [f'uint64_t {ad} = {self.addr(i)};', f'{T} {old} = {e};', f'bool {ok};',
                  f'if ({e} == {n} && !({ad} & {s - 1})) {{ __atomic_thread_fence(__ATOMIC_SEQ_CST); '
                  f'{old} = __atomic_load_n(({T} *){ad}, __ATOMIC_SEQ_CST); {ok} = {old} == {e}; }}',
                  f'else {ok} = __atomic_compare_exchange_n(({T} *){ad}, &{old}, {n}, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);']
        else:
            o += [f'{T} {old} = {self.rd(i, 0)};', f'bool {ok} = {old} == {e};', f'if ({ok}) {{ {self.wr(i, 0, n)} }}']
        o.append(f'if (!{ok}) {{ {self.wr_reg(acc, old)} }}')
        r = self.t()
        o.append(f'{T} {r} = ({T})({e} - {old});')
        o += self.fl_sub(need, e, old, r, s)
        return o

    # stack ------------------------------------------------------------------------------------
    def i_push(self, i, need):
        s = self.opsize(i, 0) if i.op0_kind in (OK.REGISTER, OK.MEMORY) else 8
        v = self.t()
        self.rd_g.add(4); self.wr_g.add(4)
        if s == 2:
            return [f'uint16_t {v} = {self.rd(i, 0, 2)};', 'rsp -= 2;', f'st16(rsp, {v});']
        return [f'uint64_t {v} = {self.rd(i, 0, 8)};', 'rsp -= 8;', f'st64(rsp, {v});']

    def i_pop(self, i, need):
        self.rd_g.add(4); self.wr_g.add(4)
        s = self.opsize(i, 0)
        v = self.t()
        if s == 2:
            return [f'uint16_t {v} = ld16(rsp);', 'rsp += 2;', self.wr(i, 0, v)]
        # pop into [rsp+x] uses rsp after increment: compute value first
        return [f'uint64_t {v} = ld64(rsp);', 'rsp += 8;', self.wr(i, 0, v)]

    def i_leave(self, i, need):
        self.rd_g.update((4, 5)); self.wr_g.update((4, 5))
        return ['rsp = rbp;', 'rbp = ld64(rsp);', 'rsp += 8;']

    def i_pushfq(self, i, need):
        self.rd_g.add(4); self.wr_g.add(4)
        return ['rsp -= 8;', 'st64(rsp, 0x202ull | (uint64_t)cf | ((uint64_t)pf << 2) | ((uint64_t)af << 4) | '
                '((uint64_t)zf << 6) | ((uint64_t)sf << 7) | ((uint64_t)c->df << 10) | ((uint64_t)of << 11));']

    def i_popfq(self, i, need):
        self.rd_g.add(4); self.wr_g.add(4)
        v = self.t()
        return [f'uint64_t {v} = ld64(rsp);', 'rsp += 8;', f'cf = {v} & 1; pf = ({v} >> 2) & 1; af = ({v} >> 4) & 1; '
                f'zf = ({v} >> 6) & 1; sf = ({v} >> 7) & 1; c->df = ({v} >> 10) & 1; of = ({v} >> 11) & 1;']

    # shifts / rotates -------------------------------------------------------------------------
    def _count(self, i, s):
        if i.op1_kind == OK.REGISTER:
            return f'((uint32_t){self.rd(i, 1)} & {63 if s == 8 else 31})', None
        v = i.immediate(1) & (63 if s == 8 else 31)
        return str(v), v

    def i_shl(self, i, need):
        s = self.opsize(i, 0); T = U[s]; W = s * 8
        n, nc = self._count(i, s)
        if nc == 0:
            return []
        a, r, k = self.t(), self.t(), self.t()
        o = [f'{T} {a} = {self.rd(i, 0)};', f'unsigned {k} = {n};', f'{T} {r} = ({T})((uint64_t){a} << {k});']
        fl = []
        if need & FL_CF: fl.append(f'cf = {k} <= {W} ? ((uint64_t){a} >> ({W} - {k})) & 1 : 0;')
        if need & FL_OF: fl.append(f'of = ((({r}) >> {W - 1}) & 1) ^ (((uint64_t){a} >> ({W} - {k})) & 1);')
        if need & FL_AF: fl.append('af = 0;')
        fl += self.fl_szp(need, r, s)
        o.append(self.wr(i, 0, r) if nc is not None else f'if ({k}) {{ {self.wr(i, 0, r)} }}')
        if fl:
            o.append(f'if ({k}) {{ ' + ' '.join(fl) + ' }' if nc is None else ' '.join(fl))
        return o

    i_sal = i_shl

    def i_shr(self, i, need):
        s = self.opsize(i, 0); T = U[s]; W = s * 8
        n, nc = self._count(i, s)
        if nc == 0:
            return []
        a, r, k = self.t(), self.t(), self.t()
        o = [f'{T} {a} = {self.rd(i, 0)};', f'unsigned {k} = {n};', f'{T} {r} = ({T})({a} >> {k});']
        fl = []
        if need & FL_CF: fl.append(f'cf = ({a} >> ({k} - 1)) & 1;')
        if need & FL_OF: fl.append(f'of = ({a} >> {W - 1}) & 1;')
        if need & FL_AF: fl.append('af = 0;')
        fl += self.fl_szp(need, r, s)
        o.append(self.wr(i, 0, r) if nc is not None else f'if ({k}) {{ {self.wr(i, 0, r)} }}')
        if fl:
            o.append(f'if ({k}) {{ ' + ' '.join(fl) + ' }' if nc is None else ' '.join(fl))
        return o

    def i_sar(self, i, need):
        s = self.opsize(i, 0); T = U[s]; ST = S[s]
        n, nc = self._count(i, s)
        if nc == 0:
            return []
        a, r, k = self.t(), self.t(), self.t()
        o = [f'{T} {a} = {self.rd(i, 0)};', f'unsigned {k} = {n};', f'{T} {r} = ({T})(({ST}){a} >> {k});']
        fl = []
        if need & FL_CF: fl.append(f'cf = (({ST}){a} >> ({k} - 1)) & 1;')
        if need & FL_OF: fl.append('of = 0;')
        if need & FL_AF: fl.append('af = 0;')
        fl += self.fl_szp(need, r, s)
        o.append(self.wr(i, 0, r) if nc is not None else f'if ({k}) {{ {self.wr(i, 0, r)} }}')
        if fl:
            o.append(f'if ({k}) {{ ' + ' '.join(fl) + ' }' if nc is None else ' '.join(fl))
        return o

    def _rot(self, i, need, left):
        s = self.opsize(i, 0); T = U[s]; W = s * 8
        n, nc = self._count(i, s)
        if nc == 0:
            return []
        a, r, k = self.t(), self.t(), self.t()
        o = [f'{T} {a} = {self.rd(i, 0)};', f'unsigned {k} = ({n}) % {W};']
        if left:
            o.append(f'{T} {r} = {k} ? ({T})(({a} << {k}) | ({a} >> ({W} - {k}))) : {a};')
        else:
            o.append(f'{T} {r} = {k} ? ({T})(({a} >> {k}) | ({a} << ({W} - {k}))) : {a};')
        o.append(self.wr(i, 0, r))
        fl = []
        if need & FL_CF:
            fl.append(f'cf = {r} & 1;' if left else f'cf = ({r} >> {W - 1}) & 1;')
        if need & FL_OF:
            fl.append(f'of = (({r} >> {W - 1}) ^ {r}) & 1;' if left else f'of = (({r} >> {W - 1}) ^ ({r} >> {W - 2})) & 1;')
        if fl:
            o.append(f'if ({n}) {{ ' + ' '.join(fl) + ' }')
        return o

    def i_rol(self, i, need): return self._rot(i, need, True)
    def i_ror(self, i, need): return self._rot(i, need, False)

    def _rc(self, i, need, left):
        """RCL/RCR: rotate the W+1 bits CF:operand. The masked count is taken mod 9 (8-bit) or 17
        (16-bit); OF is defined for a count of 1 (RCL: MSB(result) ^ CF out; RCR: MSB(src) ^ CF in)."""
        s = self.opsize(i, 0); T = U[s]; W = s * 8
        n, nc = self._count(i, s)
        if nc == 0:
            return []
        a, v, r, k = self.t(), self.t(), self.t(), self.t()
        o = [f'{T} {a} = {self.rd(i, 0)};', f'unsigned {k} = ({n}) % {W + 1};',
             f'unsigned __int128 {v} = ((unsigned __int128)(cf & 1) << {W}) | {a};',
             f'unsigned __int128 m{v} = (((unsigned __int128)1) << {W + 1}) - 1;']
        if left:
            o.append(f'if ({k}) {v} = (({v} << {k}) | ({v} >> ({W + 1} - {k}))) & m{v};')
        else:
            o.append(f'if ({k}) {v} = (({v} >> {k}) | ({v} << ({W + 1} - {k}))) & m{v};')
        o.append(f'{T} {r} = ({T}){v};')
        fl = []
        if need & FL_OF:
            fl.append(f'of = (({r} >> {W - 1}) ^ (unsigned)({v} >> {W})) & 1;' if left
                      else f'of = (({a} >> {W - 1}) ^ cf) & 1;')
        if need & FL_CF:
            fl.append(f'cf = (unsigned)({v} >> {W}) & 1;')
        o.append(self.wr(i, 0, r))
        if fl:
            o.append(f'if ({k}) {{ ' + ' '.join(fl) + ' }')
        return o

    def i_rcl(self, i, need): return self._rc(i, need, True)
    def i_rcr(self, i, need): return self._rc(i, need, False)

    def _shd(self, i, need, left):
        s = self.opsize(i, 0); T = U[s]; W = s * 8
        if i.op2_kind == OK.REGISTER:
            n = f'((uint32_t){self.rd_reg(i.op2_register)} & {63 if s == 8 else 31})'
        else:
            n = str(i.immediate(2) & (63 if s == 8 else 31))
        a, b, r, k = self.t(), self.t(), self.t(), self.t()
        o = [f'{T} {a} = {self.rd(i, 0)};', f'{T} {b} = {self.rd(i, 1)};', f'unsigned {k} = {n};']
        if left:
            o.append(f'{T} {r} = {k} ? ({T})(({a} << {k}) | ((uint64_t){b} >> ({W} - {k}))) : {a};')
        else:
            o.append(f'{T} {r} = {k} ? ({T})(({a} >> {k}) | ((uint64_t){b} << ({W} - {k}))) : {a};')
        o.append(self.wr(i, 0, r))
        fl = []
        if need & FL_CF:
            fl.append(f'cf = ({a} >> ({W} - {k})) & 1;' if left else f'cf = ({a} >> ({k} - 1)) & 1;')
        if need & FL_OF: fl.append(f'of = (({r} ^ {a}) >> {W - 1}) & 1;')
        fl += self.fl_szp(need, r, s)
        if fl:
            o.append(f'if ({k}) {{ ' + ' '.join(fl) + ' }')
        return o

    def i_shld(self, i, need): return self._shd(i, need, True)
    def i_shrd(self, i, need): return self._shd(i, need, False)

    def _bt(self, i, need, op):
        s = self.opsize(i, 0); T = U[s]; W = s * 8
        if i.op0_kind == OK.MEMORY and i.op1_kind == OK.REGISTER:
            # bit string addressing: offset may reach beyond the operand
            ad, bi = self.t(), self.t()
            o = [f'int64_t {bi} = ({S[s]}){self.rd(i, 1)};',
                 f'uint64_t {ad} = {self.addr(i)} + (uint64_t)(({bi} >> 3) & ~(int64_t){s - 1});',
                 f'unsigned k{bi} = (unsigned)({bi} & {W - 1});',
                 f'{T} v{bi} = ld{W}({ad});', f'cf = (v{bi} >> k{bi}) & 1;']
            if op:
                o.append(f'st{W}({ad}, ({T})(v{bi} {op}));'.replace('BIT', f'(({T})1 << k{bi})'))
            return o
        k = self.t()
        cnt = f'((uint32_t){self.rd(i, 1)} & {W - 1})' if i.op1_kind == OK.REGISTER else str(i.immediate(1) & (W - 1))
        a = self.t()
        o = [f'unsigned {k} = {cnt};', f'{T} {a} = {self.rd(i, 0)};', f'cf = ({a} >> {k}) & 1;']
        if op:
            o.append(self.wr(i, 0, f'({T})({a} {op})'.replace('BIT', f'(({T})1 << {k})')))
        return o

    def i_bt(self, i, need): return self._bt(i, need, None)
    def i_bts(self, i, need): return self._bt(i, need, '| BIT')
    def i_btr(self, i, need): return self._bt(i, need, '& ~BIT')
    def i_btc(self, i, need): return self._bt(i, need, '^ BIT')

    def i_bsf(self, i, need):
        s = self.opsize(i, 0); a = self.t()
        return [f'{U[s]} {a} = {self.rd(i, 1)};', 'zf = ' + f'{a} == 0;',
                f'if ({a}) {{ {self.wr(i, 0, f"__builtin_ctzll({a})")} }}']

    def i_bsr(self, i, need):
        s = self.opsize(i, 0); a = self.t()
        return [f'{U[s]} {a} = {self.rd(i, 1)};', 'zf = ' + f'{a} == 0;',
                f'if ({a}) {{ {self.wr(i, 0, f"63 - __builtin_clzll((uint64_t){a})")} }}']

    def i_tzcnt(self, i, need):
        # clang emits rep bsf (decoded as TZCNT) only where BSF and TZCNT agree; use TZCNT semantics
        s = self.opsize(i, 0); a = self.t()
        return [f'{U[s]} {a} = {self.rd(i, 1)};', f'cf = {a} == 0;',
                self.wr(i, 0, f"{a} ? ({U[s]})__builtin_ctzll({a}) : ({U[s]}){s * 8}"),
                f'zf = ({a} & 1) != 0;']

    def i_bswap(self, i, need):
        s = self.opsize(i, 0)
        return [self.wr(i, 0, f'bswap{s * 8}({self.rd(i, 0)})')]

    # multiply / divide ------------------------------------------------------------------------
    def i_imul(self, i, need):
        if i.op_count == 1:
            s = self.opsize(i, 0)
            src = self.rd(i, 0)
            if s == 8:
                p = self.t()
                o = [f'i128 {p} = (i128)(int64_t)rax * (int64_t){src};', f'rax = (uint64_t){p};', f'rdx = (uint64_t)({p} >> 64);']
                self.rd_g.update((0, 2)); self.wr_g.update((0, 2))
                if need & (FL_CF | FL_OF): o.append(f'cf = of = {p} != (i128)(int64_t)(uint64_t){p};')
                return o
            if s == 4:
                p = self.t()
                o = [f'int64_t {p} = (int64_t)(int32_t)rax * (int32_t){src};', 'rax = (uint32_t)' + p + ';',
                     f'rdx = (uint32_t)((uint64_t){p} >> 32);']
                self.rd_g.update((0, 2)); self.wr_g.update((0, 2))
                if need & (FL_CF | FL_OF): o.append(f'cf = of = {p} != (int64_t)(int32_t){p};')
                return o
            raise Unimpl('imul1 small')
        s = self.opsize(i, 0)
        if i.op_count == 2:
            a, b = self.rd(i, 0), self.rd(i, 1)
        else:
            a, b = self.rd(i, 1), self.rd(i, 2, s)
        r = self.t()
        o = [f'{S[s]} {r};', f'bool ov{r} = __builtin_mul_overflow(({S[s]}){a}, ({S[s]}){b}, &{r});', self.wr(i, 0, f'({U[s]}){r}')]
        if need & (FL_CF | FL_OF): o.append(f'cf = of = ov{r};')
        o += self.fl_szp(need & (FL_ZF | FL_SF | FL_PF), f'({U[s]}){r}', s)
        return o

    def i_mul(self, i, need):
        s = self.opsize(i, 0)
        src = self.rd(i, 0)
        self.rd_g.update((0, 2)); self.wr_g.update((0, 2))
        p = self.t()
        if s == 8:
            o = [f'u128 {p} = (u128)rax * {src};', f'rax = (uint64_t){p};', f'rdx = (uint64_t)({p} >> 64);']
            if need & (FL_CF | FL_OF): o.append('cf = of = rdx != 0;')
            return o
        if s == 4:
            o = [f'uint64_t {p} = (uint64_t)(uint32_t)rax * {src};', f'rax = (uint32_t){p};', f'rdx = (uint32_t)({p} >> 32);']
            if need & (FL_CF | FL_OF): o.append('cf = of = rdx != 0;')
            return o
        if s == 1:
            o = [f'uint16_t {p} = (uint16_t)((uint8_t)rax * {src});', f'rax = (rax & ~0xffffull) | {p};']
            if need & (FL_CF | FL_OF): o.append(f'cf = of = ({p} >> 8) != 0;')
            return o
        raise Unimpl('mul16')

    def _div(self, i, need, signed):
        s = self.opsize(i, 0)
        src = self.rd(i, 0)
        self.rd_g.update((0, 2)); self.wr_g.update((0, 2))
        d, n = self.t(), self.t()
        if s == 8:
            if signed:
                return [f'int64_t {d} = (int64_t){src};', f'i128 {n} = (i128)(((u128)rdx << 64) | rax);',
                        f'rax = (uint64_t)(int64_t)({n} / {d});', f'rdx = (uint64_t)(int64_t)({n} % {d});']
            return [f'uint64_t {d} = {src};', f'u128 {n} = ((u128)rdx << 64) | rax;',
                    f'rax = (uint64_t)({n} / {d});', f'rdx = (uint64_t)({n} % {d});']
        if s == 4:
            if signed:
                return [f'int32_t {d} = (int32_t){src};', f'int64_t {n} = (int64_t)(((uint64_t)(uint32_t)rdx << 32) | (uint32_t)rax);',
                        f'rax = (uint32_t)(int32_t)({n} / {d});', f'rdx = (uint32_t)(int32_t)({n} % {d});']
            return [f'uint32_t {d} = {src};', f'uint64_t {n} = ((uint64_t)(uint32_t)rdx << 32) | (uint32_t)rax;',
                    f'rax = (uint32_t)({n} / {d});', f'rdx = (uint32_t)({n} % {d});']
        if s == 1:
            T = 'int16_t' if signed else 'uint16_t'
            D = 'int8_t' if signed else 'uint8_t'
            return [f'{D} {d} = ({D}){src};', f'{T} {n} = ({T})(uint16_t)rax;',
                    f'rax = (rax & ~0xffffull) | (uint16_t)(((uint16_t)(uint8_t)({n} % {d}) << 8) | (uint8_t)({n} / {d}));']
        if s == 2:
            T = 'int32_t' if signed else 'uint32_t'
            D = 'int16_t' if signed else 'uint16_t'
            return [f'{D} {d} = ({D}){src};', f'{T} {n} = ({T})(((uint32_t)(uint16_t)rdx << 16) | (uint16_t)rax);',
                    f'rax = (rax & ~0xffffull) | (uint16_t)({n} / {d});', f'rdx = (rdx & ~0xffffull) | (uint16_t)({n} % {d});']
        raise Unimpl('div')

    def i_div(self, i, need): return self._div(i, need, False)
    def i_idiv(self, i, need): return self._div(i, need, True)

    def i_cdqe(self, i, need):
        self.rd_g.add(0); self.wr_g.add(0)
        return ['rax = (uint64_t)(int64_t)(int32_t)rax;']

    def i_cwde(self, i, need):
        self.rd_g.add(0); self.wr_g.add(0)
        return ['rax = (uint32_t)(int32_t)(int16_t)rax;']

    def i_cbw(self, i, need):
        self.rd_g.add(0); self.wr_g.add(0)
        return ['rax = (rax & ~0xffffull) | (uint16_t)(int16_t)(int8_t)rax;']

    def i_cdq(self, i, need):
        self.rd_g.update((0, 2)); self.wr_g.add(2)
        return ['rdx = (uint32_t)((int32_t)rax >> 31);']

    def i_cqo(self, i, need):
        self.rd_g.update((0, 2)); self.wr_g.add(2)
        return ['rdx = (uint64_t)((int64_t)rax >> 63);']

    def i_cwd(self, i, need):
        self.rd_g.update((0, 2)); self.wr_g.add(2)
        return ['rdx = (rdx & ~0xffffull) | (uint16_t)((int16_t)rax >> 15);']

    # flags ops ------------------------------------------------------------------------------
    def i_stc(self, i, need): return ['cf = 1;']
    def i_clc(self, i, need): return ['cf = 0;']
    def i_cmc(self, i, need): return ['cf = !cf;']
    def i_cld(self, i, need): return ['c->df = 0;']
    def i_std(self, i, need): return ['c->df = 1;']

    def i_lahf(self, i, need):
        return [self.wr_reg(R.AH, '(uint8_t)(2 | cf | (pf << 2) | (af << 4) | (zf << 6) | (sf << 7))')]

    def i_sahf(self, i, need):
        v = self.t()
        return [f'uint8_t {v} = {self.rd_reg(R.AH)};', f'cf = {v} & 1; pf = ({v} >> 2) & 1; af = ({v} >> 4) & 1; zf = ({v} >> 6) & 1; sf = ({v} >> 7) & 1;']

    def i_setcc(self, i, need):
        return [self.wr(i, 0, f'(uint8_t)({CC[i.condition_code]} ? 1 : 0)')]

    def i_cmovcc(self, i, need):
        s = self.opsize(i, 0)
        v = self.t()
        o = [f'{U[s]} {v} = {self.rd(i, 1)};']
        if s == 4:
            # 32-bit cmov always zero-extends the destination
            k = self.greg(i.op0_register)[0]
            self.rd_g.add(k); self.wr_g.add(k)
            return o + [f'{GPR[k]} = {CC[i.condition_code]} ? (uint64_t){v} : (uint32_t){GPR[k]};']
        return o + [f'if ({CC[i.condition_code]}) {{ {self.wr(i, 0, v)} }}']

    # misc -----------------------------------------------------------------------------------
    def i_rdtsc(self, i, need):
        self.wr_g.update((0, 2)); self.rd_g.update((0, 2))
        v = self.t()
        return [f'uint64_t {v} = rt_rdtsc();', f'rax = (uint32_t){v};', f'rdx = {v} >> 32;']

    def i_cpuid(self, i, need):
        for k in (0, 1, 2, 3):
            self.rd_g.add(k); self.wr_g.add(k)
        return ['c->r[0] = rax; c->r[1] = rcx;', 'rt_cpuid(c);', 'rax = c->r[0]; rbx = c->r[3]; rcx = c->r[1]; rdx = c->r[2];']

    def i_xgetbv(self, i, need):
        self.wr_g.update((0, 2)); self.rd_g.update((0, 2))
        return ['rax = rt_xcr0(); rdx = 0;']  # x87+SSE, +AVX when cpuid reports it

    def i_stmxcsr(self, i, need): return [f'st32({self.addr(i)}, c->mxcsr);']
    def i_ldmxcsr(self, i, need): return [f'c->mxcsr = ld32({self.addr(i)});']
    def i_fnstcw(self, i, need): return [f'st16({self.addr(i)}, 0x37f);']
    def i_fldcw(self, i, need): return []

    # string ops ----------------------------------------------------------------------------
    def _strop(self, i, kind, s):
        T = U[s]
        rep = i.has_rep_prefix or i.has_repe_prefix
        for k in (1, 6, 7):
            self.rd_g.add(k); self.wr_g.add(k)
        step = f'(c->df ? -(int64_t){s} : (int64_t){s})'
        if kind == 'movs':
            body = f'st{s * 8}(rdi, ld{s * 8}(rsi)); rsi += {step}; rdi += {step};'
        elif kind == 'stos':
            self.rd_g.add(0)
            body = f'st{s * 8}(rdi, ({T})rax); rdi += {step};'
        elif kind == 'lods':
            self.wr_g.add(0); self.rd_g.add(0)
            body = self.wr_reg({1: R.AL, 2: R.AX, 4: R.EAX, 8: R.RAX}[s], f'ld{s * 8}(rsi)') + f' rsi += {step};'
        else:
            raise Unimpl(kind)
        if rep:
            if kind == 'movs' and s == 1:
                return ['if (!c->df) { memmove((void *)rdi, (void *)rsi, rcx); rsi += rcx; rdi += rcx; rcx = 0; }',
                        f'while (rcx) {{ {body} rcx--; }}']
            if kind == 'stos' and s == 1:
                return ['if (!c->df) { memset((void *)rdi, (uint8_t)rax, rcx); rdi += rcx; rcx = 0; }',
                        f'while (rcx) {{ {body} rcx--; }}']
            return [f'while (rcx) {{ {body} rcx--; }}']
        return [body]

    def i_movsb(self, i, need): return self._strop(i, 'movs', 1)
    def i_movsw(self, i, need): return self._strop(i, 'movs', 2)
    def i_movsq(self, i, need): return self._strop(i, 'movs', 8)
    def i_stosb(self, i, need): return self._strop(i, 'stos', 1)
    def i_stosw(self, i, need): return self._strop(i, 'stos', 2)
    def i_stosd(self, i, need): return self._strop(i, 'stos', 4)
    def i_stosq(self, i, need): return self._strop(i, 'stos', 8)
    def i_lodsb(self, i, need): return self._strop(i, 'lods', 1)
    def i_lodsw(self, i, need): return self._strop(i, 'lods', 2)
    def i_lodsd(self, i, need): return self._strop(i, 'lods', 4)
    def i_lodsq(self, i, need): return self._strop(i, 'lods', 8)

    def _scmp(self, i, need, kind, s):
        """scas (acc - [rdi]) / cmps ([rsi] - [rdi]); rep forms stop on rcx = 0, repe on ne, repne on e.
        The flags are those of the last comparison (unchanged when rcx starts at 0)."""
        T = U[s]
        for k in (1, 7) + ((6,) if kind == 'cmps' else (0,)):
            self.rd_g.add(k)
        self.wr_g.update((1, 7) + ((6,) if kind == 'cmps' else ()))
        step = f'(c->df ? -(int64_t){s} : (int64_t){s})'
        a, b, r = self.t(), self.t(), self.t()
        if kind == 'scas':
            load = f'{a} = ({T})rax; {b} = ld{s * 8}(rdi); rdi += {step};'
        else:
            load = f'{a} = ld{s * 8}(rsi); {b} = ld{s * 8}(rdi); rsi += {step}; rdi += {step};'
        flags = ' '.join(self.fl_sub(need | FL_ZF, a, b, r, s))
        rep = i.has_repe_prefix or i.has_repne_prefix
        if not rep:
            return [f'{T} {a}, {b}, {r};', load, f'{r} = ({T})({a} - {b});', flags]
        stop = f'if (!({r} == 0)) break;' if i.has_repe_prefix else f'if ({r} == 0) break;'
        return [f'{T} {a} = 0, {b} = 0, {r} = 0; bool ran{a} = false;',
                f'while (rcx) {{ {load} {r} = ({T})({a} - {b}); rcx--; ran{a} = true; {stop} }}',
                f'if (ran{a}) {{ {flags} }}']
    def i_scasb(self, i, need): return self._scmp(i, need, 'scas', 1)
    def i_scasw(self, i, need): return self._scmp(i, need, 'scas', 2)
    def i_scasd(self, i, need): return self._scmp(i, need, 'scas', 4)
    def i_scasq(self, i, need): return self._scmp(i, need, 'scas', 8)
    def i_cmpsb(self, i, need): return self._scmp(i, need, 'cmps', 1)
    def i_cmpsw(self, i, need): return self._scmp(i, need, 'cmps', 2)
    def i_cmpsq(self, i, need): return self._scmp(i, need, 'cmps', 8)
    def i_movnti(self, i, need): return [self.wr(i, 0, self.rd(i, 1))]

    def i_movsd(self, i, need):
        if i.op_count == 0 or i.op0_kind in (OK.MEMORY_SEG_RDI, OK.MEMORY_ESRDI):
            return self._strop(i, 'movs', 4)
        return self.sse_movs(i, 8)

    def i_cmpsd(self, i, need):
        if i.op_count == 0 or i.op0_kind not in (OK.REGISTER,):
            return self._scmp(i, need, 'cmps', 4)
        return self.sse_cmps(i, 8)

    # SSE -----------------------------------------------------------------------------------
    def xr(self, i, n, size=16):
        """xmm operand (or memory of `size` bytes) as v128 expression; memory scalar gets zero upper"""
        k = i.op_kind(n)
        if k == OK.REGISTER:
            return self.rd_reg(i.op_register(n))
        a = self.addr(i)
        if size == 16 and i.op0_kind == OK.REGISTER and RE.is_mm(i.op0_register):
            size = 8
        if size == 16:
            return f'ld128({a})'
        if size == 8:
            return f'(v128)(u64x2){{ld64({a}), 0}}'
        if size == 4:
            return f'(v128)(u32x4){{ld32({a}), 0, 0, 0}}'
        raise Unimpl('xr size')

    def xw(self, i, n, v):
        k = i.op_kind(n)
        if k == OK.REGISTER:
            return self.wr_reg(i.op_register(n), v)
        return f'st128({self.addr(i)}, {v});'

    def i_movaps(self, i, need): return [self.xw(i, 0, self.xr(i, 1))]
    i_movups = i_movdqa = i_movdqu = i_movapd = i_movupd = i_lddqu = i_movntps = i_movntdq = i_movntdqa = i_movaps

    def sse_movs(self, i, s):
        T = 'u32x4' if s == 4 else 'u64x2'
        if i.op0_kind == OK.MEMORY:
            return [f'st{s * 8}({self.addr(i)}, (({T}){self.rd_reg(i.op1_register)})[0]);']
        if i.op1_kind == OK.MEMORY:
            return [self.wr_reg(i.op0_register, self.xr(i, 1, s))]
        d, src = self.rd_reg(i.op0_register), self.rd_reg(i.op1_register)
        idx = '4, 1, 2, 3' if s == 4 else '2, 1'
        return [self.wr_reg(i.op0_register, f'(v128)__builtin_shufflevector(({T}){d}, ({T}){src}, {idx})')]

    def i_movss(self, i, need): return self.sse_movs(i, 4)

    def i_movd(self, i, need):
        if self._is_mm(i):
            return [self.wr_reg(i.op0_register, f'(v128)(u64x2){{(uint32_t){self.rd(i, 1, 4)}, 0}}')]
        if self._is_mm(i, 1):
            k = i.op1_register - R.MM0
            self.rd_m.add(k)
            return [self.wr(i, 0, f'(uint32_t)mm{k}', 4)]
        if i.op0_kind == OK.REGISTER and RE.is_xmm(i.op0_register):
            return [self.wr_reg(i.op0_register, f'(v128)(u32x4){{(uint32_t){self.rd(i, 1, 4)}, 0, 0, 0}}')]
        x = self.rd_reg(i.op1_register)
        return [self.wr(i, 0, f'((u32x4){x})[0]', 4)]

    def i_movq(self, i, need):
        if i.op0_kind == OK.REGISTER and RE.is_xmm(i.op0_register):
            if i.op1_kind == OK.REGISTER and RE.is_xmm(i.op1_register):
                return [self.wr_reg(i.op0_register, f'(v128)(u64x2){{((u64x2){self.rd_reg(i.op1_register)})[0], 0}}')]
            return [self.wr_reg(i.op0_register, f'(v128)(u64x2){{(uint64_t){self.rd(i, 1, 8)}, 0}}')]
        if self._is_mm(i):
            return [self.wr_reg(i.op0_register, f'(v128)(u64x2){{(uint64_t){self._mm_raw(i, 1)}, 0}}')]
        if self._is_mm(i, 1):
            k = i.op1_register - R.MM0
            self.rd_m.add(k)
            return [self.wr(i, 0, f'mm{k}', 8)]
        x = self.rd_reg(i.op1_register)
        return [self.wr(i, 0, f'((u64x2){x})[0]', 8)]

    def _scalar(self, i, s, expr):
        """dst lane0 = expr(a, b), a = dst lane0, b = src lane0 (xmm or mem)"""
        T, E, L = ('f32x4', 'float', 'ldf32') if s == 4 else ('f64x2', 'double', 'ldf64')
        d = self.rd_reg(i.op0_register)
        b = f'(({T}){self.rd_reg(i.op1_register)})[0]' if i.op1_kind == OK.REGISTER else f'{L}({self.addr(i)})'
        t = self.t()
        return [f'{T} {t} = ({T}){d};', f'{t}[0] = {expr.format(a=f"{t}[0]", b=b)};', self.wr_reg(i.op0_register, f'(v128){t}')]

    def i_addss(self, i, need): return self._scalar(i, 4, '{a} + {b}')
    def i_subss(self, i, need): return self._scalar(i, 4, '{a} - {b}')
    def i_mulss(self, i, need): return self._scalar(i, 4, '{a} * {b}')
    def i_divss(self, i, need): return self._scalar(i, 4, '{a} / {b}')
    def i_minss(self, i, need): return self._scalar(i, 4, 'minss({a}, {b})')
    def i_maxss(self, i, need): return self._scalar(i, 4, 'maxss({a}, {b})')
    def i_sqrtss(self, i, need): return self._scalar(i, 4, 'sqrtf({b})')
    def i_rcpss(self, i, need): return self._scalar(i, 4, '1.0f / {b}')
    def i_rsqrtss(self, i, need): return self._scalar(i, 4, '1.0f / sqrtf({b})')
    def i_addsd(self, i, need): return self._scalar(i, 8, '{a} + {b}')
    def i_subsd(self, i, need): return self._scalar(i, 8, '{a} - {b}')
    def i_mulsd(self, i, need): return self._scalar(i, 8, '{a} * {b}')
    def i_divsd(self, i, need): return self._scalar(i, 8, '{a} / {b}')
    def i_minsd(self, i, need): return self._scalar(i, 8, 'minsd({a}, {b})')
    def i_maxsd(self, i, need): return self._scalar(i, 8, 'maxsd({a}, {b})')
    def i_sqrtsd(self, i, need): return self._scalar(i, 8, 'sqrt({b})')

    def _packed(self, i, T, expr):
        d = self.rd_reg(i.op0_register)
        b = self.xr(i, 1)
        return [self.wr_reg(i.op0_register, '(v128)(' + expr.format(a=f'({T}){d}', b=f'({T}){b}') + ')')]

    def i_addps(self, i, need): return self._packed(i, 'f32x4', '{a} + {b}')
    def i_subps(self, i, need): return self._packed(i, 'f32x4', '{a} - {b}')
    def i_mulps(self, i, need): return self._packed(i, 'f32x4', '{a} * {b}')
    def i_divps(self, i, need): return self._packed(i, 'f32x4', '{a} / {b}')
    def i_addpd(self, i, need): return self._packed(i, 'f64x2', '{a} + {b}')
    def i_subpd(self, i, need): return self._packed(i, 'f64x2', '{a} - {b}')
    def i_mulpd(self, i, need): return self._packed(i, 'f64x2', '{a} * {b}')
    def i_divpd(self, i, need): return self._packed(i, 'f64x2', '{a} / {b}')
    def i_minps(self, i, need): return self._packed(i, 'v128', 'minps({a}, {b})')
    def i_maxps(self, i, need): return self._packed(i, 'v128', 'maxps({a}, {b})')
    def i_minpd(self, i, need): return self._packed(i, 'v128', 'minpd({a}, {b})')
    def i_maxpd(self, i, need): return self._packed(i, 'v128', 'maxpd({a}, {b})')
    def i_andps(self, i, need): return self._packed(i, 'u64x2', '{a} & {b}')
    i_andpd = i_pand = i_andps
    def i_orps(self, i, need): return self._packed(i, 'u64x2', '{a} | {b}')
    i_orpd = i_por = i_orps
    def i_andnps(self, i, need): return self._packed(i, 'u64x2', '~{a} & {b}')
    i_andnpd = i_pandn = i_andnps

    def i_xorps(self, i, need):
        if i.op1_kind == OK.REGISTER and i.op0_register == i.op1_register:
            return [self.wr_reg(i.op0_register, '(v128){}')]
        return self._packed(i, 'u64x2', '{a} ^ {b}')
    i_xorpd = i_pxor = i_xorps

    def i_sqrtps(self, i, need): return [self.wr_reg(i.op0_register, f'vsqrtps({self.xr(i, 1)})')]
    def i_sqrtpd(self, i, need): return [self.wr_reg(i.op0_register, f'vsqrtpd({self.xr(i, 1)})')]
    def i_rcpps(self, i, need): return [self.wr_reg(i.op0_register, f'rcpps({self.xr(i, 1)})')]
    def i_rsqrtps(self, i, need): return [self.wr_reg(i.op0_register, f'rsqrtps({self.xr(i, 1)})')]

    def i_paddb(self, i, need): return self._packed(i, 'u8x16', '{a} + {b}')
    def i_paddw(self, i, need): return self._packed(i, 'u16x8', '{a} + {b}')
    def i_paddd(self, i, need): return self._packed(i, 'u32x4', '{a} + {b}')
    def i_paddq(self, i, need): return self._packed(i, 'u64x2', '{a} + {b}')
    def i_psubb(self, i, need): return self._packed(i, 'u8x16', '{a} - {b}')
    def i_psubw(self, i, need): return self._packed(i, 'u16x8', '{a} - {b}')
    def i_psubd(self, i, need): return self._packed(i, 'u32x4', '{a} - {b}')
    def i_psubq(self, i, need): return self._packed(i, 'u64x2', '{a} - {b}')
    def i_pmullw(self, i, need): return self._packed(i, 'u16x8', '{a} * {b}')
    def i_pmulld(self, i, need): return self._packed(i, 'u32x4', '{a} * {b}')
    def i_pcmpeqb(self, i, need): return self._packed(i, 'u8x16', '{a} == {b}')
    def i_pcmpeqw(self, i, need): return self._packed(i, 'u16x8', '{a} == {b}')
    def i_pcmpeqd(self, i, need): return self._packed(i, 'u32x4', '{a} == {b}')
    def i_pcmpgtb(self, i, need): return self._packed(i, 'i8x16', '{a} > {b}')
    def i_pcmpgtw(self, i, need): return self._packed(i, 'i16x8', '{a} > {b}')
    def i_pcmpgtd(self, i, need): return self._packed(i, 'i32x4', '{a} > {b}')
    def i_pmaxub(self, i, need): return self._packed(i, 'u8x16', '({a} > {b} ? {a} : {b})')
    def i_pminub(self, i, need): return self._packed(i, 'u8x16', '({a} < {b} ? {a} : {b})')
    def i_pmaxsw(self, i, need): return self._packed(i, 'i16x8', '({a} > {b} ? {a} : {b})')
    def i_pminsw(self, i, need): return self._packed(i, 'i16x8', '({a} < {b} ? {a} : {b})')
    def i_pmaxsd(self, i, need): return self._packed(i, 'i32x4', '({a} > {b} ? {a} : {b})')
    def i_pminsd(self, i, need): return self._packed(i, 'i32x4', '({a} < {b} ? {a} : {b})')

    def _fn2(self, fn):
        def h(i, need):
            return [self.wr_reg(i.op0_register, f'{fn}({self.rd_reg(i.op0_register)}, {self.xr(i, 1)})')]
        return h

    def __getattr__(self, name):
        FN2 = {'i_paddsb', 'i_paddsw', 'i_paddusb', 'i_paddusw', 'i_psubsb', 'i_psubsw', 'i_psubusb', 'i_psubusw',
               'i_pmulhw', 'i_pmulhuw', 'i_pmulhrsw', 'i_pmuludq', 'i_pmaddwd', 'i_pmaddubsw', 'i_psadbw', 'i_pavgb',
               'i_pavgw', 'i_packssdw', 'i_packsswb', 'i_packuswb', 'i_packusdw', 'i_pshufb', 'i_phaddw', 'i_phaddd',
               'i_haddps', 'i_haddpd', 'i_hsubps', 'i_hsubpd', 'i_addsubps', 'i_addsubpd', 'i_psignb', 'i_psignw', 'i_psignd', 'i_phsubw', 'i_phsubd',
               'i_phaddsw', 'i_phsubsw'}
        if name in FN2:
            return self._fn2(name[2:])
        if name in ('i_pabsb', 'i_pabsw', 'i_pabsd'):
            fn = name[2:]
            return lambda i, need: [self.wr_reg(i.op0_register, f'{fn}({self.xr(i, 1)})')]
        raise AttributeError(name)

    # SSE4.1 / SSE4.2 / SSSE3 additions (mxwin) -------------------------------------------------
    def i_pcmpeqq(self, i, need): return self._packed(i, 'u64x2', '{a} == {b}')
    def i_pcmpgtq(self, i, need): return self._packed(i, 'i64x2', '{a} > {b}')
    def i_pminuw(self, i, need): return self._packed(i, 'u16x8', '({a} < {b} ? {a} : {b})')
    def i_pmaxuw(self, i, need): return self._packed(i, 'u16x8', '({a} > {b} ? {a} : {b})')
    def i_pminud(self, i, need): return self._packed(i, 'u32x4', '({a} < {b} ? {a} : {b})')
    def i_pmaxud(self, i, need): return self._packed(i, 'u32x4', '({a} > {b} ? {a} : {b})')
    def i_pminsb(self, i, need): return self._packed(i, 'i8x16', '({a} < {b} ? {a} : {b})')
    def i_pmaxsb(self, i, need): return self._packed(i, 'i8x16', '({a} > {b} ? {a} : {b})')

    def i_pmuldq(self, i, need):
        a, b = self.t(), self.t()
        return [f'i32x4 {a} = (i32x4){self.rd_reg(i.op0_register)}, {b} = (i32x4){self.xr(i, 1)};',
                self.wr_reg(i.op0_register, f'(v128)(i64x2){{(int64_t){a}[0] * {b}[0], (int64_t){a}[2] * {b}[2]}}')]

    def _blend_imm(self, i, T, n):
        m = i.immediate(2)
        return self._shuf(i, T, ', '.join(str(n + k if m >> k & 1 else k) for k in range(n)))
    def i_blendps(self, i, need): return self._blend_imm(i, 'u32x4', 4)
    def i_blendpd(self, i, need): return self._blend_imm(i, 'u64x2', 2)
    def i_pblendw(self, i, need): return self._blend_imm(i, 'u16x8', 8)

    def _blendv(self, i, T):
        # legacy encoding: the mask is the implicit xmm0 (sign bit per element)
        m = self.rd_reg(R.XMM0)
        d = self.rd_reg(i.op0_register)
        IT = {'u32x4': 'i32x4', 'u64x2': 'i64x2', 'u8x16': 'i8x16'}[T]
        return [self.wr_reg(i.op0_register, f'(v128)((({IT}){m} < 0) ? ({T}){self.xr(i, 1)} : ({T}){d})')]
    def i_blendvps(self, i, need): return self._blendv(i, 'u32x4')
    def i_blendvpd(self, i, need): return self._blendv(i, 'u64x2')
    def i_pblendvb(self, i, need): return self._blendv(i, 'u8x16')

    def i_roundps(self, i, need): return [self.wr_reg(i.op0_register, f'roundps({self.xr(i, 1)}, {i.immediate(2)})')]
    def i_roundpd(self, i, need): return [self.wr_reg(i.op0_register, f'roundpd({self.xr(i, 1)}, {i.immediate(2)})')]
    def i_roundss(self, i, need): return self._scalar(i, 4, f'round_f32({{b}}, {i.immediate(2)})')
    def i_roundsd(self, i, need): return self._scalar(i, 8, f'round_f64({{b}}, {i.immediate(2)})')
    def i_dpps(self, i, need): return [self.wr_reg(i.op0_register, f'dpps({self.rd_reg(i.op0_register)}, {self.xr(i, 1)}, {i.immediate(2)})')]
    def i_dppd(self, i, need): return [self.wr_reg(i.op0_register, f'dppd({self.rd_reg(i.op0_register)}, {self.xr(i, 1)}, {i.immediate(2)})')]
    def i_mpsadbw(self, i, need): return [self.wr_reg(i.op0_register, f'mpsadbw({self.rd_reg(i.op0_register)}, {self.xr(i, 1)}, {i.immediate(2)})')]
    def i_phminposuw(self, i, need): return [self.wr_reg(i.op0_register, f'phminposuw({self.xr(i, 1)})')]

    def i_insertps(self, i, need):
        mem = i.op1_kind == OK.MEMORY
        src = self.xr(i, 1, 4) if mem else self.rd_reg(i.op1_register)
        return [self.wr_reg(i.op0_register, f'insertps({self.rd_reg(i.op0_register)}, {src}, {i.immediate(2)}, {"true" if mem else "false"})')]

    def _pextr(self, i, T, lanes, size):
        x = self.rd_reg(i.op1_register)
        v = f'(({T}){x})[{i.immediate(2) & (lanes - 1)}]'
        if i.op0_kind == OK.MEMORY:
            return [self.wr(i, 0, v, size)]
        return [self.wr(i, 0, v if size == 8 else f'(uint32_t){v}')]
    def i_pextrb(self, i, need): return self._pextr(i, 'u8x16', 16, 1)
    def i_pextrd(self, i, need): return self._pextr(i, 'u32x4', 4, 4)
    def i_pextrq(self, i, need): return self._pextr(i, 'u64x2', 2, 8)
    def i_extractps(self, i, need): return self._pextr(i, 'u32x4', 4, 4)
    def i_pextrw(self, i, need):
        if self._is_mm(i, 1):
            return [self.wr(i, 0, f'((u16x8){self.rd_reg(i.op1_register)})[{i.immediate(2) & 3}]', 4)]
        return self._pextr(i, 'u16x8', 8, 2)

    def _pinsr(self, i, T, E, lanes, size):
        t = self.t()
        return [f'{T} {t} = ({T}){self.rd_reg(i.op0_register)};',
                f'{t}[{i.immediate(2) & (lanes - 1)}] = ({E}){self.rd(i, 1, size)};',
                self.wr_reg(i.op0_register, f'(v128){t}')]
    def i_pinsrb(self, i, need): return self._pinsr(i, 'u8x16', 'uint8_t', 16, 1)
    def i_pinsrd(self, i, need): return self._pinsr(i, 'u32x4', 'uint32_t', 4, 4)
    def i_pinsrq(self, i, need): return self._pinsr(i, 'u64x2', 'uint64_t', 2, 8)

    def _pmovx(self, i, src_t, dst_t, dst_e, n, in_size):
        nbytes = n * in_size
        if i.op1_kind == OK.MEMORY:
            a = self.addr(i)
            ld = {2: f'(v128)(u64x2){{ld16({a}), 0}}', 4: f'(v128)(u64x2){{ld32({a}), 0}}', 8: f'(v128)(u64x2){{ld64({a}), 0}}'}[nbytes]
        else:
            ld = self.rd_reg(i.op1_register)
        t = self.t()
        lanes = ', '.join(f'({dst_e}){t}[{k}]' for k in range(n))
        return [f'{src_t} {t} = ({src_t}){ld};', self.wr_reg(i.op0_register, f'(v128)({dst_t}){{{lanes}}}')]
    def i_pmovzxbw(self, i, need): return self._pmovx(i, 'u8x16', 'u16x8', 'uint16_t', 8, 1)
    def i_pmovzxbd(self, i, need): return self._pmovx(i, 'u8x16', 'u32x4', 'uint32_t', 4, 1)
    def i_pmovzxbq(self, i, need): return self._pmovx(i, 'u8x16', 'u64x2', 'uint64_t', 2, 1)
    def i_pmovzxwd(self, i, need): return self._pmovx(i, 'u16x8', 'u32x4', 'uint32_t', 4, 2)
    def i_pmovzxwq(self, i, need): return self._pmovx(i, 'u16x8', 'u64x2', 'uint64_t', 2, 2)
    def i_pmovzxdq(self, i, need): return self._pmovx(i, 'u32x4', 'u64x2', 'uint64_t', 2, 4)
    def i_pmovsxbw(self, i, need): return self._pmovx(i, 'i8x16', 'i16x8', 'int16_t', 8, 1)
    def i_pmovsxbd(self, i, need): return self._pmovx(i, 'i8x16', 'i32x4', 'int32_t', 4, 1)
    def i_pmovsxbq(self, i, need): return self._pmovx(i, 'i8x16', 'i64x2', 'int64_t', 2, 1)
    def i_pmovsxwd(self, i, need): return self._pmovx(i, 'i16x8', 'i32x4', 'int32_t', 4, 2)
    def i_pmovsxwq(self, i, need): return self._pmovx(i, 'i16x8', 'i64x2', 'int64_t', 2, 2)
    def i_pmovsxdq(self, i, need): return self._pmovx(i, 'i32x4', 'i64x2', 'int64_t', 2, 4)

    def i_ptest(self, i, need):
        a, b = self.t(), self.t()
        return [f'u64x2 {a} = (u64x2){self.rd_reg(i.op0_register)}, {b} = (u64x2){self.xr(i, 1)};',
                f'zf = (({a}[0] & {b}[0]) | ({a}[1] & {b}[1])) == 0;',
                f'cf = ((~{a}[0] & {b}[0]) | (~{a}[1] & {b}[1])) == 0;',
                'of = 0; sf = 0; af = 0; pf = 0;']

    def _pcmpstr(self, i, explicit, mask):
        imm = i.immediate(2)
        a, b, la, lb, r = self.t(), self.t(), self.t(), self.t(), self.t()
        fmt = imm & 3
        o = [f'v128 {a} = {self.rd_reg(i.op0_register)}, {b} = {self.xr(i, 1)};']
        if explicit:
            # REX.W forms take the lengths from rax/rdx, the others from eax/edx (sign-extended)
            w = i.code in (ix.Code.PCMPESTRI64_XMM_XMMM128_IMM8, ix.Code.PCMPESTRM64_XMM_XMMM128_IMM8)
            ax = self.rd_reg(R.RAX); dx = self.rd_reg(R.RDX)
            cast = '(int64_t)' if w else '(int64_t)(int32_t)'
            o.append(f'int {la} = pcmpstr_explicit_len({cast}{ax}, {fmt}), {lb} = pcmpstr_explicit_len({cast}{dx}, {fmt});')
        else:
            o.append(f'int {la} = pcmpstr_implicit_len({a}, {fmt}), {lb} = pcmpstr_implicit_len({b}, {fmt});')
        n = 8 if fmt & 1 else 16
        o.append(f'uint32_t {r} = pcmpstr({a}, {b}, {la}, {lb}, {imm});')
        if mask:
            o.append(self.wr_reg(R.XMM0, f'pcmpstr_mask({r}, {imm})'))
        else:
            o.append(self.wr_reg(R.ECX, f'pcmpstr_index({r}, {imm})'))
        o.append(f'cf = {r} != 0; zf = {lb} < {n}; sf = {la} < {n}; of = {r} & 1; af = 0; pf = 0;')
        return o
    def i_pcmpistri(self, i, need): return self._pcmpstr(i, False, False)
    def i_pcmpistrm(self, i, need): return self._pcmpstr(i, False, True)
    def i_pcmpestri(self, i, need): return self._pcmpstr(i, True, False)
    def i_pcmpestrm(self, i, need): return self._pcmpstr(i, True, True)

    def i_crc32(self, i, need):
        s = self.opsize(i, 1)
        fn = {1: 'crc32c_u8', 2: 'crc32c_u16', 4: 'crc32c_u32', 8: 'crc32c_u64'}[s]
        return [self.wr(i, 0, f'{fn}((uint32_t){self.rd_reg(i.op0_register)}, ({U[s]}){self.rd(i, 1, s)})')]

    def i_popcnt(self, i, need):
        s = self.opsize(i, 0); a = self.t()
        return [f'{U[s]} {a} = {self.rd(i, 1, s)};', self.wr(i, 0, f'({U[s]})__builtin_popcountll({a})'),
                f'zf = {a} == 0; cf = 0; of = 0; sf = 0; af = 0; pf = 0;']

    def i_lzcnt(self, i, need):
        s = self.opsize(i, 0); a = self.t()
        bits = s * 8
        return [f'{U[s]} {a} = {self.rd(i, 1, s)};',
                self.wr(i, 0, f'{a} ? ({U[s]})(__builtin_clzll((uint64_t){a}) - {64 - bits}) : ({U[s]}){bits}'),
                f'cf = {a} == 0; zf = ({a} >> {bits - 1}) & 1;']

    def i_cmpxchg16b(self, i, need):
        a, e, d, ok = self.t(), self.t(), self.t(), self.t()
        rax, rdx, rbx, rcx = (self.rd_reg(r) for r in (R.RAX, R.RDX, R.RBX, R.RCX))
        return [f'uint64_t {a} = {self.addr(i)};',
                f'u128 {e} = ((u128){rdx} << 64) | {rax}, {d} = ((u128){rcx} << 64) | {rbx};',
                f'bool {ok} = __atomic_compare_exchange_n((u128 *){a}, &{e}, {d}, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);',
                f'zf = {ok};',
                f'if (!{ok}) {{ {self.wr_reg(R.RAX, f"(uint64_t){e}")} {self.wr_reg(R.RDX, f"(uint64_t)({e} >> 64)")} }}']

    # shuffles
    def _shuf(self, i, T, idx, two=True):
        d = self.rd_reg(i.op0_register)
        b = self.xr(i, 1)
        if two:
            return [self.wr_reg(i.op0_register, f'(v128)__builtin_shufflevector(({T}){d}, ({T}){b}, {idx})')]
        return [self.wr_reg(i.op0_register, f'(v128)__builtin_shufflevector(({T}){b}, ({T}){b}, {idx})')]

    def i_shufps(self, i, need):
        m = i.immediate(2)
        return self._shuf(i, 'u32x4', f'{m & 3}, {(m >> 2) & 3}, {4 + ((m >> 4) & 3)}, {4 + ((m >> 6) & 3)}')

    def i_shufpd(self, i, need):
        m = i.immediate(2)
        return self._shuf(i, 'u64x2', f'{m & 1}, {2 + ((m >> 1) & 1)}')

    def i_pshufd(self, i, need):
        m = i.immediate(2)
        return self._shuf(i, 'u32x4', f'{m & 3}, {(m >> 2) & 3}, {(m >> 4) & 3}, {(m >> 6) & 3}', two=False)

    def i_pshuflw(self, i, need):
        m = i.immediate(2)
        return self._shuf(i, 'u16x8', f'{m & 3}, {(m >> 2) & 3}, {(m >> 4) & 3}, {(m >> 6) & 3}, 4, 5, 6, 7', two=False)

    def i_pshufhw(self, i, need):
        m = i.immediate(2)
        return self._shuf(i, 'u16x8', f'0, 1, 2, 3, {4 + (m & 3)}, {4 + ((m >> 2) & 3)}, {4 + ((m >> 4) & 3)}, {4 + ((m >> 6) & 3)}', two=False)

    def i_unpcklps(self, i, need): return self._shuf(i, 'u32x4', '0, 4, 1, 5')
    def i_unpckhps(self, i, need): return self._shuf(i, 'u32x4', '2, 6, 3, 7')
    def i_unpcklpd(self, i, need): return self._shuf(i, 'u64x2', '0, 2')
    def i_unpckhpd(self, i, need): return self._shuf(i, 'u64x2', '1, 3')
    i_punpckldq = i_unpcklps
    i_punpcklqdq = i_unpcklpd
    i_punpckhqdq = i_unpckhpd
    def i_punpcklbw(self, i, need): return self._shuf(i, 'u8x16', ', '.join(f'{k}, {16 + k}' for k in range(8)))
    def i_punpcklwd(self, i, need): return self._shuf(i, 'u16x8', ', '.join(f'{k}, {8 + k}' for k in range(4)))
    def i_movhlps(self, i, need): return self._shuf(i, 'u64x2', '3, 1')
    def i_movlhps(self, i, need): return self._shuf(i, 'u64x2', '0, 2')
    def i_movshdup(self, i, need): return self._shuf(i, 'u32x4', '1, 1, 3, 3', two=False)
    def i_movsldup(self, i, need): return self._shuf(i, 'u32x4', '0, 0, 2, 2', two=False)

    def i_movddup(self, i, need):
        if i.op1_kind == OK.MEMORY:
            v = self.t()
            return [f'uint64_t {v} = ld64({self.addr(i)});', self.wr_reg(i.op0_register, f'(v128)(u64x2){{{v}, {v}}}')]
        return self._shuf(i, 'u64x2', '0, 0', two=False)

    def _movlh(self, i, hi):
        # movlps/movhps/movlpd/movhpd: 64-bit half to/from memory
        if i.op0_kind == OK.MEMORY:
            return [f'st64({self.addr(i)}, ((u64x2){self.rd_reg(i.op1_register)})[{1 if hi else 0}]);']
        d = self.rd_reg(i.op0_register)
        t = self.t()
        return [f'u64x2 {t} = (u64x2){d};', f'{t}[{1 if hi else 0}] = ld64({self.addr(i)});', self.wr_reg(i.op0_register, f'(v128){t}')]

    def i_movlps(self, i, need): return self._movlh(i, False)
    def i_movhps(self, i, need): return self._movlh(i, True)
    i_movlpd = i_movlps
    i_movhpd = i_movhps

    def i_palignr(self, i, need):
        return [self.wr_reg(i.op0_register, f'palignr({self.rd_reg(i.op0_register)}, {self.xr(i, 1)}, {i.immediate(2)})')]

    def i_pslldq(self, i, need): return [self.wr_reg(i.op0_register, f'pslldq({self.rd_reg(i.op0_register)}, {i.immediate(1)})')]
    def i_psrldq(self, i, need): return [self.wr_reg(i.op0_register, f'psrldq({self.rd_reg(i.op0_register)}, {i.immediate(1)})')]

    def _vshift(self, fn):
        def h(i, need):
            if i.op1_kind in (OK.REGISTER, OK.MEMORY):
                cnt = f'((u64x2){self.xr(i, 1)})[0]'
            else:
                cnt = str(i.immediate(1))
            return [self.wr_reg(i.op0_register, f'{fn}({self.rd_reg(i.op0_register)}, {cnt})')]
        return h

    def i_psllw(self, i, need): return self._vshift('psllw')(i, need)
    def i_psrlw(self, i, need): return self._vshift('psrlw')(i, need)
    def i_psraw(self, i, need): return self._vshift('psraw')(i, need)
    def i_pslld(self, i, need): return self._vshift('pslld')(i, need)
    def i_psrld(self, i, need): return self._vshift('psrld')(i, need)
    def i_psrad(self, i, need): return self._vshift('psrad')(i, need)
    def i_psllq(self, i, need): return self._vshift('psllq')(i, need)
    def i_psrlq(self, i, need): return self._vshift('psrlq')(i, need)

    def i_pmovmskb(self, i, need): return [self.wr(i, 0, f'pmovmskb({self.rd_reg(i.op1_register)})', 4)]
    def i_movmskps(self, i, need): return [self.wr(i, 0, f'movmskps({self.rd_reg(i.op1_register)})', 4)]
    def i_movmskpd(self, i, need): return [self.wr(i, 0, f'movmskpd({self.rd_reg(i.op1_register)})', 4)]


    def i_pinsrw(self, i, need):
        t = self.t()
        lanes = 3 if self._is_mm(i) else 7
        return [f'u16x8 {t} = (u16x8){self.rd_reg(i.op0_register)};', f'{t}[{i.immediate(2) & lanes}] = (uint16_t){self.rd(i, 1, 2)};',
                self.wr_reg(i.op0_register, f'(v128){t}')]

    def sse_cmps(self, i, s):
        p = i.immediate(2)
        T, IT = ('f32x4', 'u32x4') if s == 4 else ('f64x2', 'u64x2')
        fn = 'cmpps' if s == 4 else 'cmppd'
        b = self.xr(i, 1, s)
        d = self.rd_reg(i.op0_register)
        t = self.t()
        return [f'{IT} {t} = ({IT}){d};', f'{t}[0] = (({IT}){fn}(({T}){d}, ({T}){b}, {p}))[0];', self.wr_reg(i.op0_register, f'(v128){t}')]

    def i_cmpss(self, i, need): return self.sse_cmps(i, 4)
    def i_cmpps(self, i, need): return [self.wr_reg(i.op0_register, f'(v128)cmpps((f32x4){self.rd_reg(i.op0_register)}, (f32x4){self.xr(i, 1)}, {i.immediate(2)})')]
    def i_cmppd(self, i, need): return [self.wr_reg(i.op0_register, f'(v128)cmppd((f64x2){self.rd_reg(i.op0_register)}, (f64x2){self.xr(i, 1)}, {i.immediate(2)})')]

    def _ucomi(self, i, need, s):
        T, L = ('f32x4', 'ldf32') if s == 4 else ('f64x2', 'ldf64')
        a, b = self.t(), self.t()
        bb = f'(({T}){self.rd_reg(i.op1_register)})[0]' if i.op1_kind == OK.REGISTER else f'{L}({self.addr(i)})'
        E = 'float' if s == 4 else 'double'
        o = [f'{E} {a} = (({T}){self.rd_reg(i.op0_register)})[0];', f'{E} {b} = {bb};', f'bool un{a} = {a} != {a} || {b} != {b};']
        if need & FL_ZF: o.append(f'zf = un{a} || {a} == {b};')
        if need & FL_PF: o.append(f'pf = un{a};')
        if need & FL_CF: o.append(f'cf = un{a} || {a} < {b};')
        if need & FL_OF: o.append('of = 0;')
        if need & FL_SF: o.append('sf = 0;')
        if need & FL_AF: o.append('af = 0;')
        return o

    def i_ucomiss(self, i, need): return self._ucomi(i, need, 4)
    def i_comiss(self, i, need): return self._ucomi(i, need, 4)
    def i_ucomisd(self, i, need): return self._ucomi(i, need, 8)
    def i_comisd(self, i, need): return self._ucomi(i, need, 8)

    # conversions
    def _cvt_to_lane0(self, i, T, expr):
        d = self.rd_reg(i.op0_register)
        t = self.t()
        return [f'{T} {t} = ({T}){d};', f'{t}[0] = {expr};', self.wr_reg(i.op0_register, f'(v128){t}')]

    def i_cvtsi2ss(self, i, need):
        s = self.opsize(i, 1)
        return self._cvt_to_lane0(i, 'f32x4', f'(float)({S[s]}){self.rd(i, 1)}')

    def i_cvtsi2sd(self, i, need):
        s = self.opsize(i, 1)
        return self._cvt_to_lane0(i, 'f64x2', f'(double)({S[s]}){self.rd(i, 1)}')

    def _src_lane0(self, i, s):
        if i.op1_kind == OK.REGISTER:
            return f'((f32x4){self.rd_reg(i.op1_register)})[0]' if s == 4 else f'((f64x2){self.rd_reg(i.op1_register)})[0]'
        return f'ldf32({self.addr(i)})' if s == 4 else f'ldf64({self.addr(i)})'

    def i_cvtss2sd(self, i, need): return self._cvt_to_lane0(i, 'f64x2', f'(double){self._src_lane0(i, 4)}')
    def i_cvtsd2ss(self, i, need): return self._cvt_to_lane0(i, 'f32x4', f'(float){self._src_lane0(i, 8)}')

    def _cvt2int(self, i, src_s, trunc):
        ds = self.opsize(i, 0)
        fn = ('cvtt' if trunc else 'cvt') + f'_f{src_s * 8}_i{ds * 8}'
        return [self.wr(i, 0, f'({U[ds]}){fn}({self._src_lane0(i, src_s)})')]

    def i_cvttss2si(self, i, need): return self._cvt2int(i, 4, True)
    def i_cvtss2si(self, i, need): return self._cvt2int(i, 4, False)
    def i_cvttsd2si(self, i, need): return self._cvt2int(i, 8, True)
    def i_cvtsd2si(self, i, need): return self._cvt2int(i, 8, False)

    def i_cvtdq2ps(self, i, need): return [self.wr_reg(i.op0_register, f'(v128)__builtin_convertvector((i32x4){self.xr(i, 1)}, f32x4)')]
    def i_cvttps2dq(self, i, need): return [self.wr_reg(i.op0_register, f'cvttps2dq({self.xr(i, 1)})')]
    def i_cvtps2dq(self, i, need): return [self.wr_reg(i.op0_register, f'cvtps2dq({self.xr(i, 1)})')]
    def i_cvttpd2dq(self, i, need): return [self.wr_reg(i.op0_register, f'cvttpd2dq({self.xr(i, 1)})')]
    def i_cvtpd2dq(self, i, need): return [self.wr_reg(i.op0_register, f'cvtpd2dq({self.xr(i, 1)})')]

    def i_cvtps2pd(self, i, need):
        t = self.t()
        src = self.xr(i, 1, 8)
        return [f'f32x4 {t} = (f32x4){src};', self.wr_reg(i.op0_register, f'(v128)(f64x2){{(double){t}[0], (double){t}[1]}}')]

    def i_cvtpd2ps(self, i, need):
        t = self.t()
        return [f'f64x2 {t} = (f64x2){self.xr(i, 1)};', self.wr_reg(i.op0_register, f'(v128)(f32x4){{(float){t}[0], (float){t}[1], 0, 0}}')]

    def i_cvtdq2pd(self, i, need):
        t = self.t()
        return [f'i32x4 {t} = (i32x4){self.xr(i, 1, 8)};', self.wr_reg(i.op0_register, f'(v128)(f64x2){{(double){t}[0], (double){t}[1]}}')]

    # MMX specials --------------------------------------------------------------------------
    def _is_mm(self, i, n=0):
        return i.op_kind(n) == OK.REGISTER and RE.is_mm(i.op_register(n))

    def _mm_raw(self, i, n):
        # 64-bit value of an MMX operand (register or m64)
        if i.op_kind(n) == OK.REGISTER:
            if RE.is_mm(i.op_register(n)):
                k = i.op_register(n) - R.MM0
                self.rd_m.add(k)
                return f'mm{k}'
            return self.rd(i, n)
        return f'ld64({self.addr(i)})'

    def i_emms(self, i, need): return []
    i_femms = i_emms

    def i_movdq2q(self, i, need):
        return [self.wr_reg(i.op0_register, self.rd_reg(i.op1_register))]

    def i_movq2dq(self, i, need):
        k = i.op1_register - R.MM0
        self.rd_m.add(k)
        return [self.wr_reg(i.op0_register, f'(v128)(u64x2){{mm{k}, 0}}')]

    def i_pshufw(self, i, need):
        m = i.immediate(2)
        t = self.t()
        idx = ', '.join(str((m >> (2 * k)) & 3) for k in range(4))
        typedef = 'typedef uint16_t u16x4_ __attribute__((vector_size(8)));'
        return [typedef, f'u16x4_ {t}; uint64_t s{t} = {self._mm_raw(i, 1)}; memcpy(&{t}, &s{t}, 8);',
                f'u16x4_ r{t} = __builtin_shufflevector({t}, {t}, {idx}); uint64_t o{t}; memcpy(&o{t}, &r{t}, 8);',
                self.wr_reg(i.op0_register, f'(v128)(u64x2){{o{t}, 0}}')]

    def _mm_pack(self, fn):
        def h(i, need):
            if not self._is_mm(i):
                return [self.wr_reg(i.op0_register, f'{fn}({self.rd_reg(i.op0_register)}, {self.xr(i, 1)})')]
            a, b = self._mm_raw(i, 0), self._mm_raw(i, 1)
            return [self.wr_reg(i.op0_register, f'{fn}((v128)(u64x2){{{a}, {b}}}, (v128){{}})')]
        return h

    def _mm_unpckh(self, T, idx):
        def h(i, need):
            if not self._is_mm(i):
                return self._shuf(i, T, idx)
            a, b = self._mm_raw(i, 0), self._mm_raw(i, 1)
            lo = {'u8x16': ', '.join(f'{k}, {16 + k}' for k in range(8)),
                  'u16x8': ', '.join(f'{k}, {8 + k}' for k in range(4)),
                  'u32x4': '0, 4, 1, 5'}[T]
            return [self.wr_reg(i.op0_register, f'(v128)__builtin_shufflevector(({T})(u64x2){{{a} >> 32, 0}}, ({T})(u64x2){{{b} >> 32, 0}}, {lo})')]
        return h

    def i_packsswb(self, i, need): return self._mm_pack('packsswb')(i, need)
    def i_packssdw(self, i, need): return self._mm_pack('packssdw')(i, need)
    def i_packuswb(self, i, need): return self._mm_pack('packuswb')(i, need)
    def i_punpckhbw(self, i, need): return self._mm_unpckh('u8x16', ', '.join(f'{8 + k}, {24 + k}' for k in range(8)))(i, need)
    def i_punpckhwd(self, i, need): return self._mm_unpckh('u16x8', ', '.join(f'{4 + k}, {12 + k}' for k in range(4)))(i, need)
    def i_punpckhdq(self, i, need): return self._mm_unpckh('u32x4', '2, 6, 3, 7')(i, need)

    # traps
    def i_int3(self, i, need): return [f'rt_trap(c, {i.ip:#x}ull);']
    def i_int(self, i, need):
        if i.immediate(0) == 0x29:     # __fastfail(code in ecx): never returns
            return [f'SYNC_OUT rt_fastfail(c, (uint32_t){self.rd_reg(R.RCX)}, G({i.ip - BASE:#x}));']
        return [f'rt_trap(c, {i.ip:#x}ull);']
    def i_rdsspq(self, i, need): return []   # shadow stacks off: a NOP, the register keeps its value
    def i_rdsspd(self, i, need): return []
    def i_incsspq(self, i, need): return []
    def i_fnclex(self, i, need): return []
    def i_ud2(self, i, need): return [f'rt_trap(c, {i.ip:#x}ull);']
    def i_hlt(self, i, need): return [f'rt_trap(c, {i.ip:#x}ull);']


# ----------------------------------------------------------------------------------------- function emission
def liveness(f, order, succ):
    """backward flag liveness; returns dict addr -> live-out mask"""
    ins = f.ins
    live_in_block = {b: 0 for b in order}
    changed = True
    blocks = order
    live_out = {}
    while changed:
        changed = False
        for b in reversed(blocks):
            out = 0
            for s in succ[b]:
                out |= live_in_block.get(s, FL_ALL)
            live = out
            for a in reversed(f.blocks[b]):
                i = ins[a]
                live_out[a] = live
                if i.flow_control == ix.FlowControl.CALL or i.flow_control == ix.FlowControl.INDIRECT_CALL:
                    live = 0
                    continue
                if i.flow_control == ix.FlowControl.RETURN:
                    live = 0
                    continue
                w = fl_mask(i.rflags_modified)
                rd = fl_mask(i.rflags_read)
                live = (live & ~w) | rd
            if live != live_in_block[b]:
                live_in_block[b] = live
                changed = True
    return live_out


def build_blocks(f):
    reach = sorted(f.reach)
    leaders = {f.start} | set(f.landing)
    for a in reach:
        i = f.ins[a]
        fc = i.flow_control
        if fc in (ix.FlowControl.CONDITIONAL_BRANCH, ix.FlowControl.UNCONDITIONAL_BRANCH):
            t = i.near_branch_target
            if t in f.reach:
                leaders.add(t)
            leaders.add(i.next_ip)
        elif fc in (ix.FlowControl.INDIRECT_BRANCH, ix.FlowControl.RETURN):
            leaders.add(i.next_ip)
            for t in f.tables.get(a, []):
                leaders.add(t)
        elif i.mnemonic == M.XBEGIN:
            leaders.add(i.near_branch_target)
    blocks, cur = {}, None
    prev_end = None
    for a in reach:
        if a in leaders or cur is None or prev_end != a:
            cur = a
            blocks[cur] = []
        blocks[cur].append(a)
        prev_end = f.ins[a].next_ip
    succ = {}
    for b, lst in blocks.items():
        i = f.ins[lst[-1]]
        fc = i.flow_control
        s = []
        if fc == ix.FlowControl.CONDITIONAL_BRANCH:
            if i.near_branch_target in blocks: s.append(i.near_branch_target)
            if i.next_ip in blocks: s.append(i.next_ip)
        elif fc == ix.FlowControl.UNCONDITIONAL_BRANCH:
            if i.near_branch_target in blocks: s.append(i.near_branch_target)
        elif fc == ix.FlowControl.INDIRECT_BRANCH:
            s = [t for t in f.tables.get(lst[-1], []) if t in blocks]
        elif fc in (ix.FlowControl.RETURN, ix.FlowControl.INTERRUPT, ix.FlowControl.EXCEPTION) or i.mnemonic in (M.UD2, M.HLT, M.INT3):
            pass
        elif fc == ix.FlowControl.CALL and f.call_noreturn(i):
            pass
        else:
            if i.next_ip in blocks: s.append(i.next_ip)
            if i.mnemonic == M.XBEGIN and i.near_branch_target in blocks: s.append(i.near_branch_target)
        succ[b] = s
    f.blocks = blocks
    return sorted(blocks), succ


def cname(sym):
    return 'I_' + ''.join(ch if ch.isalnum() or ch == '_' else '_' for ch in sym)


def stub_fn(e, t):
    """Callee for a call/jump to stub t: the native bridge, or for a symbol another lifted image
    defines, the S_ trampoline that jumps through the stub's GOT slot."""
    sym = e.img.stubs[t]
    if sym in GUEST:
        return f'S_{TAG}{t:x}'
    e.imports.add(sym)
    return cname(sym)


def slot_native(img, a):
    """Symbol of GOT slot a when it is bound to a native import (not another lifted image)."""
    sym = img.slot2sym.get(a)
    return sym if sym is not None and sym not in GUEST else None


_INFO = ix.InstructionInfoFactory()


def in_guard(a):
    k = bisect.bisect_right(GUARDED, (a, 1 << 64)) - 1
    return k >= 0 and GUARDED[k][0] <= a < GUARDED[k][1]


def hw_guards(e, i):
    """Inside a __try: the faults an __except can catch, raised before the instruction runs
    (docs/EH_DESIGN.md section 10): an explicit memory operand in the null page (0xC0000005, read 0 /
    write 1), div/idiv by zero (0xC0000094) or with a quotient that does not fit (0xC0000095)."""
    g = []
    a = i.ip
    if i.mnemonic not in (M.LEA, M.NOP, M.PREFETCHNTA, M.PREFETCHT0, M.PREFETCHT1, M.PREFETCHT2, M.PREFETCHW):
        for k in range(i.op_count):
            if i.op_kind(k) == OK.MEMORY:
                acc = [mm.access for mm in _INFO.info(i).used_memory()]
                rw = 1 if acc and acc[0] in (ix.OpAccess.WRITE, ix.OpAccess.COND_WRITE) else 0
                g.append(f'{{ uint64_t hw_a = {e.addr(i)}; if (hw_a < 0x10000) {{ SYNC_OUT rt_raise_hw(c, 0xC0000005u, G({a - BASE:#x}), {rw}, hw_a); }} }}')
                break
    if i.mnemonic in (M.DIV, M.IDIV):
        s = e.opsize(i, 0)
        d = e.rd(i, 0)
        rax, rdx = e.rd_reg(R.RAX), e.rd_reg(R.RDX)
        hi, lo = {1: (f'({rax} >> 8)', rax), 2: (rdx, rax), 4: (rdx, rax), 8: (rdx, rax)}[s]
        fn = 'rt_div_fault_s' if i.mnemonic == M.IDIV else 'rt_div_fault_u'
        g.append(f'{{ uint32_t hw_c = {fn}((uint64_t){hi}, (uint64_t){lo}, (uint64_t){d}, {s}); '
                 f'if (hw_c) {{ SYNC_OUT rt_raise_hw(c, hw_c, G({a - BASE:#x}), 0, 0); }} }}')
    return g


def emit_function(img, f, funcset, name_of):
    order, succ = build_blocks(f)
    live = liveness(f, order, succ)
    e = Emit(img, f, funcset)
    body = []
    targets = set()
    for b in order:
        for s in succ[b]:
            targets.add(s)
    targets |= set(f.landing)
    if order and order[0] != f.start:   # a chained fragment below its primary: still enter at the start
        body.append(f'goto L_{f.start:x};')
    for b in order:
        if b in targets or b == f.start:
            body.append(f'L_{b:x}:;')
        lst = f.blocks[b]
        for idx, a in enumerate(lst):
            i = f.ins[a]
            e.tmp = 0
            nxt = lst[idx + 1] if idx + 1 < len(lst) else None
            fc = i.flow_control
            out = []
            try:
                if i.is_invalid:
                    out = [f'rt_trap(c, {a:#x}ull); return;']
                elif fc == ix.FlowControl.CONDITIONAL_BRANCH:
                    if i.mnemonic in (M.JRCXZ, M.JECXZ, M.LOOP, M.LOOPE, M.LOOPNE):
                        raise Unimpl(MNAME[i.mnemonic])
                    t = i.near_branch_target
                    cond = CC[i.condition_code]
                    if t in f.blocks:
                        out = [f'if ({cond}) goto L_{t:x};']
                    elif t not in funcset:
                        out = [f'if ({cond}) {{ rt_trap(c, {a:#x}ull); return; }}']
                    else:
                        out = [f'if ({cond}) {{ SYNC_OUT F_{TAG}{t:x}(c); return; }}']
                        e.calls.add(t)
                elif fc == ix.FlowControl.UNCONDITIONAL_BRANCH:
                    t = i.near_branch_target
                    if t in f.blocks:
                        out = [f'goto L_{t:x};']
                    elif t in img.stubs:
                        out = [f'SYNC_OUT {stub_fn(e, t)}(c); return;']
                    elif t in funcset:
                        e.calls.add(t)
                        out = [f'SYNC_OUT F_{TAG}{t:x}(c); return;']
                    else:
                        out = [f'rt_trap(c, {a:#x}ull); return;']
                elif fc == ix.FlowControl.INDIRECT_BRANCH:
                    tv = e.t()
                    if i.op0_kind == OK.REGISTER:
                        src = e.rd_reg(i.op0_register)
                    else:
                        src = f'ld64({e.addr(i)})'
                        sym = slot_native(img, i.ip_rel_memory_address) if i.is_ip_rel_memory_operand else None
                        if sym:
                            e.imports.add(sym)
                            out = [f'SYNC_OUT {cname(sym)}(c); return;']
                    if not out:
                        tg = f.tables.get(a)
                        out = [f'uint64_t {tv} = {src};']
                        if tg:
                            cases = ' '.join(f'case {t - BASE:#x}ull: goto L_{t:x};' for t in tg if t in f.blocks)
                            for t in tg:
                                if t not in f.blocks and t in funcset:
                                    e.calls.add(t)
                                    cases += f' case {t - BASE:#x}ull: SYNC_OUT F_{TAG}{t:x}(c); return;'
                            out.append(f'switch ({tv} - gb) {{ {cases} default: break; }}')
                        out.append(f'SYNC_OUT rt_jump(c, {tv}); return;')
                elif fc == ix.FlowControl.CALL or fc == ix.FlowControl.INDIRECT_CALL:
                    e.rd_g.add(4); e.wr_g.add(4)
                    ret = i.next_ip
                    push = f'rsp -= 8; st64(rsp, G({ret - BASE:#x}));'
                    if fc == ix.FlowControl.CALL:
                        t = i.near_branch_target
                        if t in img.stubs:
                            call = f'{stub_fn(e, t)}(c);'
                        elif t in funcset:
                            e.calls.add(t)
                            call = f'F_{TAG}{t:x}(c);'
                        else:
                            call = None
                        out = [push, f'SYNC_OUT {call} SYNC_IN'] if call else [f'rt_trap(c, {a:#x}ull); return;']
                    else:
                        tv = e.t()
                        sym = slot_native(img, i.ip_rel_memory_address) if i.op0_kind == OK.MEMORY and i.is_ip_rel_memory_operand else None
                        if sym:
                            e.imports.add(sym)
                            out = [push, f'SYNC_OUT {cname(sym)}(c); SYNC_IN']
                        else:
                            src = e.rd_reg(i.op0_register) if i.op0_kind == OK.REGISTER else f'ld64({e.addr(i)})'
                            out = [f'uint64_t {tv} = {src};', push, f'SYNC_OUT rt_call(c, {tv}); SYNC_IN']
                    if f.call_noreturn(i) if fc == ix.FlowControl.CALL else False:
                        out.append('return;')
                elif fc == ix.FlowControl.RETURN:
                    e.rd_g.add(4); e.wr_g.add(4)
                    n = 8 + (i.immediate(0) if i.op_count else 0)
                    out = [f'rsp += {n}; SYNC_OUT return;']
                elif i.mnemonic == M.XBEGIN:
                    e.rd_g.add(0); e.wr_g.add(0)
                    out = ['rax = (rax & ~0xffffffffull);', f'goto L_{i.near_branch_target:x};']  # RTM not available: abort
                else:
                    out = e.emit_ins(i, live[a] & fl_mask(i.rflags_modified), nxt)
                if GUARDED and in_guard(a):
                    out = hw_guards(e, i) + out
            except Unimpl as u:
                e.unimpl[str(u)] += 1
                out = [f'rt_unimpl(c, {a:#x}ull, "{u}");']
            except Exception as ex:  # lifter bug on this instruction: keep going, count it
                key = f'{MNAME.get(i.mnemonic, "?")}:{type(ex).__name__}'
                e.unimpl['BUG ' + key] += 1
                out = [f'rt_unimpl(c, {a:#x}ull, "BUG {key}");']
            if len(out) > 1 or (out and '{' in out[0] and not out[0].startswith('if')):
                body.append('{ ' + ' '.join(out) + ' }')
            else:
                body.extend(out)
        # fallthrough to a block that does not directly follow (unreachable gap) -> explicit goto
        last = f.ins[lst[-1]]
        if last.flow_control in (ix.FlowControl.NEXT, ix.FlowControl.CALL, ix.FlowControl.INDIRECT_CALL,
                                 ix.FlowControl.CONDITIONAL_BRANCH) and not (last.flow_control == ix.FlowControl.CALL and f.call_noreturn(last)):
            nx = last.next_ip
            pos = order.index(b)
            if nx in f.blocks:
                if pos + 1 >= len(order) or order[pos + 1] != nx:
                    body.append(f'goto L_{nx:x};')
            else:
                if not f.inside(nx) and nx in funcset:
                    e.calls.add(nx)
                    body.append(f'SYNC_OUT F_{TAG}{nx:x}(c); return;')
                else:
                    body.append(f'rt_trap(c, {nx:#x}ull); return;')
    # prologue / sync
    rg, wg = sorted(e.rd_g | e.wr_g), sorted(e.wr_g)
    rx, wx = sorted(e.rd_x | e.wr_x), sorted(e.wr_x)
    rm, wm = sorted(e.rd_m | e.wr_m), sorted(e.wr_m)
    rh, wh = sorted(e.rd_h | e.wr_h), sorted(e.wr_h)
    sync_out = ' '.join([f'c->r[{k}] = {GPR[k]};' for k in wg] + [f'c->x[{k}] = x{k};' for k in wx] +
                        [f'c->mm[{k}] = mm{k};' for k in wm] + [f'c->xh[{k}] = h{k};' for k in wh])
    sync_in = ' '.join([f'{GPR[k]} = c->r[{k}];' for k in rg] + [f'x{k} = c->x[{k}];' for k in rx] +
                       [f'mm{k} = c->mm[{k}];' for k in rm] + [f'h{k} = c->xh[{k}];' for k in rh])
    head = [f'void F_{TAG}{f.start:x}(Cpu *c) {{', f'  const uint64_t gb = {GBV}; (void)gb;']
    if rg:
        head.append('  uint64_t ' + ', '.join(f'{GPR[k]} = c->r[{k}]' for k in rg) + ';')
    if rx:
        head.append('  v128 ' + ', '.join(f'x{k} = c->x[{k}]' for k in rx) + ';')
    if rm:
        head.append('  uint64_t ' + ', '.join(f'mm{k} = c->mm[{k}]' for k in rm) + ';')
    if rh:
        head.append('  v128 ' + ', '.join(f'h{k} = c->xh[{k}]' for k in rh) + ';')
    if e.use_vt:
        head.append('  v128 vt; (void)vt;')
    head.append('  bool cf = 0, pf = 0, af = 0, zf = 0, sf = 0, of = 0; (void)cf; (void)pf; (void)af; (void)zf; (void)sf; (void)of;')
    text = '\n'.join('  ' + l for l in body)
    if f.landing:
        # The exception unwinder (rt/seh.cpp, seh_restore) throws RtUnwind{cfa, ip} with the frame's
        # registers in c->r; the activation whose guest frame has that CFA and that pad reloads them and
        # jumps there. Same CFA but not our pad: a tail-called frame or a fragment, let the next one look.
        head.append('  const uint64_t rt_cfa = c->r[4] + 8; uint64_t rt_lp = 0;')
        cases = ' '.join(f'case {lp - BASE:#x}ull: goto L_{lp:x};' for lp in f.landing)
        mine = ' '.join(f'case {lp - BASE:#x}ull:' for lp in f.landing)
        text = ('  rt_retry:\n  try {\n'
                f'  if (rt_lp) switch (rt_lp - gb) {{ {cases} default: rt_bad_landing(c, rt_lp); }}\n'
                + text +
                '\n  } catch (const RtUnwind &rt_u) {\n    if (rt_u.cfa != rt_cfa) throw;\n'
                f'    switch (rt_u.ip - gb) {{ {mine} break; default: throw; }}\n'
                '    rt_lp = rt_u.ip; SYNC_IN\n    goto rt_retry;\n  }')
    text = text.replace('SYNC_OUT', sync_out).replace('SYNC_IN', sync_in)
    nm = name_of.get(f.start)
    cm = f'// {f.start:#x} {nm}' if nm else f'// {f.start:#x}'
    return cm + '\n' + '\n'.join(head) + '\n' + text + '\n}\n', e


def main():
    global BASE, TAG, GBV, CFSTR
    path, out = sys.argv[1], sys.argv[2]
    only = None
    per_file = 400
    guest_dlls = set()
    pad_files = []
    args = sys.argv[3:]
    while args:
        a = args.pop(0)
        if a == '--only':
            only = [int(x, 16) for x in args.pop(0).split(',')]
        elif a == '--per-file':
            per_file = int(args.pop(0))
        elif a == '--tag':          # second and later images: name prefix + own base variable
            t = args.pop(0)
            TAG, GBV = t + '_', 'rt_gb_' + t
        elif a == '--guest-syms':   # file: symbols defined by other lifted images
            GUEST.update(l.split()[0] for l in open(args.pop(0)) if l.strip())
        elif a == '--pads':         # file of extra landing pads: lines "[function] pad" (hex)
            pad_files.append(args.pop(0))
        elif a == '--guest-dlls':   # comma list of DLLs that are lifted images: their imports go through the IAT
            from pe import dll_key
            guest_dlls.update(dll_key(x) for x in args.pop(0).split(',') if x)
    os.makedirs(out, exist_ok=True)
    img = Image(path)
    m = img.m
    BASE = m.base
    from pe import apiset_host
    GUEST.update(sym for sym in img.slot2sym.values() if apiset_host(sym.split('!', 1)[0]) in guest_dlls)
    # C++/SEH landing pads (docs/EH_DESIGN.md section 8): {pad: kind}, assigned to the function containing them
    pads, pad_census, eh_entries, guarded = ehpads.scan(img)
    GUARDED[:] = guarded
    for pf in pad_files:
        for l in open(pf):
            w = l.split('#', 1)[0].split()
            if w:
                pads.setdefault(int(w[-1], 16), 'manual')
    pad_list = sorted(pads)
    pads_placed = set()
    text_end = img.text.addr + img.text.size
    starts = list(img.starts)
    # functions only EH data names (frameless destructors, unwind actions, filters): lift them too
    start_set = set(img.starts)
    for a in sorted(eh_entries):
        if a not in start_set and a not in img.stubs and not img.inside_pdata(a) and a not in pads:
            bisect.insort(starts, a)
            pad_census['eh entries added'] += 1
        elif img.inside_pdata(a):
            pad_census['eh entries inside a .pdata function (not lifted separately)'] += 1
    # extra entries: direct call / tail targets that are not function starts
    funcs = {}

    def bounds(st):
        k = bisect.bisect_right(starts, st)
        pe_end = img.pdata_end.get(st)
        if pe_end:   # a .pdata function keeps its range: extra entries inside it (jumps from elsewhere) do not cut it
            while k < len(starts) and starts[k] < pe_end and starts[k] not in img.pdata_end:
                k += 1
        nxt = min(starts[k] if k < len(starts) else text_end, img.section_end(st))   # never across a section end
        return min(nxt, pe_end) if pe_end else nxt

    todo = list(only) if only else list(starts)
    funcset = set(starts)
    report = collections.Counter()
    unimpl = collections.Counter()
    name_of = {}
    for name, val in m.exports.items():
        if val in funcset:
            name_of.setdefault(val, name)
    report['pdata functions'] = len(img.pdata_end)
    report['chained fragments merged'] = img.chain_merged
    report['chained fragments non-contiguous (extra ranges)'] = img.chain_separate
    report['code pointers (relocs)'] = img.code_ptrs
    report['import thunks'] = len(img.stubs)
    # pass 1: analyze, collect extra entries
    seen = set()
    while todo:
        st = todo.pop()
        if st in seen:
            continue
        seen.add(st)
        f = Func(img, st, bounds(st), img.fragments.get(st, ()))
        f.landing = [p for lo, hi in f.ranges for p in pad_list[bisect.bisect_left(pad_list, lo):bisect.bisect_left(pad_list, hi)]]
        pads_placed.update(f.landing)
        report['landing pads'] += len(f.landing)
        f.analyze()
        funcs[st] = f
        if only:
            continue
        for a in f.reach:
            i = f.ins[a]
            # function addresses taken with lea reg, [rip+X] (callbacks, vtables built in code): MSVC
            # x64 takes code addresses this way, and leaf functions have no .pdata entry to find them
            if i.mnemonic == M.LEA and i.is_ip_rel_memory_operand:
                t = i.ip_rel_memory_address
                if img.in_code(t) and t not in funcset and t not in img.stubs \
                        and not f.inside(t) and not img.inside_pdata(t):
                    funcset.add(t)
                    report['lea entries'] += 1
                    bisect.insort(starts, t)
                    todo.append(t)
                continue
            tbl = i.flow_control == ix.FlowControl.INDIRECT_BRANCH and a in f.tables
            if tbl:
                outs = [x for x in f.tables[a] if x in f.table_outside]
            elif i.flow_control in (ix.FlowControl.CALL, ix.FlowControl.UNCONDITIONAL_BRANCH, ix.FlowControl.CONDITIONAL_BRANCH):
                outs = [i.near_branch_target]
            else:
                outs = []
            for t in outs:
                if img.in_code(t) and t not in funcset and t not in img.stubs and not f.inside(t):
                    if img.inside_pdata(t) and f.start not in img.pdata_end:   # from a leaf into the middle of a .pdata function: decoded data?
                        report['branch targets inside other functions'] += 1
                        f.notes.append(f'{i.ip:#x} branches into the middle of a .pdata function at {t:#x}')
                        continue
                    funcset.add(t)
                    report['extra entries'] += 1
                    bisect.insort(starts, t)
                    todo.append(t)
    # pass 2: emit
    files = collections.defaultdict(list)
    decls = []
    allimports = set()
    allnotes = []
    for n, st in enumerate(sorted(funcs)):
        f = funcs[st]
        code, e = emit_function(img, f, funcset, name_of)
        if code.count('\n') > 15000:
            files[f'big_{st:x}'].append(code)
        else:
            files[n // per_file].append(code)
        decls.append(f'void F_{TAG}{st:x}(Cpu *c);')
        allimports |= e.imports
        unimpl.update(e.unimpl)
        report['functions'] += 1
        report['instructions'] += len(f.reach)
        report['tables'] += len(f.tables)
        for note in f.notes:
            report['notes'] += 1
            allnotes.append(f'{st:#x} {note}')
        # calls to functions we did not lift (only mode)
        for t in e.calls:
            if t not in funcs:
                decls.append(f'void F_{TAG}{t:x}(Cpu *c);')
    # every stub is callable too (function pointers to imports point at stubs): map stub -> bridge,
    # or for symbols of other lifted images, to an S_ trampoline through the stub's GOT slot
    tramp = []
    stub_ent = []
    for a, sym in sorted(img.stubs.items()):
        if sym in GUEST:
            b = m.read(a, 6)
            if b[:2] != b'\xff\x25':
                raise SystemExit(f'stub {a:#x} ({sym}) is not jmp [rip+disp32]')
            slot = a + 6 + struct.unpack('<i', b[2:6])[0]
            tramp.append(f'void S_{TAG}{a:x}(Cpu *c) {{ const uint64_t gb = {GBV}; rt_jump(c, ld64(G({slot - BASE:#x}))); }}  // {sym}')
            decls.append(f'void S_{TAG}{a:x}(Cpu *c);')
            stub_ent.append((a, f'S_{TAG}{a:x}'))
            report['guest stubs'] += 1
        else:
            allimports.add(sym)
            stub_ent.append((a, cname(sym)))
    files['stubs'].append('\n'.join(tramp) + '\n')
    def put(name, text):
        # unchanged outputs keep their mtime, so rebuilds only recompile what the relift changed
        path = os.path.join(out, name)
        try:
            if open(path, encoding='utf-8').read() == text:
                return
        except OSError:
            pass
        with open(path, 'w', encoding='utf-8') as fh:
            fh.write(text)
    h = '#pragma once\n#include "rt.h"\n'
    if GBV != 'rt_gb':
        h += f'extern uint64_t {GBV};\n'
    h += '\n'.join(sorted(set(decls))) + '\n'
    h += '\n'.join(f'void {cname(s)}(Cpu *c);' for s in sorted(allimports)) + '\n'
    put('funcs.h', h)
    for k, lst in files.items():
        fname = f'f_{k:04d}.cpp' if isinstance(k, int) else f'{k}.cpp'
        put(fname, '#include "funcs.h"\n\n' + '\n'.join(lst))
    sfx = GBV[5:]   # '' for the game, '_cxx' etc.
    t = '#include "funcs.h"\n' + f'extern "C" const RtFn rt_fn_table{sfx}[] = {{\n'
    ents = [(st, f'F_{TAG}{st:x}') for st in funcs] + stub_ent
    t += ''.join(f'  {{{st - BASE:#x}ull, {fn}}},\n' for st, fn in sorted(ents))
    t += f'}};\nextern "C" const unsigned rt_fn_count{sfx} = sizeof(rt_fn_table{sfx}) / sizeof(rt_fn_table{sfx}[0]);\n'
    if sfx:
        t += f'uint64_t {GBV};\n'
    put('table.cpp', t)
    with open(os.path.join(out, 'notes.txt'), 'w') as fh:
        fh.write('\n'.join(allnotes) + '\n')
    with open(os.path.join(out, 'imports.txt'), 'w') as fh:
        fh.write('\n'.join(sorted(allimports)) + '\n')
    rep = [f'{k}: {v}' for k, v in report.items()]
    rep += [f'eh {k}: {v}' for k, v in sorted(pad_census.items()) if v]
    lost = sorted(set(pads) - pads_placed)
    if lost and not only:
        rep.append(f'eh pads in no lifted function: {len(lost)} ' + ' '.join(f'{p:#x}' for p in lost[:20]))
    rep.append(f'imports used: {len(allimports)}')
    rep.append('unimplemented (sites):')
    rep += [f'  {v:7} {k}' for k, v in unimpl.most_common()]
    open(os.path.join(out, 'lift_report.txt'), 'w').write('\n'.join(rep) + '\n')
    print('\n'.join(rep[:60]))


if __name__ == '__main__':
    main()
