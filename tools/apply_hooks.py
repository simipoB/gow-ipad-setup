#!/usr/bin/env python3
# Route lifted functions to host code: for each <hex address>=<name>, the lifted F_<address> is renamed
# F_<address>_lifted and a new F_<address> asks the runtime's rt_hook_<name>(Cpu *) first (true: it
# handled the call, playing the function's ret itself; false: the lifted body runs). Direct calls,
# indirect calls and the function table all reach F_<address>, so every caller is covered. Edits the
# lift folder in place and is idempotent (an already hooked function is left alone).
#   usage: apply_hooks.py <lift dir> <address>=<name> ...     e.g. 1403e9f50=ngx_verify
import glob, os, re, sys
d = sys.argv[1]
for spec in sys.argv[2:]:
    addr, name = spec.split('=')
    addr = addr.lower().removeprefix('0x')
    fn = f'F_{addr}'
    head = re.compile(r'^void ' + fn + r'\(Cpu \*c\) \{', re.M)
    done = False
    for p in sorted(glob.glob(os.path.join(d, 'f_*.cpp')) + glob.glob(os.path.join(d, 'big_*.cpp'))):
        s = open(p, encoding='utf-8', errors='surrogateescape').read()
        if f'void {fn}_lifted(Cpu *c)' in s: done = True; print(f'{fn}: already hooked ({os.path.basename(p)})'); break
        if not head.search(s): continue
        s = head.sub(f'void {fn}_lifted(Cpu *c) {{', s, count=1)
        s += (f'\n// apply_hooks.py: {fn} asks the runtime first\nbool rt_hook_{name}(Cpu *c);\n'
              f'void {fn}(Cpu *c) {{ if (!rt_hook_{name}(c)) {fn}_lifted(c); }}\n')
        open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
        done = True; print(f'{fn}: hooked to rt_hook_{name} ({os.path.basename(p)})'); break
    if not done: sys.exit(f'{fn}: not found in {d}')
