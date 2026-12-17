#!/usr/bin/env python3
"""Link stubs for the player's setup: the iOS SDK's .tbd files for the libraries the app links, cut down
to the symbols the app uses (names only, no code). Libraries, install names, versions and re-export links
stay as in the SDK, so ld64.lld binds every symbol to the same library as a link against the full SDK.

usage: make_stubs.py <sdk> <needed symbols file> <out dir> [--all <install name>]... <lib>...
  <lib> = an install name (/usr/lib/libz.1.dylib) or a framework name (UIKit)
  --all: keep every symbol of that library (compiler-rt and libm: lifted code from another DLL version
  may call helpers this game's lift does not)
Libraries the listed ones re-export are followed and written too when they hold a needed symbol."""
import os, re, sys

LISTS = ('symbols', 'weak-symbols', 'objc-classes', 'objc-eh-types', 'objc-ivars')
TARGETS = '[ arm64-ios, arm64e-ios ]'


def split_list(text):
    body = text.strip()
    assert body.startswith('[') and body.endswith(']'), body[:80]
    out = []
    for item in body[1:-1].split(','):
        item = item.strip()
        if len(item) >= 2 and item[0] == item[-1] == "'":
            item = item[1:-1].replace("''", "'")
        if item:
            out.append(item)
    return out


def parse_doc(text):
    """One '--- !tapi-tbd' document: scalars, and the item lists of its sections."""
    doc = {'sections': {}}
    lines = text.split('\n')
    i = 0
    section = None
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip() or line.startswith('---') or line.startswith('...'):
            continue
        m = re.match(r'^( *)(- )?([A-Za-z-]+):\s*(.*)$', line)
        if not m:
            continue
        indent, dash, key, val = len(m.group(1)), m.group(2), m.group(3), m.group(4)
        if val.startswith('['):   # a flow list, maybe over several lines
            while val.count('[') > val.count(']'):
                val += ' ' + lines[i].strip()
                i += 1
            val = split_list(val)
        elif len(val) >= 2 and val[0] == val[-1] == "'":
            val = val[1:-1]
        if indent == 0 and not dash:
            if val == '':
                section = key
                doc['sections'][key] = []
            else:
                doc[key] = val
                section = None
        elif section is not None:
            items = doc['sections'][section]
            if dash:
                items.append({})
            items[-1][key] = val
    return doc


def load_tbd(path):
    text = open(path, encoding='utf-8').read()
    parts = re.split(r'^--- !tapi-tbd[^\n]*\n', text, flags=re.M)
    return [parse_doc(p) for p in parts if p.strip()]


def base_symbol(name):
    # '$ld$previous$<path>$$<platform>$<start>$<end>$<symbol>$' and similar linker directives
    if name.startswith('$ld$'):
        f = name.rstrip('$').split('$')
        return f[-1]
    return name


def objc_names(kind, name):
    if kind == 'objc-classes':
        return ['_OBJC_CLASS_$_' + name, '_OBJC_METACLASS_$_' + name]
    if kind == 'objc-eh-types':
        return ['_OBJC_EHTYPE_$_' + name]
    if kind == 'objc-ivars':
        return ['_OBJC_IVAR_$_' + name]
    return [name]


def tbd_path(sdk, install_name):
    p = os.path.join(sdk, install_name.lstrip('/'))
    p = os.path.splitext(p)[0] if p.endswith('.dylib') else p
    return p + '.tbd'


def q(s):
    return "'" + s.replace("'", "''") + "'" if re.search(r"[^A-Za-z0-9_.]", s) else s


def fmt_list(key, items, pad):
    lines, cur = [], ''
    for it in items:
        piece = q(it)
        if cur and len(cur) + len(piece) > 100:
            lines.append(cur + ',')
            cur = ''
        cur = cur + (', ' if cur else '') + piece
    lines.append(cur)
    head = f'{pad}{(key + ":").ljust(16)} [ '
    return head + ('\n' + ' ' * len(head)).join(lines) + ' ]'


def main():
    sdk, need_file, out = sys.argv[1:4]
    libs, keep_all = [], set()
    rest = sys.argv[4:]
    while rest:
        x = rest.pop(0)
        if x == '--all':
            keep_all.add(rest.pop(0))
        else:
            libs.append(x)
    need = set(l.strip() for l in open(need_file) if l.strip())
    files = {}      # tbd path -> docs
    by_name = {}    # install name -> (path, doc)
    libs_full = [lib if lib.startswith('/') else f'/System/Library/Frameworks/{lib}.framework/{lib}' for lib in libs]
    todo = list(libs_full)
    seen = set()
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        if name not in by_name:   # not a document of a file already read: its own file
            path = tbd_path(sdk, name)
            if not os.path.exists(path):
                continue          # e.g. a private framework the SDK has no stub for
            files[path] = load_tbd(path)
            for d in files[path]:
                by_name.setdefault(d['install-name'], (path, d))
            if name not in by_name:
                continue
        for item in by_name[name][1]['sections'].get('reexported-libraries', []):
            todo.extend(r for r in item.get('libraries', []) if r not in seen)

    found = set()
    keep = {}       # install name -> {kind: [names]} for its exports / reexports
    for name, (path, d) in by_name.items():
        kinds = {}
        for sec in ('exports', 'reexports'):
            for item in d['sections'].get(sec, []):
                for kind in LISTS:
                    for n in item.get(kind, []):
                        syms = objc_names(kind, base_symbol(n))
                        hit = syms if name in keep_all else [s for s in syms if s in need]
                        if hit:
                            kinds.setdefault((sec, kind), []).append(n)
                            found.update(hit)
        if kinds:
            keep[name] = kinds

    # a document stays if it holds a needed symbol, or is the first one of a file that does
    files_out = {}
    listed = {tbd_path(sdk, n) for n in libs_full}
    for path, docs in files.items():
        names = [d['install-name'] for d in docs]
        # the libraries named on the link line always (the app loads them even when it binds nothing there)
        if path in listed or any(n in keep for n in names):
            files_out[path] = [d for k, d in enumerate(docs) if k == 0 or d['install-name'] in keep]
    kept_names = {d['install-name'] for docs in files_out.values() for d in docs}

    for path, docs in files_out.items():
        rel = os.path.relpath(path, sdk)
        dst = os.path.join(out, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        text = []
        for d in docs:
            name = d['install-name']
            t = ['--- !tapi-tbd', 'tbd-version:     4', f'targets:         {TARGETS}', f'install-name:    {q(name)}']
            for key in ('current-version', 'compatibility-version', 'swift-abi-version'):
                if key in d:
                    t.append(f'{(key + ":").ljust(16)} {d[key]}')
            pu = d['sections'].get('parent-umbrella')
            if pu:
                t.append('parent-umbrella:')
                t.append(f'  - targets:         {TARGETS}')
                t.append(f"    umbrella:        {pu[0]['umbrella']}")
            re_libs = sorted({r for item in d['sections'].get('reexported-libraries', [])
                              for r in item.get('libraries', []) if r in kept_names})
            if re_libs:
                t.append('reexported-libraries:')
                t.append(f'  - targets:         {TARGETS}')
                t.append(fmt_list('libraries', re_libs, '    '))
            for sec in ('exports', 'reexports'):
                kinds = keep.get(name, {})
                lists = [(kind, sorted(set(kinds[(sec, kind)]))) for kind in LISTS if (sec, kind) in kinds]
                if lists:
                    t.append(f'{sec}:')
                    t.append(f'  - targets:         {TARGETS}')
                    for kind, items in lists:
                        t.append(fmt_list(kind, items, '    '))
            text.append('\n'.join(t))
        open(dst, 'w', newline='\n').write('\n'.join(text) + '\n...\n')
        print(f'{rel}: {len(docs)} libraries')
    missing = sorted(need - found)
    found &= need
    print(f'symbols: {len(need)} needed, {len(found)} in the stubs, {len(missing)} not in the listed libraries')
    for s in missing:
        print('  not in the SDK libraries:', s)


if __name__ == '__main__':
    main()
