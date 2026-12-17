#!/usr/bin/env python3
"""Build the God of War iPad app from the player's own Steam copy.

Steps (each one skipped when its output is already there and up to date):
  1. check   GoW.exe is the supported Steam build; the DLLs are there
  2. lift    GoW.exe, the game's DLLs and Windows' MSVC runtime DLLs -> C++ (lifter/winlift.py)
  3. glue    imports.cpp / images.cpp, the runtime hooks (tools/gen_imports.py, tools/apply_hooks.py)
  4. compile the lifted C++ for arm64 iOS (clang)
  5. link    with the prebuilt runtime pack (ld64.lld, the pack's link stubs: no Apple SDK)
  6. app     GoW.app and GoW.ipa (game code inside, no game data: that is copied to the iPad apart)

usage: build.py --game <Steam GodOfWar folder> --pack <pack folder> --llvm <LLVM bin folder>
                [--work <dir>] [--out <dir>] [--jobs N] [--bundle-id ID] [--rcodesign <exe>]
                [--p12 <file> --p12-password <pw> --profile <.mobileprovision>]
"""
import argparse, concurrent.futures as cf, hashlib, json, os, plistlib, re, shutil, struct, subprocess, sys, time, zipfile

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GAME = json.load(open(os.path.join(R, 'game', 'game.json')))
IOS_MIN = '17.0'
TARGET = ['-target', f'arm64-apple-ios{IOS_MIN}', '-mcpu=apple-m1']


def log(msg):
    print(msg, flush=True)


def die(msg):
    print('\nERROR: ' + msg, flush=True)
    sys.exit(1)


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def tag_of(dll):
    return re.sub(r'[^A-Za-z0-9]', '_', os.path.splitext(os.path.basename(dll))[0]).lower()


def newer(out, *ins):
    if not os.path.exists(out):
        return False
    t = os.path.getmtime(out)
    return all(os.path.getmtime(i) <= t for i in ins)


def run(cmd, logfile=None, cwd=None):
    env = dict(os.environ, PYTHONUTF8='1')
    if logfile:
        with open(logfile, 'w', encoding='utf-8') as fh:
            p = subprocess.run(cmd, stdout=fh, stderr=subprocess.STDOUT, cwd=cwd, env=env)
    else:
        p = subprocess.run(cmd, cwd=cwd, env=env)
    return p.returncode


# ------------------------------------------------------------------------------------------- 1. check
def check(a):
    exe = os.path.join(a.game, GAME['exe'])
    if not os.path.isfile(exe):
        die(f'{exe} not found. Point the setup at the GodOfWar folder of your Steam library '
            f'(steamapps\\common\\{GAME["steam_folder"]}).')
    h = sha256(exe)
    if h not in GAME['exe_sha256']:
        die(f'{GAME["exe"]} is not the build this setup supports (SHA-256 {h}).\n'
            'Update the game in Steam (it must be the current Steam version) and verify its files, then try again.')
    log(f'  {GAME["exe"]}: supported Steam build')
    dlls = []
    for d in GAME['game_dlls']:
        p = os.path.join(a.game, d)
        if not os.path.isfile(p):
            die(f'{p} not found: verify the game files in Steam.')
        dlls.append(p)
    sysdir = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')
    for d in GAME['msvc_dlls']:
        p = os.path.join(a.msvc or sysdir, d)
        if not os.path.isfile(p):
            die(f'{p} not found: install the Microsoft Visual C++ 2015-2022 Redistributable (x64).')
        dlls.append(p)
    return exe, dlls


# -------------------------------------------------------------------------------------------- 2. lift
def lift_one(py, img, out, guest, tag):
    os.makedirs(out, exist_ok=True)
    stamp = os.path.join(out, 'lift.done')
    if newer(stamp, img, os.path.join(R, 'lifter', 'winlift.py')):
        return img, 0, True
    for f in os.listdir(out):
        if re.match(r'(f_\d+|big_[0-9a-f]+)\.cpp$', f):
            os.remove(os.path.join(out, f))
    cmd = [py, '-I', os.path.join(R, 'lifter', 'winlift.py'), img, out, '--guest-dlls', guest]
    if tag:
        cmd += ['--tag', tag]
    rc = run(cmd, os.path.join(out, 'lift.log'))
    if rc == 0:
        open(stamp, 'w').write(sha256(img) + '\n')
    return img, rc, False


def lift(a, exe, dlls):
    guest = ','.join(os.path.basename(d) for d in dlls)
    D = a.lift
    jobs = [(exe, D, '')] + [(d, os.path.join(D, 'img_' + tag_of(d)), tag_of(d)) for d in dlls]
    t0 = time.time()
    with cf.ProcessPoolExecutor(max_workers=min(len(jobs), max(1, a.jobs))) as ex:
        futs = [ex.submit(lift_one, sys.executable, img, out, guest, tag) for img, out, tag in jobs]
        for f in cf.as_completed(futs):
            img, rc, cached = f.result()
            name = os.path.basename(img)
            if rc:
                out = D if img == exe else os.path.join(D, 'img_' + tag_of(img))
                tail = open(os.path.join(out, 'lift.log'), encoding='utf-8', errors='replace').read()[-1500:]
                die(f'lifting {name} failed:\n{tail}')
            log(f'  {name}: {"already lifted" if cached else "lifted"}')
    log(f'  lift: {time.time() - t0:.0f} s')


# -------------------------------------------------------------------------------------------- 3. glue
def glue(a, dlls):
    D = a.lift
    rt = os.path.join(D, 'rt')
    os.makedirs(rt, exist_ok=True)
    imports = set()
    for d in [D] + [os.path.join(D, 'img_' + tag_of(x)) for x in dlls]:
        imports.update(l.strip() for l in open(os.path.join(d, 'imports.txt')) if l.strip())
    allp = os.path.join(rt, 'imports_all.txt')
    open(allp, 'w', newline='\n').write(''.join(s + '\n' for s in sorted(imports)))
    if run([sys.executable, '-I', os.path.join(R, 'tools', 'gen_imports.py'), allp,
            os.path.join(rt, 'imports.cpp'), os.path.join(a.pack, 'shims.txt')], os.path.join(rt, 'imports.log')):
        die('gen_imports failed: ' + open(os.path.join(rt, 'imports.log')).read()[-1500:])
    log('  ' + open(os.path.join(rt, 'imports.log')).readline().strip())
    L = ['// generated by build.py: the lifted images, DLLs first, the exe last (file = nullptr)',
         '#include "rt.h"',
         'struct MxImage { const char *file; uint64_t *gb; const RtFn *fns; const unsigned *count; };',
         'extern "C" uint64_t rt_gb; extern "C" const RtFn rt_fn_table[]; extern "C" const unsigned rt_fn_count;']
    for d in dlls:
        t = tag_of(d)
        L.append(f'extern uint64_t rt_gb_{t}; extern "C" const RtFn rt_fn_table_{t}[]; extern "C" const unsigned rt_fn_count_{t};')
    L.append('extern "C" const MxImage mx_images[] = {')
    for d in dlls:
        t = tag_of(d)
        L.append(f'  {{"{os.path.basename(d)}", &rt_gb_{t}, rt_fn_table_{t}, &rt_fn_count_{t}}},')
    L += ['  {nullptr, &rt_gb, rt_fn_table, &rt_fn_count},', '};',
          'extern "C" const unsigned mx_image_count = sizeof(mx_images) / sizeof(mx_images[0]);']
    text = '\n'.join(L) + '\n'
    p = os.path.join(rt, 'images.cpp')
    if not os.path.exists(p) or open(p).read() != text:
        open(p, 'w', newline='\n').write(text)
    # the lift folder's rt.h is the pack's (what the runtime was built with)
    src, dst = os.path.join(a.pack, 'include', 'rt.h'), os.path.join(D, 'rt.h')
    if not os.path.exists(dst) or open(src, 'rb').read() != open(dst, 'rb').read():
        shutil.copyfile(src, dst)   # only when changed: every lifted object depends on it
    if run([sys.executable, '-I', os.path.join(R, 'tools', 'apply_hooks.py'), D] + GAME['hooks'],
           os.path.join(rt, 'hooks.log')):
        die('apply_hooks failed: ' + open(os.path.join(rt, 'hooks.log')).read()[-1500:])
    log(f'  hooks: {len(GAME["hooks"])} runtime hooks in place')


# ----------------------------------------------------------------------------------------- 4. compile
def sources(d):
    fs = sorted(f for f in os.listdir(d) if re.match(r'(f_\d+|big_[0-9a-f]+)\.cpp$', f))
    fs += [f for f in ('table.cpp', 'stubs.cpp') if os.path.exists(os.path.join(d, f))]
    return [os.path.join(d, f) for f in fs]


def compile_one(cxx, args, src, obj, deps):
    if newer(obj, src, *deps):
        return src, 0, '', True
    os.makedirs(os.path.dirname(obj), exist_ok=True)
    p = subprocess.run([cxx] + args + ['-c', src, '-o', obj + '.tmp'], capture_output=True, text=True, errors='replace')
    if p.returncode == 0:
        os.replace(obj + '.tmp', obj)
    return src, p.returncode, (p.stdout + p.stderr)[-3000:], False


def compile_all(a, dlls):
    D = a.lift
    cxx = os.path.join(a.llvm, 'clang++' + ('.exe' if os.name == 'nt' else ''))
    sysinc = os.path.join(R, 'sysinc')
    inc = os.path.join(a.pack, 'include')
    rth = os.path.join(D, 'rt.h')
    base = TARGET + ['-std=c++17', '-g0', '-w', '-ffp-contract=off', '-fexceptions', '-nostdinc', '-isystem', sysinc]
    jobs = []
    images = [(D, os.path.join(a.work, 'obj', 'exe'))] + \
             [(os.path.join(D, 'img_' + tag_of(d)), os.path.join(a.work, 'obj', 'img_' + tag_of(d))) for d in dlls]
    for src_dir, obj_dir in images:
        hdrs = [rth] + [os.path.join(src_dir, 'funcs.h')]
        for s in sources(src_dir):
            opt = '-O1' if os.path.basename(s).startswith('big_') else '-O2'
            args = base + [opt, '-DMXW_GUEST_ATOMICS=1', '-I' + inc, '-I' + src_dir, '-I' + D]
            jobs.append((args, s, os.path.join(obj_dir, os.path.basename(s) + '.o'), hdrs))
    for f in ('imports.cpp', 'images.cpp'):   # runtime side: the runtime's flags
        args = base + ['-O2', '-DMXW_MX11', '-DMXW_IOS', '-DMXW_METAL', '-I' + inc, '-I' + D]
        jobs.append((args, os.path.join(D, 'rt', f), os.path.join(a.work, 'obj', 'rt', f + '.o'), [rth]))
    # biggest first, so the long ones do not start last
    jobs.sort(key=lambda j: -os.path.getsize(j[1]))
    total, done, t0 = len(jobs), 0, time.time()
    log(f'  compiling {total} files with {a.jobs} jobs (the first build takes a while: '
        'a few minutes to half an hour, depending on the PC)')
    failed = []
    with cf.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        futs = [ex.submit(compile_one, cxx, args, s, o, deps) for args, s, o, deps in jobs]
        for f in cf.as_completed(futs):
            src, rc, out, cached = f.result()
            done += 1
            if rc:
                failed.append((src, out))
                log(f'  FAILED {os.path.relpath(src, D)}\n{out}')
            elif done % 10 == 0 or done == total:
                log(f'  {done}/{total} compiled ({time.time() - t0:.0f} s)')
    if failed:
        die(f'{len(failed)} files did not compile (see above).')
    return [o for _, _, o, _ in sorted(jobs, key=lambda j: j[2])]


# -------------------------------------------------------------------------------------------- 5. link
FRAMEWORKS = ['UIKit', 'Foundation', 'CoreFoundation', 'QuartzCore', 'Metal', 'AudioToolbox', 'AVFoundation',
              'GameController', 'CoreHaptics', 'CoreGraphics', 'CoreVideo', 'CoreMedia']


def link(a, objs, app_bin):
    lld = os.path.join(a.llvm, 'ld64.lld' + ('.exe' if os.name == 'nt' else ''))
    lib = os.path.join(a.pack, 'lib', 'libmxwrt.a')
    if newer(app_bin, lib, *objs):
        log('  already linked')
        return
    # the lifted code first, as build_ios.sh links it: exe, DLL images, then imports / images
    def key(o):
        rel = os.path.relpath(o, os.path.join(a.work, 'obj')).replace('\\', '/')
        return (0 if rel.startswith('exe/') else 1 if rel.startswith('img_') else 2, rel)
    objs = sorted(objs, key=key)
    rsp = os.path.join(a.work, 'link.rsp')
    with open(rsp, 'w', newline='\n') as fh:
        for o in objs:
            fh.write('"' + o.replace('\\', '/') + '"\n')
    cmd = [lld, '-dynamic', '-arch', 'arm64', '-platform_version', 'ios', IOS_MIN, IOS_MIN,
           '-syslibroot', os.path.join(a.pack, 'sdk'), '-no_fixup_chains', '-o', app_bin, '@' + rsp,
           '-force_load', lib, '-lc++', '-lz']
    for f in FRAMEWORKS:
        cmd += ['-framework', f]
    cmd += ['-lc++', '-lSystem']
    os.makedirs(os.path.dirname(app_bin), exist_ok=True)
    if run(cmd, os.path.join(a.work, 'link.log')):
        die('link failed:\n' + open(os.path.join(a.work, 'link.log'), errors='replace').read()[-3000:])
    log(f'  linked {os.path.basename(app_bin)} ({os.path.getsize(app_bin) >> 20} MB)')


# --------------------------------------------------------------------------------------------- 6. app
def exe_icon_png(exe):
    """The largest icon of the exe's first icon group, when it is stored as PNG (the 256 px one)."""
    data = open(exe, 'rb').read()
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    nsec = struct.unpack_from('<H', data, pe + 6)[0]
    opt = pe + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    dd = opt + (112 if magic == 0x20b else 96)
    rva = struct.unpack_from('<I', data, dd + 2 * 8)[0]
    secs = []
    s = opt + struct.unpack_from('<H', data, pe + 20)[0]
    for i in range(nsec):
        vsz, va, rsz, raw = struct.unpack_from('<IIII', data, s + i * 40 + 8)
        secs.append((va, max(vsz, rsz), raw))

    def off(r):
        for va, sz, raw in secs:
            if va <= r < va + sz:
                return r - va + raw
        raise ValueError('rva')

    root = off(rva)

    def entries(d):
        n = sum(struct.unpack_from('<HH', data, d + 12))
        for i in range(n):
            name, o = struct.unpack_from('<II', data, d + 16 + 8 * i)
            yield name, o

    def leaf(o):   # follow first entries down to the data
        while o & 0x80000000:
            o = next(entries(root + (o & 0x7fffffff)))[1]
        r, size = struct.unpack_from('<II', data, root + o)
        return data[off(r):off(r) + size]

    types = dict(entries(root))
    if 14 not in types or 3 not in types:
        return None
    group = leaf(types[14])
    count = struct.unpack_from('<H', group, 4)[0]
    best = max((struct.unpack_from('<BBBBHHIH', group, 6 + 14 * i) for i in range(count)),
               key=lambda e: (e[0] or 256))
    want = best[7]
    for name, o in entries(root + (types[3] & 0x7fffffff)):
        if name == want:
            img = leaf(o)
            return img if img[:8] == b'\x89PNG\r\n\x1a\n' else None
    return None


ICONS = [('AppIcon60x60@2x.png', 120), ('AppIcon76x76.png', 76), ('AppIcon76x76@2x.png', 152),
         ('AppIcon83.5x83.5@2x.png', 167)]


def make_icons(exe, app):
    """The exe's icon on a charcoal square, in the sizes the iPad asks for (Windows: System.Drawing)."""
    try:
        png = exe_icon_png(exe)
    except Exception:
        png = None
    if not png or os.name != 'nt':
        log('  icon: none (the app shows a blank icon)')
        return
    src = os.path.join(app, '_icon.png')
    open(src, 'wb').write(png)
    sizes = ';'.join(f'{n}={s}' for n, s in ICONS)
    ps = (
        'Add-Type -AssemblyName System.Drawing;'
        f'$src=[System.Drawing.Image]::FromFile("{src}");'
        f'foreach($p in "{sizes}".Split(";")){{$n,$s=$p.Split("=");$s=[int]$s;'
        '$b=New-Object System.Drawing.Bitmap $s,$s;$g=[System.Drawing.Graphics]::FromImage($b);'
        '$g.InterpolationMode="HighQualityBicubic";$g.Clear([System.Drawing.Color]::FromArgb(255,38,38,40));'
        '$m=[int]($s*0.1);$g.DrawImage($src,$m,$m,$s-2*$m,$s-2*$m);$g.Dispose();'
        f'$b.Save((Join-Path "{app}" $n),[System.Drawing.Imaging.ImageFormat]::Png);$b.Dispose()}};$src.Dispose()')
    rc = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', ps], capture_output=True).returncode
    os.remove(src)
    log('  icon: from GoW.exe' if rc == 0 else '  icon: none (resizing failed)')


def stage(a, exe, dlls, app_bin):
    app = os.path.join(a.out, GAME['app_exe'] + '.app')
    for f in GAME['msvc_dlls']:   # the guest DLL files the loader maps (their code is lifted)
        src = next(d for d in dlls if os.path.basename(d).lower() == f.lower())
        os.makedirs(os.path.join(app, 'guest'), exist_ok=True)
        shutil.copyfile(src, os.path.join(app, 'guest', f))
    shutil.copyfile(os.path.join(R, 'game', 'env.txt'), os.path.join(app, 'env.txt'))
    sb = os.path.join(app, 'Settings.bundle')
    shutil.rmtree(sb, ignore_errors=True)
    shutil.copytree(os.path.join(a.pack, 'app', 'Settings.bundle'), sb)
    if not all(os.path.exists(os.path.join(app, n)) for n, _ in ICONS):
        make_icons(exe, app)
    ver = time.strftime('%y%j.%H.%M%S')
    t = open(os.path.join(a.pack, 'app', 'Info.plist.in'), encoding='utf-8').read()
    for k, v in {'NAME': GAME['app_name'], 'EXE': GAME['app_exe'], 'ID': a.bundle_id, 'VERSION': ver,
                 'MIN': IOS_MIN, 'SDKVER': IOS_MIN, 'GAMEMODE': ''}.items():
        t = t.replace(f'@{k}@', v)
    open(os.path.join(app, 'Info.plist'), 'w', encoding='utf-8', newline='\n').write(t)
    open(os.path.join(app, 'PkgInfo'), 'w').write('APPL????')
    return app


def sign(a, app):
    ent = os.path.join(a.work, 'entitlements.plist')
    if not a.rcodesign:
        log('  not signed with entitlements (no rcodesign): your signing tool must add them')
        return
    ents = dict(GAME['entitlements'])
    cmd = [a.rcodesign, 'sign']
    if a.p12:
        prof = open(a.profile, 'rb').read()
        start, end = prof.find(b'<?xml'), prof.find(b'</plist>') + 8
        p = plistlib.loads(prof[start:end])
        ents = dict(p['Entitlements'])   # the profile's own, as Apple issued them
        shutil.copyfile(a.profile, os.path.join(app, 'embedded.mobileprovision'))
        cmd += ['--p12-file', a.p12, '--p12-password', a.p12_password or '']
        log(f'  signing with your certificate, profile "{p.get("Name")}" (expires {p.get("ExpirationDate")})')
    else:
        log('  ad-hoc signature with the entitlements the game needs (your signing tool re-signs it)')
    plistlib.dump(ents, open(ent, 'wb'), fmt=plistlib.FMT_XML)
    cmd += ['-e', '@main:' + ent, app]   # explicit scope: rcodesign reads 'D:\\...' as scope 'D' otherwise
    if run(cmd, os.path.join(a.work, 'sign.log')):
        msg = open(os.path.join(a.work, 'sign.log'), errors='replace').read()[-2000:]
        if 'incorrect password' in msg and a.p12:
            msg += ('\nIf the password is right, the .p12 uses AES encryption, which rcodesign cannot read. '
                    'Export it again with legacy (3DES) encryption, for example with OpenSSL 3:\n'
                    '  openssl pkcs12 -in my.p12 -nodes -out tmp.pem\n'
                    '  openssl pkcs12 -export -legacy -in tmp.pem -out my-legacy.p12   (then delete tmp.pem)')
        die('signing failed:\n' + msg)


def make_ipa(a, app):
    ipa = os.path.join(a.out, GAME['app_exe'] + '.ipa')
    tmp = ipa + '.tmp'
    exe_name = GAME['app_exe']
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for d, dirs, files in os.walk(app):
            dirs.sort()
            for f in sorted(files):
                p = os.path.join(d, f)
                rel = 'Payload/' + os.path.basename(app) + '/' + os.path.relpath(p, app).replace('\\', '/')
                zi = zipfile.ZipInfo(rel, time.localtime(os.path.getmtime(p))[:6])
                zi.create_system = 3   # Unix permissions: the app binary must stay executable
                mode = 0o755 if rel.endswith('/' + exe_name) and os.path.dirname(p) == app else 0o644
                zi.external_attr = (0o100000 | mode) << 16
                zi.compress_type = zipfile.ZIP_DEFLATED
                with open(p, 'rb') as fh:
                    z.writestr(zi, fh.read())
    os.replace(tmp, ipa)
    log(f'  {ipa} ({os.path.getsize(ipa) >> 20} MB)')
    return ipa


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--game', required=True)
    ap.add_argument('--pack', required=True)
    ap.add_argument('--llvm', required=True)
    ap.add_argument('--work', default=os.path.join(R, 'work'))
    ap.add_argument('--out', default=os.path.join(R, 'out'))
    ap.add_argument('--msvc', help='folder with the MSVC runtime DLLs (default: System32)')
    ap.add_argument('--jobs', type=int, default=0)
    ap.add_argument('--bundle-id', default=GAME['bundle_id'])
    ap.add_argument('--rcodesign')
    ap.add_argument('--p12')
    ap.add_argument('--p12-password')
    ap.add_argument('--profile')
    ap.add_argument('--stop-after', choices=['lift', 'glue', 'compile', 'link'], help='for testing')
    a = ap.parse_args()
    a.game, a.pack, a.llvm, a.work, a.out = map(os.path.abspath, (a.game, a.pack, a.llvm, a.work, a.out))
    for k in ('rcodesign', 'p12', 'profile', 'msvc'):
        if getattr(a, k):
            setattr(a, k, os.path.abspath(getattr(a, k)))
    a.lift = os.path.join(a.work, 'lift')
    if not a.jobs:
        a.jobs = max(1, os.cpu_count() or 4)
    if a.p12 and not a.profile:
        die('--p12 needs --profile (the .mobileprovision made for that certificate)')
    pj = json.load(open(os.path.join(a.pack, 'pack.json')))
    for f, h in pj['lifter'].items():
        if sha256(os.path.join(R, f)) != h:
            die(f'the runtime pack does not match this setup ({f} differs): download the pack of this release.')
    if GAME.get('pack_mxwin') and not pj['mxwin'].startswith(GAME['pack_mxwin']):
        die(f'the runtime pack is {pj["mxwin"][:8]}, this setup needs {GAME["pack_mxwin"]}: download the pack of this release.')
    t0 = time.time()
    log('[1/6] Checking the game')
    exe, dlls = check(a)
    log('[2/6] Lifting the game code (Windows x64 -> C++)')
    lift(a, exe, dlls)
    if a.stop_after == 'lift': return
    log('[3/6] Connecting it to the runtime')
    glue(a, dlls)
    if a.stop_after == 'glue': return
    log('[4/6] Compiling for the iPad')
    objs = compile_all(a, dlls)
    if a.stop_after == 'compile': return
    log('[5/6] Linking')
    app = os.path.join(a.out, GAME['app_exe'] + '.app')
    app_bin = os.path.join(app, GAME['app_exe'])
    link(a, objs, app_bin)
    if a.stop_after == 'link': return
    log('[6/6] Making the app')
    stage(a, exe, dlls, app_bin)
    sign(a, app)
    make_ipa(a, app)
    log(f'Done in {(time.time() - t0) / 60:.0f} min.')


if __name__ == '__main__':
    main()
