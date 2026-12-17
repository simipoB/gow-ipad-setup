#!/usr/bin/env python3
"""Copy the GodOfWar folder of the Steam install into the God of War app on an iPad, over USB.

Resumable: a file already on the iPad with the same size is skipped, so after a dropped cable, a locked
iPad or a closed window, run it again and it carries on. Several files go at once, and each connection
reconnects by itself when the link drops. It only reads the PC's folder.

usage: copy_to_ipad.py --game <GodOfWar folder> [--dry-run] [--workers N] [--bundle-id ID]
Needs: the app installed on the iPad (out/GoW.ipa), the iPad on USB and trusting this PC, and Apple's
USB driver on Windows (the "Apple Devices" app from the Microsoft Store, or iTunes).
Based on mxwin's tools/ios_push.py.
"""
import argparse, asyncio, json, os, posixpath, sys, time

from pymobiledevice3.lockdown import create_using_usbmux
from pymobiledevice3.services.afc import AfcFileNotFoundError
from pymobiledevice3.services.house_arrest import HouseArrestService
from pymobiledevice3.services.installation_proxy import InstallationProxyService

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GAME = json.load(open(os.path.join(R, 'game', 'game.json')))
CHUNK = 4 * 1024 * 1024
st = dict(files=0, skipped=0, sent=0, sent_files=0, errors=0)


def log(msg):
    print(time.strftime('%H:%M:%S'), msg, flush=True)


def gib(n):
    return f'{n / 2**30:.1f} GB'


async def lockdown():
    try:
        return await create_using_usbmux()
    except Exception as e:
        sys.exit(f'No iPad found over USB ({type(e).__name__}: {e}).\n'
                 'Connect it with a cable, unlock it, tap "Trust" if it asks, and on Windows install the '
                 '"Apple Devices" app (Microsoft Store) or iTunes for its USB driver.')


async def find_app(ld, want):
    """The installed app: the bundle id given, else any app whose executable is GoW (sideloading tools
    often change the bundle id)."""
    apps = await InstallationProxyService(lockdown=ld).get_apps(application_type='User')
    if want:
        if want in apps:
            return want
        sys.exit(f'The app {want} is not installed on the iPad.')
    hits = [bid for bid, a in apps.items() if a.get('CFBundleExecutable') == GAME['app_exe']]
    if not hits:
        sys.exit('God of War is not installed on the iPad yet: install out\\GoW.ipa first, then run this again.')
    if len(hits) > 1:
        log(f'several God of War apps installed ({", ".join(hits)}); using {hits[0]} (--bundle-id picks another)')
    return hits[0]


async def connect(bundle):
    while True:
        try:
            ld = await create_using_usbmux()
            return await HouseArrestService.create(lockdown=ld, bundle_id=bundle, documents_only=True)
        except Exception as e:
            log(f'connection failed ({type(e).__name__}: {e}); is the iPad unlocked? retrying in 5 s')
            await asyncio.sleep(5)


async def push_file(svc, lpath, rpath, size, done):
    """done[0] counts this file's bytes sent so far (taken back if the copy breaks off)."""
    if size <= CHUNK:
        with open(lpath, 'rb') as f:
            await svc.set_file_contents(rpath, f.read())
        done[0] += size
        st['sent'] += size
        return
    h = await svc.fopen(rpath, 'w')
    try:
        with open(lpath, 'rb') as f:
            while True:
                b = f.read(CHUNK)
                if not b:
                    break
                await svc.fwrite(h, b)
                done[0] += len(b)
                st['sent'] += len(b)
    finally:
        await svc.fclose(h)


async def remote_size(svc, rpath):
    try:
        return (await svc.stat(rpath))['st_size']
    except AfcFileNotFoundError:
        return -1


async def worker(bundle, queue):
    svc = await connect(bundle)
    while True:
        item = await queue.get()
        if item is None:
            queue.task_done()
            break
        lpath, rpath, size = item
        while True:
            try:
                if await remote_size(svc, rpath) == size:
                    st['skipped'] += 1
                else:
                    done = [0]
                    try:
                        await push_file(svc, lpath, rpath, size, done)
                    except BaseException:
                        st['sent'] -= done[0]   # sent again from the start
                        raise
                    st['sent_files'] += 1
                st['files'] += 1
                break
            except Exception as e:
                st['errors'] += 1
                log(f'{type(e).__name__}: {e} on {rpath}; reconnecting')
                try:
                    await svc.close()
                except Exception:
                    pass
                await asyncio.sleep(5)
                svc = await connect(bundle)
        queue.task_done()
    try:
        await svc.close()
    except Exception:
        pass


async def reporter(todo_bytes, total_files):
    t0, last = time.time(), 0
    while True:
        await asyncio.sleep(15)
        el = time.time() - t0
        rate = st['sent'] / el if el else 0
        left = max(0, todo_bytes - st['sent'])
        eta = f', about {left / rate / 60:.0f} min left' if rate > 0 and left else ''
        pct = 100 * st['sent'] / todo_bytes if todo_bytes else 100
        log(f'{pct:5.1f}%  {gib(st["sent"])} of {gib(todo_bytes)} sent, {st["files"]}/{total_files} files, '
            f'{rate / 2**20:.0f} MB/s{eta}')


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--game', required=True)
    ap.add_argument('--bundle-id')
    ap.add_argument('--workers', type=int, default=4)
    ap.add_argument('--dry-run', action='store_true', help='only report what would be copied')
    a = ap.parse_args()
    if not os.path.isfile(os.path.join(a.game, GAME['exe'])):
        sys.exit(f'{a.game} does not hold {GAME["exe"]}')
    ld = await lockdown()
    log(f'iPad: {ld.all_values.get("DeviceName")} (iPadOS {ld.product_version})')
    bundle = await find_app(ld, a.bundle_id)
    log(f'app: {bundle}')
    remote_root = 'Documents/' + os.path.basename(os.path.normpath(a.game))
    if os.path.basename(os.path.normpath(a.game)) != GAME['steam_folder']:
        remote_root = 'Documents/' + GAME['steam_folder']   # the app looks for this name

    items, dirs = [], [remote_root]
    for dp, dn, fn in os.walk(a.game):
        dn.sort()
        rel = os.path.relpath(dp, a.game).replace('\\', '/')
        rdir = remote_root if rel == '.' else posixpath.join(remote_root, rel)
        if rel != '.':
            dirs.append(rdir)
        for n in sorted(fn):
            lp = os.path.join(dp, n)
            items.append((lp, posixpath.join(rdir, n), os.path.getsize(lp)))
    total = sum(s for _, _, s in items)
    log(f'PC: {len(items)} files, {gib(total)} in {a.game}')

    # what is missing or different on the iPad (one connection, quick: sizes only)
    svc = await connect(bundle)
    todo = []
    for lp, rp, sz in items:
        if await remote_size(svc, rp) != sz:
            todo.append((lp, rp, sz))
    todo_bytes = sum(s for _, _, s in todo)
    info = await svc.get_device_info()
    free = int(info.get('FSFreeBytes', 0))
    log(f'iPad: {len(items) - len(todo)} files already there, {len(todo)} to copy ({gib(todo_bytes)}); '
        f'{gib(free)} free')
    if a.dry_run:
        for lp, rp, sz in todo[:20]:
            log(f'  would copy {rp} ({sz} bytes)')
        if len(todo) > 20:
            log(f'  ... and {len(todo) - 20} more')
        await svc.close()
        return
    if not todo:
        log('Nothing to copy: the game is complete on the iPad.')
        await svc.close()
        return
    if free and todo_bytes + 2**30 > free:
        await svc.close()
        sys.exit(f'Not enough space on the iPad: {gib(todo_bytes)} to copy, {gib(free)} free. Free up space first.')
    for d in dirs:
        await svc.makedirs(d)
    await svc.close()

    log(f'copying with {a.workers} connections; keep the iPad unlocked and plugged in')
    queue = asyncio.Queue()
    for it in sorted(todo, key=lambda t: -t[2]):
        queue.put_nowait(it)
    for _ in range(a.workers):
        queue.put_nowait(None)
    rep = asyncio.create_task(reporter(todo_bytes, len(todo)))
    t0 = time.time()
    await asyncio.gather(*(worker(bundle, queue) for _ in range(a.workers)))
    rep.cancel()
    log(f'Done: {st["sent_files"]} files ({gib(st["sent"])}) copied in {(time.time() - t0) / 60:.0f} min, '
        f'{st["errors"]} reconnects. Start God of War on the iPad.')


if __name__ == '__main__':
    asyncio.run(main())
