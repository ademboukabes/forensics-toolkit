#!/usr/bin/env python3
"""Unified entry point: detects the artefact type and runs the right module.

    python forensic.py challenge.pcapng
    python forensic.py dump.raw -p shellmates -j 6
    python forensic.py image.png --module stego
    python forensic.py file1 file2 dir/          # batch, directories are walked
    python forensic.py evidence.zip -P s3cret     # archives are opened, content analysed
    python forensic.py case/                      # secrets found in one file open the others

Secrets (passwords, keys, TLS key logs...) seen anywhere in the run are
collected; once every file is analysed, what stayed locked (archives,
steghide, TLS captures, encrypted files) is tried again with them.
"""

import argparse
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "automation-scripts"))

from archive import archive_scan  # noqa: E402
from common import cryptotry  # noqa: E402
from common.secrets import STORE  # noqa: E402
from common.utils import add_common_args, bad, context_from_args, good, info, run_recap, warn  # noqa: E402
from coredump import coredump_scan  # noqa: E402
from disk import disk_scan  # noqa: E402
from memory import memory_scan  # noqa: E402
from network import pcap_scan  # noqa: E402
from steganography import stego_scan  # noqa: E402
from windows import windows_scan  # noqa: E402

MEMORY_EXT = {".raw", ".mem", ".vmem", ".dmp", ".lime", ".mddramimage", ".bin", ".core", ".vmss", ".vmsn"}
DISK_EXT = {".dd", ".img", ".e01", ".ex01", ".vhd", ".vhdx", ".vmdk", ".iso", ".001", ".aff"}
MAX_DEPTH = 4         # archive inside archive inside ...
MAX_CHILDREN = 40     # carved/extracted files sent to a module, per target
MAX_STEGO_CHILDREN = 10  # a disk image can hold hundreds of icons
CHILD_PRIORITY = {"archive": 0, "network": 1, "coredump": 2, "memory": 2, "disk": 3, "stego": 4}
# windows artefacts are never capped: they are analysed together, see run_windows()
_seen_hashes = set()  # never analyse the same content twice in one run
MAX_BLOBS = 64        # encrypted-looking files kept for the final decryption pass
MAX_BLOB_SIZE = 32 * 1024 * 1024
RETRY_ROUNDS = 3


class Pending:
    """Something that stayed locked, or an encrypted-looking file, waiting for secrets."""

    def __init__(self, what, path, depth, seq):
        self.what, self.path, self.depth, self.seq = what, path, depth, seq
        self.done = False


_pending = []
_blob_ids = set()
STEGO_KINDS = {"png", "jpg", "gif", "bmp", "wav", "au", "flac", "ogg", "mp3"}


def detect(path):
    """Return one of: network, memory, disk, stego, generic."""
    size = os.path.getsize(path)
    ext = os.path.splitext(path)[1].lower()
    with open(path, "rb") as fh:
        head = fh.read(4096)

    if coredump_scan.is_elf_core(head) or head[:4] == b"MDMP":
        return "coredump"
    if windows_scan.kind(head):
        return "windows"
    if head[:4] in pcap_scan.PCAP_MAGICS or head[:4] == pcap_scan.PCAPNG_SHB \
            or head[8:12] in pcap_scan.PCAPNG_BOM:  # pcapng with a damaged block type
        return "network"
    if stego_scan.kind(path) in STEGO_KINDS:
        return "stego"
    # Memory: crash dumps, LiME, hibernation files, ELF core dumps, VMware snapshots
    if head[:8] in (b"PAGEDUMP", b"PAGEDU64") or head[:4] in (b"EMiL", b"hibr", b"HIBR", b"wake", b"WAKE") \
            or head[:4] in (b"\xd2\xbe\xd2\xbe", b"\xd0\xbe\xd2\xbe"):
        return "memory"
    if head[:3] == b"EVF" or head[:8] == b"conectix" or head[:4] == b"KDMV" or head[:8] == b"vhdxfile":
        return "disk"
    if archive_scan.kind(head):
        return "archive"
    if len(head) >= 512 and head[510:512] == b"\x55\xaa":
        return "disk"
    if head[3:11] in (b"NTFS    ", b"EXFAT   ") or head[3:8] == b"MSDOS" or head[82:87] == b"FAT32":
        return "disk"
    if ext in DISK_EXT:
        return "disk"
    if ext in MEMORY_EXT and size >= 64 * 1024 * 1024:
        return "memory"
    if ext in {".pcap", ".pcapng", ".cap"}:
        return "network"
    if size >= 512 * 1024 * 1024 and ext in {"", ".raw", ".bin"}:
        return "memory"
    return "generic"


def content_id(path):
    """Cheap identity: size + SHA-1 of the first and last MiB."""
    h = hashlib.sha1()
    size = os.path.getsize(path)
    h.update(str(size).encode())
    with open(path, "rb") as fh:
        h.update(fh.read(1 << 20))
        if size > 2 << 20:
            fh.seek(-(1 << 20), os.SEEK_END)
            h.update(fh.read())
    return h.hexdigest()


def pick_children(paths):
    """Carved/extracted files worth a specialised module, most promising first.
    Windows artefacts (event logs, hives, prefetch, LNK) are not listed: see
    windows_children(), they are analysed together."""
    typed = []
    for c in dict.fromkeys(paths):
        if os.path.isfile(c) and not os.path.islink(c):
            m = detect(c)
            if m in CHILD_PRIORITY:
                typed.append((CHILD_PRIORITY[m], m, c))
    typed.sort(key=lambda t: t[0])
    out, stego = [], 0
    for _, m, c in typed:
        if m == "stego":
            stego += 1
            if stego > MAX_STEGO_CHILDREN:
                continue
        out.append(c)
    return out


def windows_children(paths):
    return [c for c in dict.fromkeys(paths)
            if os.path.isfile(c) and not os.path.islink(c) and detect(c) == "windows"]


def run_one(path, args, depth=0):
    """Analyse one file, then the files extracted from it (depth-limited)."""
    try:
        cid = content_id(path)
    except OSError as e:
        bad(f"cannot read {path}: {e}")
        return
    if depth and cid in _seen_hashes:
        return  # carved copy of something already analysed

    # a forced module applies to the given files, not to what is extracted from them
    module = detect(path) if args.module == "auto" or depth else args.module
    if module == "windows":
        run_windows([path], args, depth)
        return
    _seen_hashes.add(cid)
    info(f"{path} -> module '{module}'")
    ctx = context_from_args(args, path, module)
    children = []
    if module == "archive":
        children = archive_scan.scan(ctx)  # every extracted file
    else:
        if module == "network":
            pcap_scan.scan(ctx, args.streams)
        elif module == "coredump":
            coredump_scan.scan(ctx)
        elif module == "memory":
            memory_scan.scan(ctx, args.vol)
        elif module == "stego":
            stego_scan.scan(ctx)
        else:  # disk + generic share the same triage (disk part only triggers on images)
            disk_scan.scan(ctx)
        # carved files: only those a specialised module can do more with
        children = pick_children(ctx.children)
        note_blobs(([path] if module == "generic" else []) + ctx.children, depth)
    for what in dict.fromkeys(ctx.locked):
        _pending.append(Pending(what, path, depth, STORE.seq))
    if module != "archive":
        win = windows_children(ctx.children)
        if win and depth < MAX_DEPTH:
            print()
            run_windows(win, args, depth + 1)
    run_children(children, args, depth)


def run_windows(paths, args, depth):
    """All the Windows artefacts of one source (a folder, a disk image...) in one report."""
    fresh = []
    for p in paths:
        try:
            cid = content_id(p)
        except OSError:
            continue
        if cid not in _seen_hashes:
            _seen_hashes.add(cid)
            fresh.append(p)
    if not fresh:
        return
    target = fresh[0] if len(fresh) == 1 else os.path.commonpath([os.path.abspath(p) for p in fresh])
    info(f"{target} -> module 'windows' ({len(fresh)} artefact(s))")
    ctx = context_from_args(args, target, "windows")
    windows_scan.scan(ctx, fresh)


def run_children(children, args, depth):
    if not children:
        return
    win = [c for c in children if detect(c) == "windows"]
    if win and depth < MAX_DEPTH:
        print()
        run_windows(win, args, depth + 1)
        children = [c for c in children if c not in set(win)]
    if not children:
        return
    if depth >= MAX_DEPTH:
        warn(f"nesting deeper than {MAX_DEPTH}: {len(children)} extracted file(s) not analysed")
        return
    if len(children) > MAX_CHILDREN:
        warn(f"{len(children)} extracted files: only the first {MAX_CHILDREN} are analysed")
        children = children[:MAX_CHILDREN]
    for c in children:
        print()
        run_one(c, args, depth + 1)


def note_blobs(paths, depth):
    """Keep files that look encrypted (high entropy, no known format) for the
    final pass, where every key and password of the run is tried on them."""
    for p in dict.fromkeys(paths):
        if len(_blob_ids) >= MAX_BLOBS:
            return
        try:
            if os.path.islink(p) or not 16 <= os.path.getsize(p) <= MAX_BLOB_SIZE:
                continue
            if detect(p) != "generic":
                continue
            with open(p, "rb") as fh:
                data = cryptotry.unwrap(fh.read(cryptotry.SAMPLE))
        except OSError:
            continue
        if cryptotry.looks_encrypted(data):
            cid = content_id(p)
            if cid not in _blob_ids:
                _blob_ids.add(cid)
                _pending.append(Pending("blob", p, depth, 0))


def retry_one(item, ctx, args):
    """One second chance; returns the files it produced (None when still locked)."""
    new_pw = STORE.passwords(since=item.seq)
    if item.what == "archive" and new_pw:
        rctx = context_from_args(args, item.path, "archive-retry")
        files = archive_scan.retry(rctx, new_pw)
        return files or None
    if item.what == "steghide" and new_pw:
        rctx = context_from_args(args, item.path, "stego-retry")
        ok = stego_scan.steghide_try(rctx, item.path, new_pw)
        rctx.write_summary()
        return pick_children(rctx.children) if ok else None
    if item.what == "tls" and (STORE.items("keylog", item.seq) or STORE.items("privkey", item.seq)):
        rctx = context_from_args(args, item.path, "network-retry")
        if pcap_scan.tls_retry(rctx):
            return pick_children(rctx.children)
        return None
    if item.what == "blob":
        with open(item.path, "rb") as fh:
            data = cryptotry.unwrap(fh.read(MAX_BLOB_SIZE))
        keystreams = [(s.source, s.value) for s in STORE.items("keystream")]
        hits = cryptotry.try_decrypt(data, STORE.key_candidates(), STORE.passwords(), STORE.values("iv"),
                                     keystreams, flag_re_bytes=ctx.flag_re_bytes, budget=60)
        if not hits:
            return None
        out = []
        ddir = ctx.subdir("decrypted")
        for label, pt, why in hits:
            name = f"{os.path.basename(item.path)}.{len(out)}.dec"
            p = os.path.join(ddir, name)
            with open(p, "wb") as fh:
                fh.write(pt)
            ctx.note(f"Decrypted {os.path.basename(item.path)} ({why}): {label} -> decrypted/{name}")
            ctx.hunt_bytes(pt, f"decrypted/{name}")
            ctx.artifact(p, label)
            out.append(p)
        return pick_children(out)
    return None


def final_pass(args):
    """Reuse every secret of the run on what stayed locked, until nothing new opens."""
    if not STORE.seq and not _pending:
        return
    print()
    ctx = context_from_args(args, "run", "secrets")
    counts = STORE.summary()
    if counts:
        info("Secrets collected: " + ", ".join(f"{n} {k}" for k, n in sorted(counts.items())))
    for _round in range(RETRY_ROUNDS):
        progress = False
        for item in list(_pending):
            if item.done or STORE.seq <= item.seq:
                continue
            seq = STORE.seq
            try:
                produced = retry_one(item, ctx, args)
            except (OSError, ValueError) as e:
                warn(f"retry of {item.path} failed: {e}")
                produced = None
            item.seq = seq
            if produced is None:
                continue
            item.done = True
            progress = True
            good(f"Opened with a secret found in the run: {item.path} ({item.what})")
            run_children(produced, args, item.depth)
        if not progress:
            break
    locked = [i for i in _pending if not i.done and i.what != "blob"]
    if locked:
        ctx.note("Still locked: " + ", ".join(f"{os.path.basename(i.path)} ({i.what})" for i in locked[:20]))
    written = STORE.write(ctx.outdir)
    if counts:
        ctx.note(f"Secrets of the run -> {os.path.relpath(written[0], ctx.outdir)}")
    ctx.write_summary(announce=False)


def expand(targets, exclude):
    exclude = os.path.abspath(exclude)
    for t in targets:
        if os.path.isdir(t):
            for root, dirs, files in os.walk(t):
                dirs[:] = [d for d in dirs if os.path.abspath(os.path.join(root, d)) != exclude
                           and not d.startswith(".")]
                for f in sorted(files):
                    yield os.path.join(root, f)
        elif os.path.isfile(t):
            yield t
        else:
            bad(f"not found: {t}")


def main():
    ap = argparse.ArgumentParser(description="CTF forensics triage toolkit")
    ap.add_argument("targets", nargs="+", help="files or directories to analyse")
    ap.add_argument("-m", "--module", default="auto",
                    choices=["auto", "archive", "coredump", "disk", "memory", "network", "stego", "windows",
                             "generic"])
    ap.add_argument("--vol", help="volatility command, e.g. 'python3 /opt/volatility3/vol.py'")
    ap.add_argument("--streams", type=int, default=200, help="max TCP streams to follow (default 200)")
    ap.add_argument("--detect", action="store_true", help="only print the detected module")
    add_common_args(ap)
    args = ap.parse_args()

    for target in args.targets:
        paths = list(expand([target], args.out))
        if not paths and os.path.isdir(target):
            warn(f"no file to analyse in {target}: put the challenge files there first")
            continue
        if args.detect:
            for path in paths:
                print(f"{detect(path):8} {path}")
            continue
        try:
            win = [p for p in paths if detect(p) == "windows"] if args.module in ("auto", "windows") else []
            for path in paths:
                if path not in win:
                    run_one(path, args)
                    print()
            if win:
                run_windows(win, args, 0)
                print()
        except KeyboardInterrupt:
            bad("interrupted")
            sys.exit(130)
    if not args.detect:
        try:
            final_pass(args)
        except KeyboardInterrupt:
            bad("interrupted")
            sys.exit(130)
        run_recap(args.out)


if __name__ == "__main__":
    main()
