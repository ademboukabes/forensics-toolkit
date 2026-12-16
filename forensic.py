#!/usr/bin/env python3
"""Unified entry point: detects the artefact type and runs the right module.

    python forensic.py challenge.pcapng
    python forensic.py dump.raw -p shellmates -j 6
    python forensic.py image.png --module stego
    python forensic.py file1 file2 dir/          # batch, directories are walked
    python forensic.py evidence.zip -P s3cret     # archives are opened, content analysed
"""

import argparse
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "automation-scripts"))

from archive import archive_scan  # noqa: E402
from common.utils import add_common_args, bad, context_from_args, info, warn  # noqa: E402
from disk import disk_scan  # noqa: E402
from memory import memory_scan  # noqa: E402
from network import pcap_scan  # noqa: E402
from steganography import stego_scan  # noqa: E402

MEMORY_EXT = {".raw", ".mem", ".vmem", ".dmp", ".lime", ".mddramimage", ".bin", ".core", ".vmss", ".vmsn"}
DISK_EXT = {".dd", ".img", ".e01", ".ex01", ".vhd", ".vhdx", ".vmdk", ".iso", ".001", ".aff"}
MAX_DEPTH = 4         # archive inside archive inside ...
MAX_CHILDREN = 40     # carved/extracted files sent to a module, per target
MAX_STEGO_CHILDREN = 10  # a disk image can hold hundreds of icons
CHILD_PRIORITY = {"archive": 0, "network": 1, "memory": 2, "disk": 3, "stego": 4}
_seen_hashes = set()  # never analyse the same content twice in one run
STEGO_KINDS = {"png", "jpg", "gif", "bmp", "wav", "au", "flac", "ogg", "mp3"}


def detect(path):
    """Return one of: network, memory, disk, stego, generic."""
    size = os.path.getsize(path)
    ext = os.path.splitext(path)[1].lower()
    with open(path, "rb") as fh:
        head = fh.read(4096)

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
    """Carved/extracted files worth a specialised module, most promising first."""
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


def run_one(path, args, depth=0):
    """Analyse one file, then the files extracted from it (depth-limited)."""
    try:
        cid = content_id(path)
    except OSError as e:
        bad(f"cannot read {path}: {e}")
        return
    if depth and cid in _seen_hashes:
        return  # carved copy of something already analysed
    _seen_hashes.add(cid)

    # a forced module applies to the given files, not to what is extracted from them
    module = detect(path) if args.module == "auto" or depth else args.module
    info(f"{path} -> module '{module}'")
    ctx = context_from_args(args, path, module)
    children = []
    if module == "archive":
        children = archive_scan.scan(ctx)  # every extracted file
    else:
        if module == "network":
            pcap_scan.scan(ctx, args.streams)
        elif module == "memory":
            memory_scan.scan(ctx, args.vol)
        elif module == "stego":
            stego_scan.scan(ctx)
        else:  # disk + generic share the same triage (disk part only triggers on images)
            disk_scan.scan(ctx)
        # carved files: only those a specialised module can do more with
        children = pick_children(ctx.children)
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
                    choices=["auto", "archive", "disk", "memory", "network", "stego", "generic"])
    ap.add_argument("--vol", help="volatility command, e.g. 'python3 /opt/volatility3/vol.py'")
    ap.add_argument("--streams", type=int, default=200, help="max TCP streams to follow (default 200)")
    ap.add_argument("--detect", action="store_true", help="only print the detected module")
    add_common_args(ap)
    args = ap.parse_args()

    for path in expand(args.targets, args.out):
        if args.detect:
            print(f"{detect(path):8} {path}")
            continue
        try:
            run_one(path, args)
        except KeyboardInterrupt:
            bad("interrupted")
            sys.exit(130)
        print()


if __name__ == "__main__":
    main()
