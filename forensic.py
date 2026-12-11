#!/usr/bin/env python3
"""Unified entry point: detects the artefact type and runs the right module.

    python forensic.py challenge.pcapng
    python forensic.py dump.raw -p shellmates -j 6
    python forensic.py image.png --module stego
    python forensic.py file1 file2 dir/          # batch, directories are walked
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "automation-scripts"))

from common.utils import add_common_args, bad, context_from_args, info  # noqa: E402
from disk import disk_scan  # noqa: E402
from memory import memory_scan  # noqa: E402
from network import pcap_scan  # noqa: E402
from steganography import stego_scan  # noqa: E402

MEMORY_EXT = {".raw", ".mem", ".vmem", ".dmp", ".lime", ".mddramimage", ".bin", ".core", ".vmss", ".vmsn"}
DISK_EXT = {".dd", ".img", ".e01", ".ex01", ".vhd", ".vhdx", ".vmdk", ".iso", ".001", ".aff"}
STEGO_KINDS = {"png", "jpg", "gif", "bmp", "wav", "au", "flac", "ogg", "mp3"}


def detect(path):
    """Return one of: network, memory, disk, stego, generic."""
    size = os.path.getsize(path)
    ext = os.path.splitext(path)[1].lower()
    with open(path, "rb") as fh:
        head = fh.read(4096)

    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1",
                    b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"):
        return "network"
    if stego_scan.kind(path) in STEGO_KINDS:
        return "stego"
    # Memory: crash dumps, LiME, hibernation files, ELF core dumps, VMware snapshots
    if head[:8] in (b"PAGEDUMP", b"PAGEDU64") or head[:4] in (b"EMiL", b"hibr", b"HIBR", b"wake", b"WAKE") \
            or head[:4] in (b"\xd2\xbe\xd2\xbe", b"\xd0\xbe\xd2\xbe"):
        return "memory"
    if head[:3] == b"EVF" or head[:8] == b"conectix" or head[:4] == b"KDMV" or head[:8] == b"vhdxfile":
        return "disk"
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


def run_one(path, args):
    module = args.module if args.module != "auto" else detect(path)
    info(f"{path} -> module '{module}'")
    if module == "network":
        pcap_scan.scan(context_from_args(args, path, "network"), args.streams)
    elif module == "memory":
        memory_scan.scan(context_from_args(args, path, "memory"), args.vol)
    elif module == "stego":
        stego_scan.scan(context_from_args(args, path, "stego"))
    else:  # disk + generic share the same triage (disk part only triggers on images)
        disk_scan.scan(context_from_args(args, path, "disk" if module == "disk" else "generic"))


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
                    choices=["auto", "disk", "memory", "network", "stego", "generic"])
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
