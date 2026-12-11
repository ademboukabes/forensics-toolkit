#!/usr/bin/env python3
"""Disk / generic file triage.

- Any file: type, hashes, EXIF, full ASCII + UTF-16LE strings, binwalk, carving,
  flag hunting (plain / rot13 / reversed / base64 / hex / base32).
- Disk images (raw/dd, E01 if Sleuth Kit has libewf): partition table, file
  system info, full and deleted file listings, interesting paths, file recovery.
"""

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.utils import (add_common_args, binwalk_extract_cmd, context_from_args, extract_strings,  # noqa: E402
                          hashes, hunt_dir, warn)

STRINGS_MAX = 4 * 1024 ** 3          # do not dump strings of images bigger than this
RECOVER_ALL_MAX = 4 * 1024 ** 3      # tsk_recover -e (allocated too) below this size

INTERESTING = re.compile(
    r"(flag|secret|passw|creds?|\.bash_history|\.zsh_history|ConsoleHost_history|"
    r"\.kdbx|\.ssh/|id_rsa|NTUSER\.DAT|/SAM$|/SYSTEM$|/SECURITY$|\.evtx$|Prefetch/|"
    r"\$Recycle\.Bin|\.Trash|/Desktop/|/Downloads/|\.(zip|7z|rar|gpg|pgp|enc|pcapn?g?|vmem|raw)$|"
    r"thumbcache|Login Data|places\.sqlite|History$|\.lnk$)",
    re.IGNORECASE)


def generic_triage(ctx):
    t = ctx.target
    size = os.path.getsize(t)
    ctx.note(f"Size: {size} bytes")
    h = hashes(t)
    ctx.note(f"MD5 {h['md5']} | SHA1 {h['sha1']} | SHA256 {h['sha256']}")

    ctx.run("file", ["file", "-b", t], "file.txt")
    ctx.run("exiftool", ["exiftool", "-a", "-u", "-g1", t], "exiftool.txt")

    if size <= STRINGS_MAX:
        n_a, n_u = extract_strings(t, ctx.path("strings_ascii.txt"), ctx.path("strings_utf16.txt"))
        ctx.note(f"strings: {n_a} ASCII, {n_u} UTF-16LE (strings_ascii.txt / strings_utf16.txt)")
        for name in ("strings_ascii.txt", "strings_utf16.txt"):
            with open(ctx.path(name), encoding="latin-1") as fh:
                ctx.hunt(fh.read(), name)
    else:
        warn("File too large for a full strings dump, raw flag hunt only")
    ctx.hunt_path(t, "raw file")

    ctx.run("binwalk", ["binwalk", t], "binwalk.txt")
    if ctx.extract:
        bw_dir = ctx.subdir("binwalk_extracted")
        ctx.run("binwalk -e", binwalk_extract_cmd(bw_dir, t), "binwalk_extract.txt", hunt=False)
        hunt_dir(ctx, bw_dir, "binwalk")
        fm_dir = os.path.join(ctx.outdir, "foremost")
        ctx.run("foremost", ["foremost", "-Q", "-i", t, "-o", fm_dir], "foremost.txt", hunt=False)
        if os.path.isdir(fm_dir):
            hunt_dir(ctx, fm_dir, "foremost")


def partition_offsets(ctx):
    """Return the list of sector offsets of file systems found in the image."""
    rc, out = ctx.run("mmls", ["mmls", ctx.target], "mmls.txt", hunt=False)
    offsets = []
    if rc == 0:
        for line in out.splitlines():
            # 002:  000:000   0000002048   0001026047   0001024000   Linux (0x83)
            m = re.match(r"\s*\d+:\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)", line)
            if not m:
                continue
            start, length, desc = int(m.group(1)), int(m.group(3)), m.group(4)
            if re.search(r"unallocated|table|meta|extended|safety|primary|header", desc, re.I):
                continue
            if length > 0:
                offsets.append(start)
    if not offsets:
        rc, _ = ctx.run("fsstat @0", ["fsstat", ctx.target], "fsstat_0.txt", hunt=False)
        if rc == 0:
            offsets = [0]
    return offsets


def analyse_filesystem(ctx, off):
    t = ctx.target
    o = ["-o", str(off)]
    rc, _ = ctx.run(f"fsstat @{off}", ["fsstat", *o, t], f"fs_{off}/fsstat.txt", hunt=False)
    if rc != 0:
        warn(f"No file system recognised at sector {off}")
        return
    ctx.note(f"File system found at sector offset {off}")
    _, listing = ctx.run(f"fls @{off}", ["fls", "-r", "-p", "-l", *o, t], f"fs_{off}/fls_all.txt")
    _, deleted = ctx.run(f"fls deleted @{off}", ["fls", "-r", "-p", "-d", *o, t], f"fs_{off}/fls_deleted.txt")

    hits = [ln for ln in listing.splitlines() if INTERESTING.search(ln)]
    if hits:
        with open(ctx.path(f"fs_{off}", "interesting_paths.txt"), "w") as fh:
            fh.write("\n".join(hits) + "\n")
        ctx.note(f"@{off}: {len(hits)} interesting path(s), see fs_{off}/interesting_paths.txt")
    n_del = len([ln for ln in deleted.splitlines() if ln.strip()])
    if n_del:
        ctx.note(f"@{off}: {n_del} deleted entr(y/ies), see fs_{off}/fls_deleted.txt")

    if ctx.extract:
        rec = ctx.subdir(f"fs_{off}/recovered")
        args = ["tsk_recover", *o]
        if os.path.getsize(t) <= RECOVER_ALL_MAX:
            args.append("-e")  # allocated + unallocated
        ctx.run(f"tsk_recover @{off}", [*args, t, rec], f"fs_{off}/tsk_recover.txt", hunt=False)
        hunt_dir(ctx, rec, f"recovered @{off}")


def scan(ctx):
    generic_triage(ctx)
    offsets = partition_offsets(ctx)
    if offsets:
        ctx.note(f"Disk image detected, file system offsets: {offsets}")
        for off in offsets:
            analyse_filesystem(ctx, off)
    return ctx.write_summary()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Disk / generic file triage")
    ap.add_argument("target")
    add_common_args(ap)
    args = ap.parse_args(argv)
    if not os.path.isfile(args.target):
        ap.error(f"not a file: {args.target}")
    scan(context_from_args(args, args.target, "disk"))


if __name__ == "__main__":
    main()
