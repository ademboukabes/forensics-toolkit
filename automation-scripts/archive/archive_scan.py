#!/usr/bin/env python3
"""Archive triage: zip, 7z, rar, tar, gzip, bzip2, xz, zstd, cab.

- Lists entries (names, sizes, methods, encryption, comments) and hunts flags in them.
- Extracts with 7z (unar as fallback): no password first, then the passwords
  given with --password, then a few classic CTF/malware-sample passwords.
- Encrypted and not opened: writes the john hash (zip2john / 7z2john / rar2john)
  and, for ZipCrypto archives, a bkcrack known-plaintext hint.
- Mixed archives (some entries encrypted): keeps the clear entries.
- Returns the extracted files, which forensic.py sends to the matching module.
"""

import argparse
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.secrets import STORE  # noqa: E402
from common.utils import add_common_args, context_from_args, warn, which  # noqa: E402

COMMON_PASSWORDS = ["infected", "password", "malware", "virus", "secret", "admin",
                    "123456", "12345678", "letmein", "qwerty", "ctf", "flag"]
MAX_FILES = 500
MAX_HARVESTED = 100   # passwords seen elsewhere in the run, tried on each archive
MAX_TOTAL_SIZE = 8 * 1024 ** 3   # refuse to extract more than this (zip bombs)

# (kind, offset, magic)
MAGICS = [
    ("zip", 0, b"PK\x03\x04"), ("zip", 0, b"PK\x05\x06"), ("zip", 0, b"PK\x07\x08"),
    ("7z", 0, b"7z\xbc\xaf\x27\x1c"),
    ("rar", 0, b"Rar!\x1a\x07"),
    ("gzip", 0, b"\x1f\x8b"),
    ("bzip2", 0, b"BZh"),
    ("xz", 0, b"\xfd7zXZ\x00"),
    ("zstd", 0, b"\x28\xb5\x2f\xfd"),
    ("cab", 0, b"MSCF"),
    ("tar", 257, b"ustar"),
]

JOHN_TOOLS = {"zip": "zip2john", "7z": "7z2john.pl", "rar": "rar2john"}


def kind(head):
    """Archive type from the first 512 bytes, or None."""
    for k, off, magic in MAGICS:
        if head[off:off + len(magic)] == magic:
            return k
    return None


def parse_listing(text):
    """Parse `7z l -slt` output into a list of entry dicts (Path, Size, Method, Encrypted...)."""
    entries, cur, started = [], {}, False
    for line in text.splitlines():
        if line.startswith("----------"):
            started = True
            continue
        if not started:
            continue
        if not line.strip():
            if cur.get("Path"):
                entries.append(cur)
            cur = {}
            continue
        if " = " in line:
            k, v = line.split(" = ", 1)
            cur[k.strip()] = v
    if cur.get("Path"):
        entries.append(cur)
    return entries


def _safe_files(dest):
    """Regular files below dest (no symlinks, nothing escaping dest)."""
    root = os.path.realpath(dest)
    out = []
    for r, _dirs, files in os.walk(dest):
        for name in files:
            p = os.path.join(r, name)
            if os.path.islink(p) or not os.path.realpath(p).startswith(root + os.sep):
                continue
            out.append(p)
    return sorted(out)


def _extract(ctx, password, dest, label):
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest)
    rc, _ = ctx.run(label, ["7z", "x", "-y", f"-p{password}", f"-o{dest}", ctx.target],
                    None, hunt=False)
    return rc


def candidate_passwords(ctx):
    """Empty, given, seen elsewhere in the run (scripts, histories, memory...),
    classic, the file name."""
    stem = os.path.basename(ctx.target).split(".")[0]
    seen, out = set(), []
    harvested = STORE.passwords()[:MAX_HARVESTED]
    for p in [""] + list(ctx.passwords) + harvested + COMMON_PASSWORDS + [stem, stem.lower()]:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def scan(ctx):
    """Triage the archive; returns the list of extracted files."""
    with open(ctx.target, "rb") as fh:
        k = kind(fh.read(512)) or "unknown"
    ctx.note(f"Archive type: {k}")
    if not which("7z"):
        warn("7z not installed (apt install p7zip-full / brew install p7zip): listing and extraction skipped")
        ctx.tools["7z"] = "missing (7z)"
        ctx.hunt_path(ctx.target, "raw archive")
        ctx.write_summary()
        return []

    # dummy password: 7z must never wait for one on stdin
    rc, listing = ctx.run("7z list", ["7z", "l", "-slt", "-p-", ctx.target], "listing.txt")
    entries = parse_listing(listing)
    files = [e for e in entries if e.get("Folder") != "+"]
    encrypted = [e for e in files if e.get("Encrypted") == "+"]
    total = sum(int(e.get("Size") or 0) for e in files)
    if rc != 0 and not files:
        # 7z with encrypted headers (-mhe) cannot even be listed without the password
        ctx.note("Archive not listable: encrypted headers (7z -mhe) or damaged file (listing.txt)")
        encrypted = [{"Path": "(encrypted headers)"}]
    for e in files:
        ctx.hunt(e.get("Path", ""), "archive entry name")
    if files:
        ctx.note(f"{len(files)} entries, {total} bytes uncompressed, {len(encrypted)} encrypted (listing.txt)")
    for line in listing.splitlines():
        if line.startswith("Comment = ") and line[10:].strip():
            ctx.note(f"Archive comment: {line[10:].strip()[:200]}")

    if not ctx.extract:
        ctx.hunt_path(ctx.target, "raw archive")
        ctx.write_summary()
        return []
    if total > MAX_TOTAL_SIZE:
        ctx.note(f"Not extracted: {total} bytes uncompressed (zip bomb?). Extract by hand in /scratch")
        ctx.write_summary()
        return []

    dest = os.path.join(ctx.outdir, "extracted")
    opened = try_passwords(ctx, candidate_passwords(ctx) if encrypted else [""], dest)

    if opened is None and encrypted:
        # keep the clear entries of a mixed archive, drop the broken encrypted ones
        _extract(ctx, "", dest, "extract clear entries")
        enc_paths = {os.path.normpath(e.get("Path", "")) for e in encrypted}
        for p in _safe_files(dest):
            if os.path.normpath(os.path.relpath(p, dest)) in enc_paths:
                os.remove(p)
        names = ", ".join(e.get("Path", "?") for e in encrypted[:10])
        ctx.note(f"Encrypted entries not opened: {names}. Give the password with --password "
                 "(passwords found later in this run are tried automatically)")
        ctx.locked.append("archive")
        crack_hints(ctx, k, encrypted)
    elif opened:
        ctx.note(f"Archive password found: '{opened}'")
    return finish(ctx, dest)


def try_passwords(ctx, passwords, dest):
    """Extract with the first password that works; returns it, or None."""
    for pw in passwords:
        label = "extract" if pw == "" else "extract (password tried)"
        if _extract(ctx, pw, dest, label) == 0:
            return pw
    return None


def retry(ctx, passwords):
    """Second chance for a locked archive, with passwords found after its
    first analysis. Returns the extracted files ([] if still locked)."""
    dest = os.path.join(ctx.outdir, "extracted")
    opened = try_passwords(ctx, [p for p in passwords if p], dest)
    if opened is None:
        shutil.rmtree(dest, ignore_errors=True)
        return []
    ctx.note(f"Archive opened with a password found elsewhere in the run: '{opened}'")
    return finish(ctx, dest)


def finish(ctx, dest):
    extracted = _safe_files(dest)
    for p in extracted:
        ctx.hunt(os.path.basename(p), "extracted file name")
    if extracted:
        ctx.artifact(dest, f"(archive content, {len(extracted)} files)")
    if len(extracted) > MAX_FILES:
        ctx.note(f"{len(extracted)} files extracted: only the first {MAX_FILES} are analysed")
        extracted = extracted[:MAX_FILES]
    ctx.write_summary()
    return extracted


def crack_hints(ctx, k, encrypted):
    tool = JOHN_TOOLS.get(k)
    if tool:
        rc, out = ctx.run(tool, [tool, ctx.target], "john_hash.txt", hunt=False)
        hashes = [line for line in (out or "").splitlines() if ":" in line and "$" in line]
        if hashes:
            with open(ctx.path("archive.hash"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(hashes) + "\n")
            ctx.note("Hash for cracking -> archive.hash "
                     "(john --wordlist=/usr/share/wordlists/rockyou.txt archive.hash, "
                     "or hashcat on the host)")
        elif rc is not None:
            ctx.note(f"{tool} could not extract a hash (see john_hash.txt)")
    zipcrypto = [e for e in encrypted if "ZipCrypto" in e.get("Method", "")]
    if zipcrypto:
        ex = zipcrypto[0].get("Path", "?")
        ctx.note("ZipCrypto (legacy zip encryption): breakable with 12+ known plaintext bytes, "
                 f"e.g. a PNG/PDF/XML header, with bkcrack: bkcrack -C {os.path.basename(ctx.target)} "
                 f"-c '{ex}' -p known_plain.bin  ('Store' entries are the easiest)")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Archive triage (7z)")
    ap.add_argument("target")
    add_common_args(ap)
    args = ap.parse_args(argv)
    if not os.path.isfile(args.target):
        ap.error(f"not a file: {args.target}")
    files = scan(context_from_args(args, args.target, "archive"))
    for f in files:
        print(f)


if __name__ == "__main__":
    main()
