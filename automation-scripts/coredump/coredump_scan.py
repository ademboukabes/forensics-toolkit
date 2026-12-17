#!/usr/bin/env python3
"""Process memory triage: ELF core dumps, Windows minidumps, raw process dumps.

- ELF core: process name and arguments, crash signal, mapped files, memory
  segments (only the segments are searched, not the ELF headers).
- Windows minidump: pypykatz on LSASS dumps (passwords, NT hashes).
- Strings (ASCII + UTF-16), environment variables, flag hunt.
- Compressed streams (zlib / gzip / bzip2 / xz) decompressed and hunted.
- AES key schedules and RC4 states (see common/keyfind.py), then the
  high-entropy regions of the dump are decrypted with what was found:
  AES ECB/CBC on every region, RC4 from the state rewound to its start.
- Every key goes to the shared secret store: it is also tried on the
  other files of the run (an encrypted file given with the dump...).
"""

import argparse
import mmap
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import cryptotry, keyfind  # noqa: E402
from common.secrets import STORE  # noqa: E402
from common.utils import (add_common_args, context_from_args, extract_strings,  # noqa: E402
                          safe_name, warn, which)

TIME_BUDGET = 180          # seconds for key search + decryption
MAX_REGIONS = 400
MAX_HITS = 30
REWIND_STEPS = 1 << 20     # RC4: undo at most this many keystream bytes
PT_LOAD, PT_NOTE = 1, 4
NT_PRSTATUS, NT_PRPSINFO, NT_FILE, NT_SIGINFO = 1, 3, 0x46494C45, 0x53494749
SIGNALS = {4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE", 9: "SIGKILL",
           11: "SIGSEGV", 13: "SIGPIPE", 15: "SIGTERM", 19: "SIGSTOP"}


def is_elf_core(head):
    if head[:4] != b"\x7fELF" or len(head) < 20:
        return False
    order = "<" if head[5] == 1 else ">"
    return struct.unpack(order + "H", head[16:18])[0] == 4


def parse_elf_core(data):
    """{'segments': [(file_off, vaddr, size, flags)], 'notes': [(type, name, desc)], 'bits': 32|64}."""
    cls, order = data[4], ("<" if data[5] == 1 else ">")
    if cls == 2:
        phoff, = struct.unpack(order + "Q", data[32:40])
        phentsize, phnum = struct.unpack(order + "HH", data[54:58])
    else:
        phoff, = struct.unpack(order + "I", data[28:32])
        phentsize, phnum = struct.unpack(order + "HH", data[42:46])
    segments, notes = [], []
    for k in range(min(phnum, 65535)):
        p = phoff + k * phentsize
        if p + phentsize > len(data):
            break
        if cls == 2:
            ptype, flags, off, vaddr, _pa, filesz, _memsz, _al = struct.unpack(order + "IIQQQQQQ", data[p:p + 56])
        else:
            ptype, off, vaddr, _pa, filesz, _memsz, flags, _al = struct.unpack(order + "IIIIIIII", data[p:p + 32])
        if ptype == PT_LOAD and filesz:
            segments.append((off, vaddr, filesz, flags))
        elif ptype == PT_NOTE:
            notes += _parse_notes(data[off:off + filesz], order)
    return {"segments": segments, "notes": notes, "bits": 64 if cls == 2 else 32, "order": order}


def _parse_notes(blob, order):
    out, p = [], 0
    while p + 12 <= len(blob):
        namesz, descsz, ntype = struct.unpack(order + "III", blob[p:p + 12])
        p += 12
        name = blob[p:p + namesz].rstrip(b"\x00").decode("latin-1")
        p += (namesz + 3) & ~3
        desc = blob[p:p + descsz]
        p += (descsz + 3) & ~3
        out.append((ntype, name, desc))
    return out


def describe_core(core):
    """Human summary lines of an ELF core's notes."""
    lines = []
    bits, order = core["bits"], core["order"]
    for ntype, name, desc in core["notes"]:
        if name != "CORE":
            continue
        if ntype == NT_PRPSINFO:
            fo = 40 if bits == 64 else 28
            fname = desc[fo:fo + 16].split(b"\x00")[0].decode("latin-1", "replace")
            args = desc[fo + 16:fo + 96].split(b"\x00")[0].decode("latin-1", "replace")
            pid = struct.unpack(order + "i", desc[fo - 16:fo - 12])[0] if len(desc) >= fo else "?"
            lines.append(f"Process: {fname} (pid {pid})")
            lines.append(f"Command line: {args}")
        elif ntype == NT_SIGINFO and len(desc) >= 4:
            sig = struct.unpack(order + "i", desc[:4])[0]
            lines.append(f"Signal: {sig} {SIGNALS.get(sig, '')}")
        elif ntype == NT_FILE:
            w = 8 if bits == 64 else 4
            fmt = order + ("Q" if w == 8 else "I")
            count = struct.unpack(fmt, desc[:w])[0]
            if count > 100000:
                continue
            names = desc[2 * w + 3 * w * count:].split(b"\x00")
            lines.append("Mapped files:")
            for k in range(count):
                start, end, _ = struct.unpack(order + ("QQQ" if w == 8 else "III"),
                                              desc[2 * w + 3 * w * k:2 * w + 3 * w * (k + 1)])
                nm = names[k].decode("latin-1", "replace") if k < len(names) else "?"
                lines.append(f"  0x{start:x}-0x{end:x} {nm}")
    return lines


def vaddr_of(core, file_off):
    for off, vaddr, size, _f in core["segments"] if core else []:
        if off <= file_off < off + size:
            return vaddr + file_off - off
    return None


def where(core, file_off):
    v = vaddr_of(core, file_off)
    return f"file 0x{file_off:x}" + (f" (vaddr 0x{v:x})" if v is not None else "")


# ---------------------------------------------------------------------------
# Decryption of the dump's own high-entropy regions
# ---------------------------------------------------------------------------


def _text_runs(data, min_len=24):
    import re
    return [m for m in re.finditer(rb"[\x20-\x7e\t\r\n]{%d,}" % min_len, data)]


PLAIN_STARTS = [b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e", b"\x1f\x8b\x08", b"PK\x03\x04",
                b"%PDF-", b"\x89PNG", b"\xff\xd8\xff", b"\x7fELF", b"BZh", b"\xfd7zXZ"]


def _keep(ctx, pt):
    """Plaintext worth reporting: a known format (compressed streams expanded)
    or the readable runs of a text."""
    why = cryptotry.judge(pt[:4096], ctx.flag_re_bytes)
    if why and why not in ("text", "utf-16 text"):
        return cryptotry.finish(cryptotry.unpad(pt))[1]
    runs = _text_runs(pt, 24)
    if runs and (why or ctx.flag_re_bytes.search(pt)):
        return b"\n".join(m.group(0) for m in runs)
    return None


def aes_regions(ctx, data, ranges, regions, keys, deadline, core=None):
    """Decrypt the dump with each AES key found.

    1. Every segment, ECB and CBC-chained (CBC only loses the block right
       after an unknown IV): flags and compressed streams inside are kept.
    2. Ciphertext candidates (starts of random-looking regions): the IV is
       searched in memory. With a known first plaintext block (zlib, gzip,
       zip, PDF... header, or the flag prefix) IV = D(C0) xor P0, and that
       value is looked up in the dump (programs keep their IV around).
    """
    if not cryptotry.HAVE_CRYPTO:
        warn("pycryptodome missing: found AES keys are not tried on the dump")
        return []
    from Crypto.Cipher import AES
    hits, seen = [], set()
    starts = [n for n in ctx.xor_needles if n.islower()] + PLAIN_STARTS

    def add(label, pt, off):
        k = pt[:256]
        if k not in seen:
            seen.add(k)
            hits.append((label, pt, off))

    for key_off, key, _layout in keys:
        ecb_cipher = AES.new(key, AES.MODE_ECB)
        name = f"aes-{len(key) * 8} key@0x{key_off:x}"
        # 1. whole segments
        for off, sz in ranges:
            if time.time() > deadline or len(hits) >= MAX_HITS:
                return hits
            seg = bytes(data[off:off + sz - sz % 16])
            if len(seg) < 32:
                continue
            ecb = ecb_cipher.decrypt(seg)
            cbc = bytes(16) + cryptotry.xor_bytes(ecb[16:], seg[:-16])
            for mode, pt in (("ecb", ecb), ("cbc", cbc)):
                for m in ctx.flag_re_bytes.finditer(pt):
                    s0 = max(0, m.start() - 256)
                    run = _text_runs(pt[s0:m.end() + 256], 8)
                    add(f"{name} {mode} at {where(core, off + m.start())}",
                        b"\n".join(r.group(0) for r in run) or m.group(0), off + m.start())
                for s_off, kind, out in keyfind.find_streams(pt, min_out=8, limit=20):
                    if s_off % 16 == 0 and (cryptotry.printable_ratio(out[:256]) > 0.85
                                            or cryptotry.judge(out, ctx.flag_re_bytes)):
                        add(f"{name} {mode} {kind} at {where(core, off + s_off)}", out, off + s_off)
        # 2. ciphertext starts, IV searched in memory
        cands = sorted({c for r_off, _ in regions for c in range(r_off - 32 - r_off % 16, r_off + 33, 16)
                        if c >= 0})
        for c in cands:
            if time.time() > deadline or len(hits) >= MAX_HITS:
                return hits
            c0 = bytes(data[c:c + 16])
            if len(c0) < 16:
                continue
            d0 = ecb_cipher.decrypt(c0)
            ivs = {bytes(16)}
            for st in starts:
                target = cryptotry.xor_bytes(d0[:len(st)], st)
                p = data.find(target)
                n = 0
                while p >= 0 and n < 8:
                    ivs.add(bytes(data[p:p + 16]))
                    p = data.find(target, p + 1)
                    n += 1
            length = next((ln for r_off, ln in regions if r_off - 48 <= c <= r_off + 48), 4096) + 64
            body = bytes(data[c:c + length])
            body = body[:len(body) - len(body) % 16]
            for iv in ivs:
                if len(iv) < 16:
                    continue
                pt = AES.new(key, AES.MODE_CBC, iv).decrypt(body)
                kept = _keep(ctx, pt)
                if kept:
                    add(f"{name} cbc at {where(core, c)}, iv {iv.hex()}", kept, c)
                    break
    return hits


def unique_keys(found):
    out, seen = [], set()
    for off, key, layout in found:
        if key not in seen:
            seen.add(key)
            out.append((off, key, layout))
    return out


def rc4_dump(ctx, data, regions, states, deadline, core=None):
    """Rewind each RC4 state to its keystream start(s) and decrypt the dump."""
    hits = []
    needles = [n for n in ctx.xor_needles if n.islower()] + [b"\x78\x9c", b"\x78\xda", b"\x78\x01",
                                                            b"\x1f\x8b\x08", b"PK\x03\x04", b"%PDF-"]
    keystreams = []
    for st_off, s, _stride, ijs in states:
        tried = set()
        for i, j in [(0, 0)] + list(ijs):
            if (i, j) in tried:
                continue
            tried.add((i, j))
            for steps, s0 in keyfind.rc4_rewind(s, i, j, REWIND_STEPS, deadline):
                n = steps if steps >= 16 else 4096
                ks = cryptotry.rc4_keystream(s0, 0, 0, min(n, 1 << 20))
                keystreams.append((f"rc4 state@0x{st_off:x} i={i} j={j} rewound {steps}", ks))
                if time.time() > deadline:
                    return hits, keystreams
    for label, ks in keystreams[:200]:
        cands = set()
        for nd in needles:
            pat = cryptotry.xor_bytes(nd, ks[:len(nd)])
            p = data.find(pat)
            while p >= 0 and len(cands) < 50:
                cands.add(p)
                p = data.find(pat, p + 1)
        for off, length in regions[:MAX_REGIONS]:
            for d in range(-48, 49, 16):
                if 0 <= off + d < len(data):
                    cands.add(off + d)
        for c in sorted(cands):
            if time.time() > deadline or len(hits) >= MAX_HITS:
                return hits, keystreams
            ct = data[c:c + len(ks)]
            pt = cryptotry.xor_bytes(ct, ks)
            why = cryptotry.judge(pt[:4096], ctx.flag_re_bytes)
            if why and why not in ("text", "utf-16 text"):
                hits.append((f"{label} on {where(core, c)}", cryptotry.finish(pt)[1], c))
            elif why:
                # text: keep the readable prefix only (the end of ks may overrun the message)
                run = _text_runs(pt[:len(ks)], 16)
                if run and run[0].start() == 0:
                    hits.append((f"{label} on {where(core, c)}", run[0].group(0), c))
    return hits, keystreams


# ---------------------------------------------------------------------------


def scan(ctx):
    t = ctx.target
    size = os.path.getsize(t)
    with open(t, "rb") as fh:
        head = fh.read(64)
    deadline = time.time() + TIME_BUDGET
    core = None
    info_lines = []
    ctx.run("file", ["file", "-b", t], "file.txt")

    fh_data = open(t, "rb")
    data = mmap.mmap(fh_data.fileno(), 0, access=mmap.ACCESS_READ) if size else b""
    if is_elf_core(head):
        core = parse_elf_core(data)
        info_lines = describe_core(core)
        segs = core["segments"]
        info_lines.append(f"{len(segs)} memory segment(s), {sum(s[2] for s in segs)} bytes")
        for off, vaddr, sz, flags in segs:
            perm = ("r" if flags & 4 else "-") + ("w" if flags & 2 else "-") + ("x" if flags & 1 else "-")
            info_lines.append(f"  vaddr 0x{vaddr:x} size 0x{sz:x} {perm} (file 0x{off:x})")
        ranges = [(off, sz) for off, _v, sz, _f in segs if off + sz <= len(data)] or [(0, len(data))]
        kind = "ELF core dump"
    else:
        ranges = [(0, len(data))]
        kind = "Windows minidump" if head[:4] == b"MDMP" else "raw process memory"
    ctx.note(f"{kind}, {size} bytes")
    for line in info_lines[:3]:
        ctx.note(line)
    with open(ctx.path("process_info.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join([kind] + info_lines) + "\n")
    ctx.hunt("\n".join(info_lines), "process_info.txt")

    if head[:4] == b"MDMP" and which("pypykatz"):
        ctx.run("pypykatz lsa minidump", ["pypykatz", "lsa", "minidump", t], "pypykatz.txt")

    # strings + environment
    extract_strings(t, ctx.path("strings_ascii.txt"), ctx.path("strings_utf16.txt"), min_len=5)
    env = []
    for name in ("strings_ascii.txt", "strings_utf16.txt"):
        with open(ctx.path(name), encoding="latin-1") as fh:
            text = fh.read()
        ctx.hunt(text, name)
        env += [ln for ln in text.splitlines() if "=" in ln[:64] and ln.split("=", 1)[0].isupper()
                and ln.split("=", 1)[0].replace("_", "").isalnum()]
    if env:
        env = list(dict.fromkeys(env))
        with open(ctx.path("environment.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(env) + "\n")
        ctx.note(f"{len(env)} environment-like strings -> environment.txt")
    ctx.hunt_path(t, "raw dump")

    # compressed streams
    streams = []
    for off, sz in ranges:
        streams += keyfind.find_streams(data[off:off + sz], base=off, deadline=deadline)
    if streams:
        sdir = ctx.subdir("streams")
        for off, k, out in streams:
            p = os.path.join(sdir, f"{k}_at_0x{off:x}.bin")
            with open(p, "wb") as fh:
                fh.write(out)
            ctx.hunt_bytes(out, f"streams/{os.path.basename(p)}")
            ctx.add_child(p)
        ctx.note(f"{len(streams)} compressed stream(s) decompressed -> streams/")

    # keys
    aes, rc4s, regions = [], [], []
    for off, sz in ranges:
        seg = data[off:off + sz]
        aes += keyfind.find_aes_keys(seg, base=off, deadline=deadline)
        rc4s += keyfind.find_rc4_states(seg, base=off, deadline=deadline)
        regions += keyfind.random_regions(seg, base=off)
    lines = []
    for key in dict.fromkeys(k for _o, k, _l in aes):
        places = [f"{where(core, o)} ({lay})" for o, k, lay in aes if k == key]
        lines.append(f"AES-{len(key) * 8} key {key.hex()}  schedule at " + ", ".join(places))
        STORE.add("key", key, f"{os.path.basename(t)} AES schedule @{places[0]}", 3)
    for off, s, stride, ijs in rc4s:
        lines.append(f"RC4 state ({'uint8' if stride == 1 else 'uint32'} S[256]) at {where(core, off)}, "
                     f"i/j candidates {ijs}")
    if lines:
        with open(ctx.path("crypto_keys.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        for line in lines[:6]:
            ctx.note(line)
    else:
        ctx.note("No AES key schedule or RC4 state found")

    # decrypt the dump's own random-looking regions with them
    regions = regions[:MAX_REGIONS]
    hits = aes_regions(ctx, data, ranges, regions, unique_keys(aes), deadline, core) if aes else []
    if rc4s:
        h, keystreams = rc4_dump(ctx, data, regions, rc4s, deadline, core)
        hits += h
        for label, ks in sorted(keystreams, key=lambda k: len(k[1]))[:8]:
            STORE.add("keystream", ks[:65536], f"{os.path.basename(t)} {label}", 2)
    # keys from the other files of the run (passwords, hex keys)
    others = STORE.key_candidates()
    if others and time.time() < deadline:
        for off, length in regions[:50]:
            blob = data[off:off + length]
            for label, pt, why in cryptotry.try_decrypt(blob, others, STORE.passwords(), STORE.values("iv"),
                                                        flag_re_bytes=ctx.flag_re_bytes,
                                                        budget=max(1, deadline - time.time()), max_hits=2):
                hits.append((f"{label} on {where(core, off)}", pt, off))
    if hits:
        ddir = ctx.subdir("decrypted")
        for n, (label, pt, off) in enumerate(hits[:MAX_HITS]):
            p = os.path.join(ddir, f"{n:02d}_{safe_name(label.split(' ')[0])}.bin")
            with open(p, "wb") as fh:
                fh.write(pt)
            ctx.hunt_bytes(pt, f"decrypted/{os.path.basename(p)} ({label})")
            ctx.add_child(p)
            ctx.note(f"Decrypted: {label} -> decrypted/{os.path.basename(p)}")
    if time.time() > deadline:
        warn(f"crypto search stopped after {TIME_BUDGET}s")
    if size:
        data.close()
    fh_data.close()
    return ctx.write_summary()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Process memory / core dump triage")
    ap.add_argument("target")
    add_common_args(ap)
    args = ap.parse_args(argv)
    if not os.path.isfile(args.target):
        ap.error(f"not a file: {args.target}")
    scan(context_from_args(args, args.target, "coredump"))


if __name__ == "__main__":
    main()
