"""Find cryptographic material in raw memory (core dumps, process and RAM dumps).

- AES-128/192/256 key schedules (the expanded keys a program keeps while it
  encrypts), in byte order and with 32-bit words byte-swapped (OpenSSL's
  AES_KEY on little-endian CPUs). Same idea as aeskeyfind, but linear time
  in Python: the schedule's word relation w[i] = w[i-Nk] ^ w[i-1] is checked
  for every offset at once with big-integer XORs, only the few offsets that
  pass are verified by expanding the key.
- RC4 states: 256 distinct bytes (uint8 S[256]) or 256 distinct small
  32-bit integers (int S[256], OpenSSL's RC4_KEY), with the i/j indices
  stored next to them. A state taken after encryption is rewound to the
  start of the keystream (the RC4 step can be undone).
- Compressed streams (zlib / gzip / bzip2 / xz) that really decompress.
"""

import bz2
import lzma
import re
import time
import zlib

CHUNK = 16 * 1024 * 1024
_ZERO_RUN = re.compile(rb"\x00{12,}")


# ---------------------------------------------------------------------------
# AES key schedule
# ---------------------------------------------------------------------------


def _make_sbox():
    sbox = [0] * 256
    p = q = 1
    while True:  # p * q == 1 in GF(2^8), walk the multiplicative group with generator 3
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) & 0xFF ^ ((q << 2) | (q >> 6)) & 0xFF \
            ^ ((q << 3) | (q >> 5)) & 0xFF ^ ((q << 4) | (q >> 4)) & 0xFF
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return bytes(sbox)


SBOX = _make_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]


def expand_key(key):
    """AES key schedule (FIPS-197), as bytes: 176 / 208 / 240 bytes."""
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return bytes(b for word in w for b in word)


def _swap_words(data):
    """Reverse the bytes of every 32-bit word (uint32 stored little-endian)."""
    n = len(data) - len(data) % 4
    out = bytearray(n)
    for k in range(4):
        out[k::4] = data[3 - k:n:4]
    return bytes(out)


def _check_schedule(region, nk):
    """Key if `region` starts with a valid schedule for Nk words, else None.
    Returns (key, layout)."""
    size = 16 * (nk + 7)
    if len(region) < size:
        return None
    for layout, view in (("bytes", region[:size]), ("uint32 words", _swap_words(region[:size]))):
        key = view[:4 * nk]
        if len(set(key)) < 4:
            continue
        exp = expand_key(key)
        diff = sum(1 for a, b in zip(exp, view) if a != b)
        if diff <= 2:  # tolerate a couple of flipped bytes
            return key, layout
    return None


def find_aes_keys(data, base=0, deadline=None):
    """[(offset, key bytes, layout)] for every AES key schedule in data."""
    found = []
    seen = set()
    for nk in (8, 6, 4):  # longest first: a 256-bit schedule also passes shorter tests
        a, b, c = 4 * nk + 4, 4, 4 * nk
        n = len(data) - a - 12
        if n <= 0:
            continue
        z = (int.from_bytes(data[a:a + n], "big") ^ int.from_bytes(data[b:b + n], "big")
             ^ int.from_bytes(data[c:c + n], "big")).to_bytes(n, "big")
        for m in _ZERO_RUN.finditer(z):
            if deadline and time.time() > deadline:
                return found
            s, e = m.span()
            if not data[s:e + a].strip(b"\x00"):
                continue  # zero-filled memory
            for o in range(s, min(e - 11, s + 64)):
                if any(o - 16 * 15 < p <= o for p in seen):
                    continue
                r = _check_schedule(data[o:o + 16 * (nk + 7)], nk)
                if r:
                    seen.add(o)
                    found.append((base + o, r[0], r[1]))
                    break
    found.sort()
    return found


# ---------------------------------------------------------------------------
# RC4 state
# ---------------------------------------------------------------------------


def _distinct_blocks(stream, block=64):
    """Offsets of `block`-sized blocks whose bytes are all different."""
    out = []
    for o in range(0, len(stream) - block + 1, block):
        if len(set(stream[o:o + block])) == block:
            out.append(o)
    return out


def _is_perm(window):
    return len(window) == 256 and len(set(window)) == 256


def find_rc4_states(data, base=0, deadline=None):
    """[(offset, S list, stride, (i, j) candidates)] for RC4 states in data.

    stride 1: uint8 S[256]; stride 4: 32-bit S[256] (little or big endian).
    """
    found = []
    covered = []

    def add(off, s, stride, ij):
        if any(lo <= off < hi for lo, hi in covered):
            return
        covered.append((off, off + 256 * stride))
        found.append((base + off, s, stride, ij))

    # uint8 S[256]
    for b in _distinct_blocks(data):
        if deadline and time.time() > deadline:
            return found
        for o in range(max(0, b - 192), b + 1):
            if _is_perm(data[o:o + 256]):
                ij = []
                for p in (o - 8, o - 2, o + 256):  # int i, j before / char i, j before / after
                    if p >= 0 and p + 8 <= len(data):
                        if p == o - 8 or (p == o + 256):
                            ij.append((int.from_bytes(data[p:p + 4], "little") & 0xFF,
                                       int.from_bytes(data[p + 4:p + 8], "little") & 0xFF))
                        if p == o - 2 or p == o + 256:
                            ij.append((data[p], data[p + 1]))
                add(o, list(data[o:o + 256]), 1, ij)
                break
    # 32-bit S[256] (4-aligned): the low byte of each word carries the value,
    # at phase 0 for little endian, phase 3 for big endian; the 3 others are zero
    for phase, order in ((0, "little"), (3, "big")):
        stream = data[phase::4]
        for b in _distinct_blocks(stream):
            if deadline and time.time() > deadline:
                return found
            for o in range(max(0, b - 192), b + 1):
                if not _is_perm(stream[o:o + 256]):
                    continue
                start = 4 * o
                region = data[start:start + 1024]
                pad = [region[k::4] for k in range(4) if k != phase]
                if any(any(x) for x in pad):
                    break
                ij = []
                for p in (start - 8, start + 1024):  # RC4_KEY {x, y, data[256]} or {S, i, j}
                    if p >= 0 and p + 8 <= len(data):
                        ij.append((int.from_bytes(data[p:p + 4], order) & 0xFF,
                                   int.from_bytes(data[p + 4:p + 8], order) & 0xFF))
                add(start, [int.from_bytes(region[k:k + 4], order) for k in range(0, 1024, 4)], 4, ij)
                break
    found.sort(key=lambda f: f[0])
    return found


def rc4_rewind(s, i, j, max_steps=1 << 20, deadline=None):
    """Undo RC4 output steps from state (S, i, j). Yields (steps, S) for every
    earlier point where i == j == 0, i.e. candidate keystream starts (the true
    start right after the key schedule is one of them)."""
    s = list(s)
    if i == 0 and j == 0:
        yield 0, list(s)
    for step in range(1, max_steps + 1):
        s[i], s[j] = s[j], s[i]
        j = (j - s[i]) & 0xFF
        i = (i - 1) & 0xFF
        if i == 0 and j == 0:
            yield step, list(s)
        if deadline and step % 65536 == 0 and time.time() > deadline:
            return


# ---------------------------------------------------------------------------
# Compressed streams
# ---------------------------------------------------------------------------

_ZLIB_HDR = re.compile(rb"\x78[\x01\x5e\x9c\xda]|\x1f\x8b\x08|BZh[1-9]1AY&SY|\xfd7zXZ\x00")


def find_streams(data, base=0, min_out=16, limit=200, deadline=None):
    """[(offset, kind, decompressed bytes)] for compressed streams in data."""
    out = []
    end = -1
    for m in _ZLIB_HDR.finditer(data):
        if len(out) >= limit or (deadline and time.time() > deadline):
            break
        o = m.start()
        if o < end:
            continue
        head = data[o:o + 3]
        try:
            if head[:1] == b"\x78":
                d = zlib.decompressobj()
                res = d.decompress(data[o:o + 64 * 1024 * 1024], 64 * 1024 * 1024)
                kind = "zlib"
            elif head == b"\x1f\x8b\x08":
                d = zlib.decompressobj(31)
                res = d.decompress(data[o:o + 64 * 1024 * 1024], 64 * 1024 * 1024)
                kind = "gzip"
            elif head == b"BZh":
                d = bz2.BZ2Decompressor()
                res = d.decompress(data[o:o + 64 * 1024 * 1024])
                kind = "bzip2"
            else:
                d = lzma.LZMADecompressor()
                res = d.decompress(data[o:o + 64 * 1024 * 1024], 64 * 1024 * 1024)
                kind = "xz"
        except (zlib.error, OSError, ValueError, lzma.LZMAError, EOFError):
            continue
        if len(res) < min_out:
            continue
        used = len(data[o:o + 64 * 1024 * 1024]) - len(getattr(d, "unused_data", b""))
        end = o + max(used, 2)
        out.append((base + o, kind, res))
    return out


# ---------------------------------------------------------------------------
# High-entropy regions (ciphertext candidates)
# ---------------------------------------------------------------------------


def random_regions(data, base=0, block=32, min_distinct=26, min_len=32, limit=500):
    """[(offset, length)] runs of high-diversity blocks: compressed or
    encrypted data, keys. Offsets are block-aligned."""
    out = []
    start = None
    for o in range(0, len(data) - block + 1, block):
        rich = len(set(data[o:o + block])) >= min_distinct
        if rich and start is None:
            start = o
        elif not rich and start is not None:
            if o - start >= min_len:
                out.append((base + start, o - start))
            start = None
            if len(out) >= limit:
                return out
    if start is not None and len(data) - start >= min_len:
        out.append((base + start, len(data) - start))
    return out


def iter_chunks(path, size=CHUNK, overlap=4096):
    """(file offset, bytes) chunks of a large file, overlapping."""
    with open(path, "rb") as fh:
        off = 0
        while True:
            fh.seek(off)
            data = fh.read(size + overlap)
            if not data:
                return
            yield off, data
            if len(data) <= size:
                return
            off += size
