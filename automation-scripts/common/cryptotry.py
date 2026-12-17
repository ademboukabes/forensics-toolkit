"""Try candidate keys and passwords on encrypted data.

Ciphers: AES (ECB, CBC with the IV in front / zero / found IVs / unknown,
CTR, GCM), ChaCha20, RC4, repeating-key XOR, `openssl enc` files
(Salted__, md5 / sha256 / PBKDF2 key derivation) and raw keystreams
(e.g. rebuilt from an RC4 state found in memory).

A result is kept only when it looks like plaintext: the flag, a known file
format (compressed streams are checked by decompressing them), or text.
"""

import bz2
import hashlib
import lzma
import re
import time
import zlib

try:
    from Crypto.Cipher import AES, ChaCha20
    HAVE_CRYPTO = True
except ImportError:  # pycryptodome missing (host without the Docker image)
    HAVE_CRYPTO = False

SAMPLE = 64 * 1024          # bytes decrypted to judge a key
MAX_FULL = 64 * 1024 ** 2   # bytes decrypted once a key works
_PRINTABLE = bytes(list(range(32, 127)) + [9, 10, 13])

FILE_MAGICS = [
    (b"PK\x03\x04", "zip"), (b"%PDF-", "pdf"), (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"), (b"GIF89a", "gif"), (b"\x7fELF", "elf"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"), (b"\xd4\xc3\xb2\xa1", "pcap"), (b"\x0a\x0d\x0d\x0a", "pcapng"),
    (b"SQLite format 3\x00", "sqlite"), (b"ElfFile\x00", "evtx"), (b"regf", "registry hive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"), (b"RIFF", "riff"), (b"OggS", "ogg"), (b"fLaC", "flac"),
    (b"ID3", "mp3"), (b"\x00\x00\x00\x18ftyp", "mp4"), (b"\x00\x00\x00\x20ftyp", "mp4"),
]


def printable_ratio(data):
    return 1 - len(data.translate(None, _PRINTABLE)) / len(data) if data else 0.0


def _decompress(data):
    """(name, output) when data starts a valid zlib / gzip / bzip2 / xz stream."""
    if len(data) >= 2 and data[0] & 0x0F == 8 and (data[0] * 256 + data[1]) % 31 == 0:
        try:
            out = zlib.decompressobj().decompress(data, MAX_FULL)
            if out:
                return "zlib", out
        except zlib.error:
            pass
    if data[:3] == b"\x1f\x8b\x08":
        try:
            out = zlib.decompressobj(31).decompress(data, MAX_FULL)
            if out:
                return "gzip", out
        except zlib.error:
            pass
    if data[:3] == b"BZh":
        try:
            return "bzip2", bz2.BZ2Decompressor().decompress(data)
        except (OSError, ValueError):
            pass
    if data[:6] == b"\xfd7zXZ\x00":
        try:
            return "xz", lzma.LZMADecompressor().decompress(data, MAX_FULL)
        except lzma.LZMAError:
            pass
    return None


def judge(data, flag_re_bytes=None):
    """Why `data` looks like plaintext, or None."""
    if not data:
        return None
    if flag_re_bytes is not None and flag_re_bytes.search(data[:SAMPLE]):
        return "flag"
    for magic, name in FILE_MAGICS:
        if data.startswith(magic):
            return name
    if data[:2] == b"MZ" and b"This program" in data[:512]:
        return "pe"
    d = _decompress(data[:SAMPLE])
    if d and (printable_ratio(d[1][:512]) > 0.9 or judge(d[1], flag_re_bytes)):
        return d[0]
    head = data[:512]
    if len(head) >= 16 and printable_ratio(head) >= 0.95:
        return "text"
    if len(head) >= 32 and head[1::2].count(0) >= len(head) // 2 - 1 and printable_ratio(head[::2]) >= 0.95:
        return "utf-16 text"
    return None


def unpad(data, block=16):
    n = data[-1] if data else 0
    if 1 <= n <= block and data[-n:] == bytes([n]) * n:
        return data[:-n]
    return data


def finish(data):
    """Decompress a compressed plaintext; returns (suffix, data)."""
    d = _decompress(data)
    return (f">{d[0]}", d[1]) if d else ("", data)


# ---------------------------------------------------------------------------
# Stream ciphers (pure Python)
# ---------------------------------------------------------------------------


def rc4(key, data):
    s = list(range(256))
    j = 0
    kl = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % kl]) & 0xFF
        s[i], s[j] = s[j], s[i]
    return rc4_from_state(s, 0, 0, data)


def rc4_keystream(s, i, j, n):
    s = list(s)
    out = bytearray(n)
    for k in range(n):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[k] = s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def rc4_from_state(s, i, j, data):
    return xor_bytes(data, rc4_keystream(s, i, j, len(data)))


def xor_bytes(a, b):
    n = min(len(a), len(b))
    return (int.from_bytes(a[:n], "big") ^ int.from_bytes(b[:n], "big")).to_bytes(n, "big")


def xor_repeat(data, key):
    if not key:
        return data
    k = (key * (len(data) // len(key) + 1))[:len(data)]
    return xor_bytes(data, k)


# ---------------------------------------------------------------------------
# Block ciphers (pycryptodome)
# ---------------------------------------------------------------------------


def evp_bytes_to_key(password, salt, klen, ivlen, md):
    d, prev = b"", b""
    while len(d) < klen + ivlen:
        prev = md(prev + password + salt).digest()
        d += prev
    return d[:klen], d[klen:klen + ivlen]


def _aes_variants(key, data, ivs):
    """(label, function(data) -> plaintext) for one AES key."""
    out = []
    n16 = len(data) - len(data) % 16

    if len(data) >= 32 and len(data) % 16 == 0:
        out.append(("aes-ecb", lambda d: AES.new(key, AES.MODE_ECB).decrypt(d[:len(d) - len(d) % 16])))
        out.append(("aes-cbc (iv = first 16 bytes)",
                    lambda d: AES.new(key, AES.MODE_CBC, d[:16]).decrypt(d[16:len(d) - len(d) % 16])))
        for iv in [bytes(16)] + [v for v in ivs if len(v) == 16]:
            label = "aes-cbc (iv = 0)" if iv == bytes(16) else f"aes-cbc (iv {iv.hex()})"
            out.append((label, lambda d, iv=iv: AES.new(key, AES.MODE_CBC, iv).decrypt(d[:len(d) - len(d) % 16])))

        def cbc_lost_first(d):
            p = AES.new(key, AES.MODE_ECB).decrypt(d[:len(d) - len(d) % 16])
            return b"?" * 16 + xor_bytes(p[16:], d[:len(p) - 16])
        out.append(("aes-cbc (unknown iv, first block lost)", cbc_lost_first))
    if n16 >= 16:
        out.append(("aes-ctr (nonce = first 8 bytes)",
                    lambda d: AES.new(key, AES.MODE_CTR, nonce=d[:8]).decrypt(d[8:])))
        out.append(("aes-ctr (counter block = first 16 bytes)",
                    lambda d: AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=d[:16]).decrypt(d[16:])))
        out.append(("aes-ctr (counter = 0)",
                    lambda d: AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=0).decrypt(d)))
        for iv in ivs:
            if len(iv) == 16:
                out.append((f"aes-ctr (counter {iv.hex()})",
                            lambda d, iv=iv: AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=iv).decrypt(d)))
            elif 8 <= len(iv) <= 12:
                out.append((f"aes-ctr (nonce {iv.hex()})",
                            lambda d, iv=iv: AES.new(key, AES.MODE_CTR, nonce=iv).decrypt(d)))
    if len(data) >= 12 + 16 + 1:
        for nlen in (12, 16):
            def gcm(d, nlen=nlen):
                try:
                    return AES.new(key, AES.MODE_GCM, nonce=d[:nlen]).decrypt_and_verify(d[nlen:-16], d[-16:])
                except ValueError:
                    return None
            out.append((f"aes-gcm (nonce = first {nlen} bytes, tag at the end)", gcm))
    return out


def _chacha_variants(key, data):
    if len(key) != 32 or len(data) < 16:
        return []
    return [("chacha20 (nonce = first 12 bytes)", lambda d: ChaCha20.new(key=key, nonce=d[:12]).decrypt(d[12:])),
            ("chacha20 (nonce = first 8 bytes)", lambda d: ChaCha20.new(key=key, nonce=d[:8]).decrypt(d[8:]))]


def _openssl_variants(passwords, data):
    """`openssl enc -aes-*-cbc [-pbkdf2] -k password` output."""
    out = []
    salt = data[8:16]
    if len(data) < 32 or (len(data) - 16) % 16:
        return out
    for pw in passwords:
        p = pw.encode("utf-8", errors="ignore")
        derivations = [("md5", lambda klen, p=p: evp_bytes_to_key(p, salt, klen, 16, hashlib.md5)),
                       ("sha256", lambda klen, p=p: evp_bytes_to_key(p, salt, klen, 16, hashlib.sha256)),
                       ("pbkdf2", lambda klen, p=p: (lambda d: (d[:klen], d[klen:]))(
                           hashlib.pbkdf2_hmac("sha256", p, salt, 10000, klen + 16)))]
        for dname, derive in derivations:
            for klen in (32, 16, 24):
                def dec(d, derive=derive, klen=klen):
                    key, iv = derive(klen)
                    body = d[16:len(d) - (len(d) - 16) % 16]
                    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(body)
                    n = pt[-1] if pt else 0
                    # sample cut: padding only checkable on the real end
                    if len(d) == len(data) and not (1 <= n <= 16 and pt[-n:] == bytes([n]) * n):
                        return None
                    return pt
                out.append((f"openssl enc aes-{klen * 8}-cbc ({dname}, password '{pw}')", dec))
    return out


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------


def try_decrypt(data, keys=(), passwords=(), ivs=(), keystreams=(), flag_re_bytes=None,
                budget=60.0, max_hits=5):
    """Try every candidate on `data`. Returns [(label, plaintext, reason)].

    keys: [(label, bytes)], passwords: [str], ivs: [bytes],
    keystreams: [(label, bytes)] XORed from offset 0.
    """
    hits = []
    if len(data) < 8:
        return hits
    deadline = time.time() + budget
    sample = data[:SAMPLE]
    tried = set()

    def attempt(label, fn, block=False):
        if len(hits) >= max_hits or time.time() > deadline:
            return True
        try:
            pt = fn(sample)
        except (ValueError, KeyError, TypeError, IndexError):
            return False
        if not pt:
            return False
        probe = pt[16:] if label.startswith("aes-cbc (unknown") else pt
        why = judge(probe, flag_re_bytes)
        if not why:
            return False
        full = pt if len(data) == len(sample) else fn(data[:MAX_FULL])
        if not full:
            return False
        if block:
            full = unpad(full)
        suffix, full = finish(full)
        if full in tried:
            return True
        tried.add(full)
        hits.append((label + suffix, full, why))
        return True

    if data.startswith(b"Salted__") and HAVE_CRYPTO:
        for label, fn in _openssl_variants(list(passwords), data):
            if attempt(label, fn, block=True):
                break
    for label, ks in keystreams:
        attempt(f"keystream ({label})", lambda d, ks=ks: xor_bytes(d, ks))
    for klabel, key in keys:
        if time.time() > deadline or len(hits) >= max_hits:
            break
        variants = []
        if HAVE_CRYPTO and len(key) in (16, 24, 32):
            variants += [(v, f, v.startswith(("aes-ecb", "aes-cbc"))) for v, f in _aes_variants(key, data, list(ivs))]
            variants += [(v, f, False) for v, f in _chacha_variants(key, data)]
        if 1 <= len(key) <= 256:
            variants.append(("rc4", lambda d, key=key: rc4(key, d), False))
        if 2 <= len(key) <= 64:
            variants.append(("xor", lambda d, key=key: xor_repeat(d, key), False))
        for vlabel, fn, block in variants:
            if attempt(f"{vlabel} with {klabel}", fn, block):
                break
    return hits


def entropy(data):
    """Shannon entropy in bits per byte (fast: bytes.count in C)."""
    import math
    if not data:
        return 0.0
    n = len(data)
    e = 0.0
    for b in range(256):
        c = data.count(b)
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e


def looks_encrypted(data):
    """High entropy for its size and no known format: worth trying keys on."""
    import math
    if data.startswith(b"Salted__") and len(data) >= 32:
        return True  # openssl enc
    n = min(len(data), SAMPLE)
    if n < 32 or judge(data):
        return False
    threshold = 7.0 if n >= 1024 else max(4.0, math.log2(n) * 0.85)
    return entropy(data[:SAMPLE]) > threshold


_B64_BLOB = re.compile(rb"^[A-Za-z0-9+/\r\n]+={0,2}\s*$")
_HEX_BLOB = re.compile(rb"^(?:[0-9a-fA-F]{2}|\s)+$")


def unwrap(data):
    """Ciphertext is often stored as base64 or hex text: return the raw bytes."""
    import base64
    import binascii
    s = data.strip()
    if len(s) >= 24 and _HEX_BLOB.match(s):
        try:
            return bytes.fromhex(s.decode().replace("\n", "").replace(" ", "").replace("\r", ""))
        except ValueError:
            pass
    if len(s) >= 24 and _B64_BLOB.match(s):
        try:
            return base64.b64decode(s, validate=False)
        except (binascii.Error, ValueError):
            pass
    return data
