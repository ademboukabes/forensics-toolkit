"""Extra decoders for the flag hunt.

Two families:

- structural layers: blobs recognised by their shape (hex with separators,
  decimal / octal / binary bytes, URL and HTML escapes, ascii85 / base85,
  base58, morse written as dots and dashes, compressed data). Each one yields
  decoded bytes; utils._decode_candidates hunts them like base64 / hex.
- known-prefix views: when the flag prefix is known (-p shellmates), its
  encoded form is searched directly (Caesar shifts, atbash, rot47, one
  character per line or per space, unicode lookalikes, UTF-16, repeating-key
  XOR). Searching for an encoded `prefix{` is cheap and gives no noise.

No import of utils here (utils imports this module).
"""

import base64
import binascii
import bz2
import html
import lzma
import re
import unicodedata
import urllib.parse
import zlib

MAX_TOKENS = 400            # blobs of one kind decoded per text
MAX_INFLATE = 8 * 1024 * 1024
WINDOW = 260                # characters after the prefix kept for the regex

# ---------------------------------------------------------------------------
# structural layers
# ---------------------------------------------------------------------------

# 73 68 65 / \x73\x68 / 0x73,0x68 / 73:68:65 (separators or prefixes required:
# plain hex is decoded by utils)
_SEP_HEX = re.compile(r"(?:(?:\\x|0x|%)?[0-9a-fA-F]{2}(?:[ \t,;:\-]{1,3}|(?=\\x|0x)|$)){8,}")
_HEX_PREFIX = re.compile(r"\\x|0x|0X|%")
_DEC = re.compile(r"\b(?:\d{1,3}[ \t,;:\-]{1,3}){7,}\d{1,3}\b")
_BIN_SEP = re.compile(r"\b(?:[01]{7,8}[ \t,;:\-]{1,3}){4,}[01]{7,8}\b")
_BIN_RUN = re.compile(r"\b[01]{40,}\b")
# runs with disjoint alternatives (linear): filtered on their escapes afterwards
_URL = re.compile(r"(?:%[0-9a-fA-F]{2}|[^\s\"'<>%])+")
_PCT = re.compile(r"%[0-9a-fA-F]{2}")
_HTML = re.compile(r"(?:&#[xX]?[0-9a-fA-F]{1,6};|[^\s<>&])+")
_A85_WRAPPED = re.compile(r"<~(.{5,}?)~>", re.S)
_TOKEN = re.compile(r"\S{20,}")
_B64_ALPHABET = re.compile(r"[A-Za-z0-9+/=_\-]+")
_A85_ALPHABET = re.compile(r"[!-uz]+")
_B85_ALPHABET = re.compile(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+")
_B58_RUN = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{16,}\b")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_MORSE_RUN = re.compile(r"(?:[.\-·•_]{1,7}(?:[ \t]{1,3}|[ \t]*[/|][ \t]*)){5,}[.\-·•_]{1,7}")

MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G", "....": "H",
    "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O", ".--.": "P",
    "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9", ".-.-.-": ".", "--..--": ",",
    "..--..": "?", ".----.": "'", "-.-.--": "!", "-..-.": "/", "-.--.": "{", "-.--.-": "}", ".-...": "&",
    "---...": ":", "-.-.-.": ";", "-...-": "=", ".-.-.": "+", "-....-": "-", "..--.-": "_", ".-..-.": '"',
    "...-..-": "$", ".--.-.": "@",
}


def _limited(rx, text, must=None, count=1):
    """First MAX_TOKENS matches (only those holding `must` at least `count` times)."""
    n = 0
    for m in rx.finditer(text):
        if must is not None and m.group(0).count(must) < count:
            continue
        n += 1
        if n > MAX_TOKENS:
            return
        yield m


def _numbers(s, base):
    out = bytearray()
    for tok in re.findall(r"[0-9a-fA-F]+", s):
        try:
            v = int(tok, base)
        except ValueError:
            return None
        if v > 255:
            return None
        out.append(v)
    return bytes(out)


def _bits(s, width):
    s = re.sub(r"[^01]", "", s)
    if len(s) % width:
        return None
    return bytes(int(s[i:i + width], 2) for i in range(0, len(s), width))


def b58decode(s):
    n = 0
    for c in s:
        i = _B58.find(c)
        if i < 0:
            return None
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + raw


def morse_text(s):
    s = s.replace("·", ".").replace("•", ".").replace("_", "-")
    words = re.split(r"[ \t]*[/|][ \t]*|[ \t]{3,}", s.strip())
    out = []
    for w in words:
        letters = [MORSE.get(c) for c in w.split()]
        if not letters or None in letters:
            return None
        out.append("".join(letters))
    return " ".join(out)


def _token_layers(s):
    """ascii85 / base85 / reversed base64 decodes of one token."""
    if _B64_ALPHABET.fullmatch(s):
        # base64 alphabet: decoded by utils; also tried reversed here
        try:
            yield "reversed>base64", base64.b64decode(s[::-1].lstrip("=") + "=" * (-len(s.rstrip("=")) % 4))
        except (ValueError, binascii.Error):
            pass
        return
    # real base85 mixes cases, digits and several symbols (identifiers do not)
    if not (re.search(r"[a-z]", s) and re.search(r"[A-Z]", s) and re.search(r"[0-9]", s)
            and len(set(re.sub(r"[A-Za-z0-9]", "", s))) >= 3):
        return
    if _A85_ALPHABET.fullmatch(s):
        try:
            yield "ascii85", base64.a85decode(s)
        except (ValueError, binascii.Error):
            pass
    if _B85_ALPHABET.fullmatch(s):
        try:
            yield "base85", base64.b85decode(s)
        except (ValueError, binascii.Error):
            pass


def structural_layers(text):
    """Yield (kind, bytes) for blobs recognised by their shape."""
    for m in _limited(_SEP_HEX, text):
        s = m.group(0)
        if not re.search(r"[ \t,;:\-]|\\x|0x|%", s):
            continue
        h = re.sub(r"[^0-9a-fA-F]", "", _HEX_PREFIX.sub("", s))
        if len(h) % 2 == 0:
            yield "hex", bytes.fromhex(h)
    for m in _limited(_DEC, text):
        s = m.group(0)
        raw = _numbers(s, 10)
        if raw:
            yield "decimal", raw
        if not re.search(r"[89]", s):
            raw = _numbers(s, 8)
            if raw:
                yield "octal", raw
    for m in _limited(_BIN_SEP, text):
        for width in (8, 7):
            raw = _bits(m.group(0), width)
            if raw:
                yield "binary", raw
    for m in _limited(_BIN_RUN, text):
        for width in (8, 7):
            raw = _bits(m.group(0), width)
            if raw:
                yield "binary", raw
    if text.count("%") >= 3 and len(_PCT.findall(text, 0, 1 << 20)) >= 3:
        for m in _limited(_URL, text, "%", 3):
            yield "url", urllib.parse.unquote_to_bytes(m.group(0))
    if text.count("&#") >= 3:
        for m in _limited(_HTML, text, "&#", 3):
            yield "html", html.unescape(m.group(0)).encode("utf-8", errors="ignore")
    if "<~" in text:
        for m in _limited(_A85_WRAPPED, text):
            try:
                yield "ascii85", base64.a85decode(re.sub(r"\s", "", m.group(1)))
            except (ValueError, binascii.Error):
                pass
    for m in _limited(_TOKEN, text):
        tok = m.group(0)
        # key=<blob> / name:<blob>: the blob alone too
        for s in dict.fromkeys([tok] + [tok.split(c, 1)[1] for c in "=:" if c in tok[:24].rstrip("=")]):
            if len(s) >= 16:
                yield from _token_layers(s)
    for m in _limited(_B58_RUN, text):
        raw = b58decode(m.group(0))
        if raw:
            yield "base58", raw
    if "-" in text or "·" in text or "•" in text:
        for m in _limited(_MORSE_RUN, text):
            t = morse_text(m.group(0))
            if t:
                yield "morse", t.encode()
                if " " in t:
                    yield "morse", t.replace(" ", "").encode()
                    yield "morse", t.replace(" ", "_").encode()


def inflate(raw):
    """(kind, bytes) when raw is zlib / gzip / bzip2 / xz data, else None."""
    try:
        if raw[:3] == b"\x1f\x8b\x08":
            return "gzip", zlib.decompressobj(16 + 15).decompress(raw, MAX_INFLATE)
        if len(raw) > 2 and raw[0] == 0x78 and (raw[0] << 8 | raw[1]) % 31 == 0:
            return "zlib", zlib.decompressobj().decompress(raw, MAX_INFLATE)
        if raw[:3] == b"BZh":
            return "bzip2", bz2.BZ2Decompressor().decompress(raw, MAX_INFLATE)
        if raw[:6] == b"\xfd7zXZ\x00":
            return "xz", lzma.LZMADecompressor().decompress(raw, MAX_INFLATE)
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError):
        return None
    return None


# ---------------------------------------------------------------------------
# known-prefix views
# ---------------------------------------------------------------------------

def _shift(s, k):
    out = []
    for c in s:
        if "a" <= c <= "z":
            out.append(chr((ord(c) - 97 + k) % 26 + 97))
        elif "A" <= c <= "Z":
            out.append(chr((ord(c) - 65 + k) % 26 + 65))
        else:
            out.append(c)
    return "".join(out)


_ATBASH = str.maketrans("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                        "zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA")
_ROT47 = str.maketrans("".join(chr(c) for c in range(33, 127)),
                       "".join(chr(33 + (c - 33 + 47) % 94) for c in range(33, 127)))
_INVISIBLE = re.compile("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_ZW_BITS = re.compile("[\u200b\u200c\u200d\u2060\ufeff]{16,}")


def _prefixes(needles):
    """Lowercase prefixes (without the brace) from the XOR needles."""
    out = []
    for n in needles or []:
        p = n.decode("latin-1")[:-1].lower()
        if p not in out:
            out.append(p)
    return out


def _sep_regex(prefix):
    chars = [re.escape(c) for c in prefix + "{"]
    return re.compile("(?i)" + chars[0] + r"([^A-Za-z0-9{}]{1,6})" + r"\1".join(chars[1:]))


_VIEW_CACHE = {}


def _view_tables(prefixes):
    """Compiled searches for one prefix list (built once per run)."""
    key = tuple(prefixes)
    if key not in _VIEW_CACHE:
        rot = {(v + "{").translate(_ROT47) for p in prefixes for v in (p, p.upper(), p.capitalize())}
        utf16 = [re.compile("(?i)" + "\x00?".join(re.escape(c) for c in p + "{")) for p in prefixes]
        _VIEW_CACHE[key] = (
            re.compile("|".join(re.escape(n) for n in sorted(rot, key=len, reverse=True))),
            [_sep_regex(p) for p in prefixes], utf16)
    return _VIEW_CACHE[key]


def prefix_views(text, needles):
    """Yield (encoding, decoded_text_window) wherever an encoded `prefix{` sits.

    The window starts at the prefix; the caller matches the flag regex on it.
    """
    prefixes = _prefixes(needles)
    if not prefixes or not text:
        return
    rot_rx, sep_rxs, utf16_rxs = _view_tables(prefixes)

    # Caesar shifts and atbash: the brace stays, so look at the letters before each {
    atbash = {p: p.translate(_ATBASH) for p in prefixes}
    n = 0
    i = text.find("{")
    while i >= 0 and n < 50:
        for p in prefixes:
            cand = text[i - len(p):i]
            if len(cand) != len(p) or not (cand.isascii() and cand.isalpha()):
                continue
            low = cand.lower()
            k = (ord(low[0]) - ord(p[0])) % 26
            window = text[i - len(p):i - len(p) + WINDOW]
            if k not in (0, 13) and _shift(p, k) == low:
                n += 1
                yield f"caesar(shift {k})", _shift(window, -k)
            elif low == atbash[p]:
                n += 1
                yield "atbash", window.translate(_ATBASH)
        i = text.find("{", i + 1)
    for n, m in enumerate(rot_rx.finditer(text)):
        if n >= 50:
            break
        yield "rot47", text[m.start():m.start() + WINDOW].translate(_ROT47)

    # one character per line / per space / per comma
    for rx in sep_rxs:
        for n, m in enumerate(rx.finditer(text)):
            if n >= 20:
                break
            sep = m.group(1)
            chunk = text[m.start():m.start() + (len(sep) + 1) * WINDOW]
            yield "split characters", chunk.replace(sep, "")

    # UTF-16 (LE or BE) read as latin-1: drop the NUL bytes
    if "\x00" in text:
        for rx in utf16_rxs:
            for n, m in enumerate(rx.finditer(text)):
                if n >= 20:
                    break
                if "\x00" in m.group(0):
                    yield "utf-16", text[m.start():m.start() + 2 * WINDOW].replace("\x00", "")

    # unicode: UTF-8 seen as latin-1, fullwidth / styled letters, invisible characters
    if not text.isascii():
        t = text
        try:
            t = text.encode("latin-1").decode("utf-8", errors="ignore")
        except UnicodeEncodeError:
            pass
        norm = _INVISIBLE.sub("", unicodedata.normalize("NFKC", t))
        nlow = norm.lower()
        if norm != text and any(p + "{" in nlow for p in prefixes):
            yield "unicode", norm
        # unicode tag characters (U+E0020..E007E): ASCII hidden in invisible tags
        tags = "".join(chr(ord(c) - 0xE0000) for c in t if 0xE0020 <= ord(c) <= 0xE007E)
        if len(tags) >= 6:
            yield "unicode tags", tags
        # zero-width binary: two invisible characters as 0 and 1
        for m in _ZW_BITS.finditer(t):
            s = m.group(0)
            kinds = sorted(set(s))
            if len(kinds) != 2:
                continue
            for zero, one in ((kinds[0], kinds[1]), (kinds[1], kinds[0])):
                bits = s.replace(zero, "0").replace(one, "1")
                for width in (8, 7):
                    if len(bits) % width == 0:
                        raw = bytes(int(bits[i:i + width], 2) for i in range(0, len(bits), width))
                        yield "zero-width binary", raw.decode("latin-1")


# ---------------------------------------------------------------------------
# repeating-key XOR with the prefix as known plaintext
# ---------------------------------------------------------------------------

def _lag_diff(data, lag):
    n = len(data) - lag
    if n <= 0:
        return b""
    x = int.from_bytes(data[:n], "big") ^ int.from_bytes(data[lag:], "big")
    return x.to_bytes(n, "big")


def xor_repeating(data, needles, flag_re_bytes, max_hits=20):
    """Flags XORed with a repeating key shorter than the prefix.

    Under a key of length L, data[i] ^ data[i+L] does not depend on the key:
    it equals the same XOR of the plaintext. The prefix gives that pattern,
    found with one bytes.find per key length. The key is then read off the
    prefix position and the whole flag decrypted.
    Returns a list of (key_bytes, flag_bytes).
    """
    found = []
    seen = set()
    diffs = {}
    for needle in needles or []:
        n = len(needle)
        for lag in range(2, n - 3):     # at least 4 bytes left to check the key length
            pattern = bytes(needle[j] ^ needle[j + lag] for j in range(n - lag))
            diff = diffs.get(lag)
            if diff is None:
                diff = diffs[lag] = _lag_diff(data, lag)
            start = 0
            while len(found) < max_hits:
                i = diff.find(pattern, start)
                if i < 0:
                    break
                start = i + 1
                key = bytes(data[i + j] ^ needle[j] for j in range(lag))
                if len(set(key)) == 1:
                    continue  # one-byte key: the single-byte XOR pass reports it
                chunk = bytes(b ^ key[j % lag] for j, b in enumerate(data[i:i + WINDOW]))
                m = flag_re_bytes.match(chunk)
                if m and _flag_like(m.group(0), n) and m.group(0) not in seen:
                    # the shortest period that explains the key
                    for p in range(1, lag):
                        if lag % p == 0 and key == key[:p] * (lag // p):
                            key = key[:p]
                            break
                    seen.add(m.group(0))
                    found.append((key, m.group(0)))
    return found


_BODY = re.compile(rb"[A-Za-z0-9_\-!?@#$&*+.,:']{4,}")


def _wordy(body):
    """Words joined by _ / -, or letters mixed with digits (leet)."""
    if b"_" in body or b"-" in body:
        return True
    return bool(re.search(rb"[A-Za-z]", body) and re.search(rb"[0-9]", body)) and len(set(body)) >= 5


_STRICT_BODY = re.compile(rb"[A-Za-z0-9_\-!?@$]{8,}")


def _strict_flag(body, key, needle):
    """Body and key good enough to trust a key the prefix alone gave."""
    if not all(32 < b < 127 for b in key):
        return False                      # keys are typed by a person
    if sum(1 for a, b in zip(key, needle) if a == b) >= 3:
        return False                      # zero bytes in the blob: key ~ prefix
    if not _STRICT_BODY.fullmatch(body) or not _wordy(body):
        return False
    grams = [body[i:i + 4] for i in range(len(body) - 3)]
    if len(grams) != len(set(grams)):
        return False                      # repeated pieces: structure, not text
    low = body.lower()
    return needle[:4].lower() not in low and key[:4].lower() not in low


def _flag_like(flag, prefix_len, min_body=4):
    """Printable, and a body of flag characters (random bytes rarely are)."""
    body = flag[prefix_len:-1]
    return all(33 <= b < 127 for b in flag) and len(body) >= min_body and bool(_BODY.fullmatch(body))


_FLAGCHAR = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-!?@#$&*+.,:'")
_FLAGCHAR_TABLES = [bytes(1 if (x ^ c) in _FLAGCHAR else 0 for x in range(256)) for c in range(256)]


def xor_repeating_full_prefix(data, needles, flag_re_bytes, max_len=4096, check=6):
    """Key nearly as long as the prefix (too few bytes left to check its length):
    on small blobs only. For each key length, the first `check` body bytes are
    decrypted at every position at once (shifted XORs, in C); only positions
    where they are all flag characters are decrypted in full."""
    found = []
    if len(data) > max_len:
        return found
    for needle in needles or []:
        n = len(needle)
        m = len(data) - n - check
        if m <= 0 or n < 8:
            continue  # a short prefix (flag{) fits random bytes too often
        for lag in (n - 3, n - 2, n - 1, n):
            if lag < 2:
                continue
            ok = None
            for t in range(check):
                r = (n + t) % lag
                # plaintext byte n+t at position i: data[i+n+t] ^ data[i+r] ^ needle[r]
                x = _lag_diff(data[r:r + m + n + t - r], n + t - r)[:m]
                mask = int.from_bytes(x.translate(_FLAGCHAR_TABLES[needle[r]]), "big")
                ok = mask if ok is None else ok & mask
                if not ok:
                    break
            if not ok:
                continue
            hits = ok.to_bytes(m, "big")
            i = hits.find(1)
            while i >= 0:
                key = bytes(data[i + j] ^ needle[j] for j in range(lag))
                chunk = bytes(b ^ key[j % lag] for j, b in enumerate(data[i:i + WINDOW]))
                fm = flag_re_bytes.match(chunk) if chunk.startswith(needle) and len(set(key)) > 1 else None
                # (almost) nothing checks the key length here: any bytes of the
                # blob can be read as the prefix. Ask for a key typed by a person
                # and a body shaped like a flag (words joined by _ or leet).
                if fm and _strict_flag(fm.group(0)[n:-1], key, needle):
                    found.append((key, fm.group(0)))
                    return found
                i = hits.find(1, i + 1)
    return found
