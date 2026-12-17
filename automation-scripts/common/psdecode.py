"""Decode obfuscated PowerShell found in command lines, logs and scripts.

- `-EncodedCommand` and its abbreviations (-e, -ec, -en, -enc, ...):
  base64 of UTF-16LE text.
- `FromBase64String('...')`, possibly wrapped in Gzip/Deflate streams
  (IO.Compression.GzipStream / DeflateStream), decoded as UTF-8 or UTF-16LE.
- Decoded text is decoded again (up to 3 layers): droppers nest them.
"""

import base64
import binascii
import re
import zlib

ENC_ARG = re.compile(r"(?i)(?:^|[\s\"'])[-/–—](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)"
                     r"\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})")
FROM_B64 = re.compile(r"(?i)FromBase64String\(\s*[\"']([A-Za-z0-9+/\s]{16,}={0,2})[\"']\s*\)")
MAX_LAYERS = 3


def _b64(s):
    s = re.sub(r"\s+", "", s)
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        return None


def _text(raw):
    """Readable text from decoded bytes: UTF-16LE, gzip/deflate, UTF-8."""
    if not raw:
        return None
    for wbits in (31, -15, 15):  # gzip, raw deflate, zlib
        try:
            out = zlib.decompressobj(wbits).decompress(raw, 16 * 1024 * 1024)
            if out:
                raw = out
                break
        except zlib.error:
            continue
    if len(raw) >= 4 and raw[1::2].count(0) >= len(raw) // 2 * 0.8:
        return raw.decode("utf-16le", errors="replace")
    t = raw.decode("utf-8", errors="replace")
    printable = sum(1 for c in t if c.isprintable() or c in "\r\n\t")
    return t if printable >= 0.85 * max(1, len(t)) else None


def decode(text, layers=MAX_LAYERS):
    """[(kind, decoded text)] for every encoded PowerShell blob in text,
    following nested layers."""
    out = []
    if not text or layers <= 0:
        return out
    for rx, kind in ((ENC_ARG, "-EncodedCommand"), (FROM_B64, "FromBase64String")):
        for m in rx.finditer(text):
            dec = _text(_b64(m.group(1)))
            if dec and dec not in (d for _, d in out):
                out.append((kind, dec))
                out += [(f"{kind} > {k}", d) for k, d in decode(dec, layers - 1)]
    return out
