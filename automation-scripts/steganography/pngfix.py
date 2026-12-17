"""PNG structure check and repair.

Classic tricks, all undone here:

- damaged signature (the 8 first bytes), PNG still recognisable by its IHDR;
- width / height changed in IHDR to hide part of the picture:
  * the IHDR CRC no longer matches: the real size is found back from the CRC,
  * the CRC was recomputed: the size is found back from the pixel data length;
- chunk names with a wrong case (`idat`, `Ihdr`...), wrong CRCs, missing IEND;
- data in unknown or text chunks (tEXt, zTXt, iTXt): extracted and decoded.

repair(data) returns a Report; scan(ctx) writes the fixed PNG and sends it to
the stego module.
"""

import os
import struct
import zlib

SIG = b"\x89PNG\r\n\x1a\n"
STANDARD = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB",
            b"cICP", b"mDCV", b"cLLI", b"tEXt", b"zTXt", b"iTXt", b"bKGD", b"hIST", b"pHYs", b"sPLT",
            b"eXIf", b"tIME", b"acTL", b"fcTL", b"fdAT", b"oFFs", b"pCAL", b"sCAL", b"gIFg", b"gIFx",
            b"sTER", b"dSIG", b"iDOT", b"caBX", b"vpAg", b"orNT", b"jumb"}
BY_UPPER = {c.upper(): c for c in STANDARD}
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
MAX_SIDE = 8192
BOTH_SIDE = 2048            # both sides brute-forced up to this size
MAX_INFLATE = 256 * 1024 * 1024


class Report:
    def __init__(self):
        self.fixes = []         # what was repaired (human readable)
        self.findings = []      # what is suspicious but not "broken"
        self.extra = []         # (name, bytes): data pulled out of chunks
        self.fixed = None       # repaired PNG bytes, if anything changed
        self.width = self.height = None


def chunks(data, start=8):
    """[(offset, length, type, body, crc)] walking the chunk list (stops at garbage)."""
    out = []
    pos = start
    while pos + 12 <= len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        ctype = data[pos + 4:pos + 8]
        if length > len(data) - pos - 12 or not all(65 <= c <= 90 or 97 <= c <= 122 for c in ctype):
            break
        body = data[pos + 8:pos + 8 + length]
        (crc,) = struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])
        out.append((pos, length, ctype, body, crc))
        pos += 12 + length
        if ctype.upper() == b"IEND":
            break
    return out


def chunk(ctype, body):
    return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body) & 0xFFFFFFFF)


def row_bytes(width, depth, color):
    bits = width * depth * CHANNELS.get(color, 4)
    return (bits + 7) // 8


def size_from_crc(ihdr_body, crc):
    """(width, height) giving this IHDR CRC, the other fields unchanged; or None."""
    w0, h0 = struct.unpack(">II", ihdr_body[:8])
    rest = ihdr_body[8:]
    pre = zlib.crc32(b"IHDR")

    def ok(w, h):
        return zlib.crc32(struct.pack(">II", w, h) + rest, pre) & 0xFFFFFFFF == crc

    for h in range(1, MAX_SIDE + 1):           # height changed (most common)
        if ok(w0, h):
            return w0, h
    for w in range(1, MAX_SIDE + 1):           # width changed
        if ok(w, h0):
            return w, h0
    for w in range(1, BOTH_SIDE + 1):          # both changed
        pw = struct.pack(">I", w)
        c = zlib.crc32(pw, pre)
        for h in range(1, BOTH_SIDE + 1):
            if zlib.crc32(struct.pack(">I", h) + rest, c) & 0xFFFFFFFF == crc:
                return w, h
    return None


def _inflate(idat):
    d = zlib.decompressobj()
    try:
        out = d.decompress(idat, MAX_INFLATE)
    except zlib.error:
        return None
    return out


def height_from_data(raw_len, width, depth, color, interlace):
    """Height implied by the size of the inflated pixel data (non-interlaced)."""
    if interlace or width <= 0:
        return None
    stride = row_bytes(width, depth, color) + 1
    if raw_len % stride:
        return None
    return raw_len // stride


def width_from_data(raw_len, height, depth, color):
    """Widths for which `height` rows fill the pixel data exactly."""
    if height <= 0 or raw_len % height:
        return []
    stride = raw_len // height - 1
    return [w for w in range(1, MAX_SIDE + 1) if row_bytes(w, depth, color) == stride]


def text_chunk(ctype, body):
    try:
        if ctype == b"tEXt":
            k, _, v = body.partition(b"\x00")
            return k.decode("latin-1"), v.decode("latin-1")
        if ctype == b"zTXt":
            k, _, v = body.partition(b"\x00")
            return k.decode("latin-1"), zlib.decompress(v[1:]).decode("latin-1")
        if ctype == b"iTXt":
            k, _, rest = body.partition(b"\x00")
            comp, _method, rest = rest[0], rest[1], rest[2:]
            _lang, _, rest = rest.partition(b"\x00")
            _tkey, _, text = rest.partition(b"\x00")
            if comp:
                text = zlib.decompress(text)
            return k.decode("latin-1"), text.decode("utf-8", "replace")
    except (zlib.error, IndexError):
        return None
    return None


def repair(data):
    rep = Report()
    start = data.find(b"IHDR")
    if start < 4:
        return rep
    if start != 12 or data[:8] != SIG:
        # IHDR length field sits right before the name
        if data[:8] != SIG:
            rep.fixes.append(f"damaged PNG signature {data[:8]!r} rewritten")
        if start != 12:
            rep.fixes.append(f"{start - 12} byte(s) before the IHDR chunk removed")
        data = SIG + data[start - 4:]

    out = bytearray(SIG)
    ihdr = None
    idat = bytearray()
    found_iend = False
    first_idat_at = None
    for pos, length, ctype, body, crc in chunks(data):
        name = ctype
        if ctype not in STANDARD and ctype.upper() in BY_UPPER and len(ctype) == 4:
            name = BY_UPPER[ctype.upper()]
            rep.fixes.append(f"chunk name {ctype.decode()} at {pos} -> {name.decode()}")
        good_crc = zlib.crc32(name + body) & 0xFFFFFFFF
        if name == b"IHDR":
            ihdr = [bytearray(body), crc, good_crc]
            out += b"IHDR_PLACEHOLDER"
            continue
        if crc != good_crc and name != b"IHDR":
            rep.fixes.append(f"{name.decode()} at {pos}: wrong CRC {crc:08x} (should be {good_crc:08x})")
        if name == b"IDAT":
            if first_idat_at is None:
                first_idat_at = len(out)
            idat += body
        elif name in (b"tEXt", b"zTXt", b"iTXt"):
            t = text_chunk(name, body)
            if t:
                rep.findings.append(f"{name.decode()} {t[0]!r}: {t[1][:200]!r}")
                rep.extra.append((f"{name.decode()}_{len(rep.extra)}.txt", f"{t[0]}\n{t[1]}".encode()))
        elif name not in STANDARD:
            rep.findings.append(f"unknown chunk {name!r} at {pos} ({length} bytes) -> extracted")
            rep.extra.append((f"chunk_{name.decode('latin-1')}_{pos}.bin", body))
        if name == b"IEND":
            found_iend = True
        out += chunk(name, body)
    if ihdr is None:
        return rep
    if not found_iend:
        out += chunk(b"IEND", b"")
        rep.fixes.append("IEND chunk missing: added")

    body, crc, good = ihdr
    w, h = struct.unpack(">II", body[:8])
    depth, color, _c, _f, interlace = body[8:13]
    rep.width, rep.height = w, h
    if crc != good:
        size = size_from_crc(bytes(body), crc)
        if size and size != (w, h):
            rep.fixes.append(f"IHDR size {w}x{h} does not match its CRC: real size {size[0]}x{size[1]}")
            w, h = size
            body[:8] = struct.pack(">II", w, h)
        else:
            rep.fixes.append(f"IHDR: wrong CRC {crc:08x} (size kept, {w}x{h})")
    else:
        raw = _inflate(bytes(idat)) if idat else None
        if raw is not None:
            stride = row_bytes(w, depth, color) + 1
            expected = stride * h if not interlace else None
            if expected and len(raw) > expected:
                real_h = height_from_data(len(raw), w, depth, color, interlace)
                if real_h and real_h != h:
                    rep.fixes.append(f"IHDR says {w}x{h} but the pixel data holds {real_h} rows: "
                                     f"height restored to {real_h} (hidden part of the image)")
                    h = real_h
                    body[4:8] = struct.pack(">I", h)
                else:
                    widths = [x for x in width_from_data(len(raw), h, depth, color) if x != w]
                    if widths:
                        rep.fixes.append(f"IHDR says {w}x{h} but the pixel data fits width {widths[0]}: restored")
                        w = widths[0]
                        body[:4] = struct.pack(">I", w)
                    else:
                        rep.findings.append(f"{len(raw) - expected} byte(s) of pixel data beyond the {w}x{h} image")
    rep.width, rep.height = w, h
    out = out.replace(b"IHDR_PLACEHOLDER", chunk(b"IHDR", bytes(body)), 1)
    if rep.fixes:
        rep.fixed = bytes(out)
    return rep


def scan(ctx, path=None):
    """Run the repair on ctx.target; write fixed.png and extracted chunks. Returns the Report."""
    path = path or ctx.target
    with open(path, "rb") as fh:
        data = fh.read()
    rep = repair(data)
    if not (rep.fixes or rep.findings):
        return rep
    lines = [f"fix: {f}" for f in rep.fixes] + [f"found: {f}" for f in rep.findings]
    with open(ctx.path("png_repair.txt"), "w") as fh:
        fh.write("\n".join(lines) + "\n")
    for f in rep.fixes:
        ctx.note(f"PNG: {f}")
    for f in rep.findings[:10]:
        ctx.note(f"PNG: {f}")
    for name, blob in rep.extra:
        p = ctx.path("png_chunks", name)
        with open(p, "wb") as fh:
            fh.write(blob)
        ctx.hunt_bytes(blob, f"png_chunks/{name}")
    if rep.fixed:
        out = ctx.path("fixed.png")
        with open(out, "wb") as fh:
            fh.write(rep.fixed)
        ctx.artifact(out, "repaired PNG (open it: hidden rows / fixed header)")
        ctx.add_child(out)
    return rep
