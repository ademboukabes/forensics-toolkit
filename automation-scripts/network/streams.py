"""Raw TCP / UDP streams: rebuild each flow as bytes and pull out the files it carries.

tshark's `follow,tcp,ascii` is good for reading, but a file sent over a bare
socket (netcat, a custom C2, a reverse shell's download) only shows up as
dots there. Here every flow is rebuilt from the packets:

- TCP: one stream per direction, segments placed by sequence number
  (retransmissions and overlaps written once, holes left as zeros),
- UDP: payloads of one direction in arrival order,

saved in streams_raw/, hunted (single-byte XOR included), and searched for
known file signatures, at the start or inside the stream, as is or encoded in
base64 / hex. Carved files go to their own module (zip -> archive, png ->
stego, pcap -> network...).
"""

import base64
import binascii
import os
import re
from collections import OrderedDict

MAX_FLOWS = 500
MAX_STREAM = 64 * 1024 * 1024     # bytes kept per direction
MAX_GAP = 1024 * 1024             # a bigger hole ends the stream (lost capture, wrapped seq)
MIN_SAVE = 16                     # smaller flows are not written
MAX_CARVED = 40                   # carved files per capture
MAX_PER_STREAM = 8
HUNT_MAX = 2 * 1024 * 1024

# signature -> extension. Only signatures long enough not to occur by chance in
# random data are searched inside a stream; short ones only at its start.
MAGICS = [
    (b"PK\x03\x04", "zip", True),
    (b"\x89PNG\r\n\x1a\n", "png", True),
    (b"\xff\xd8\xff\xe0", "jpg", True),
    (b"\xff\xd8\xff\xe1", "jpg", True),
    (b"\xff\xd8\xff\xdb", "jpg", True),
    (b"\xff\xd8\xff", "jpg", False),
    (b"GIF87a", "gif", True),
    (b"GIF89a", "gif", True),
    (b"%PDF-", "pdf", True),
    (b"\x7fELF\x01", "elf", True),
    (b"\x7fELF\x02", "elf", True),
    (b"7z\xbc\xaf\x27\x1c", "7z", True),
    (b"Rar!\x1a\x07", "rar", True),
    (b"\xfd7zXZ\x00", "xz", True),
    (b"BZh91AY&SY", "bz2", True),
    (b"\x1f\x8b\x08", "gz", False),
    (b"\x28\xb5\x2f\xfd", "zst", False),
    (b"\xd4\xc3\xb2\xa1", "pcap", True),
    (b"\xa1\xb2\xc3\xd4", "pcap", True),
    (b"\x0a\x0d\x0d\x0a", "pcapng", False),
    (b"SQLite format 3\x00", "sqlite", True),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", True),
    (b"OggS\x00", "ogg", True),
    (b"fLaC\x00\x00\x00\x22", "flac", True),
    (b"ID3\x03", "mp3", False),
    (b"ID3\x04", "mp3", False),
    (b"-----BEGIN ", "pem", True),
    (b"MSCF\x00\x00\x00\x00", "cab", True),
    (b"\x00\x00\x00\x0cjP  ", "jp2", True),
]
RIFF_TYPES = {b"WAVE": "wav", b"AVI ": "avi", b"WEBP": "webp"}

# protocols whose content is already handled (exported objects, TLS, DNS exfil...)
SKIP_START = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"HTTP/1.", b"OPTIONS ", b"DELETE ", b"PATCH ",
              b"SSH-", b"\x16\x03\x01", b"\x16\x03\x03", b"\x17\x03\x03")
SKIP_UDP_PORTS = {53, 5353, 5355, 137, 138, 67, 68, 123, 1900}

B64_RUN = re.compile(rb"[A-Za-z0-9+/=\r\n]{64,}")
HEX_RUN = re.compile(rb"(?:[0-9a-fA-F]{2}[\s:]?){32,}")


# ---------------------------------------------------------------------------
# reassembly
# ---------------------------------------------------------------------------

class Flow:
    __slots__ = ("proto", "src", "sport", "dst", "dport", "segs", "syn", "packets", "first")

    def __init__(self, proto, src, sport, dst, dport, first):
        self.proto, self.src, self.sport, self.dst, self.dport = proto, src, sport, dst, dport
        self.segs = []      # TCP: (seq, payload); UDP: payloads
        self.syn = None     # TCP initial sequence number
        self.packets = 0
        self.first = first  # packet number, for a stable order

    @property
    def name(self):
        return f"{self.src}:{self.sport} > {self.dst}:{self.dport}"


def _tcp_bytes(flow):
    """Bytes of one TCP direction, placed by sequence number."""
    if not flow.segs:
        return b"", 0
    base = (flow.syn + 1) & 0xFFFFFFFF if flow.syn is not None else flow.segs[0][0]
    placed = []
    for seq, data in flow.segs:
        rel = (seq - base) & 0xFFFFFFFF
        if rel >= 0x80000000:          # before the base: keep-alive or segment before the SYN seen
            continue
        placed.append((rel, data))
    placed.sort(key=lambda x: x[0])
    buf = bytearray()
    gaps = 0
    for rel, data in placed:
        end = rel + len(data)
        if end <= len(buf):            # retransmission of bytes already placed
            continue
        if rel > len(buf):
            hole = rel - len(buf)
            if hole > MAX_GAP:
                break
            gaps += 1
            buf.extend(b"\x00" * hole)
        buf.extend(data[len(buf) - rel:])
        if len(buf) >= MAX_STREAM:
            del buf[MAX_STREAM:]
            break
    return bytes(buf), gaps


def flows(pkts):
    """Group packets into directional TCP / UDP flows, in order of first packet."""
    table = OrderedDict()
    for p in pkts:
        if p.proto not in (6, 17) or p.sport is None:
            continue
        if p.proto == 17 and (p.sport in SKIP_UDP_PORTS or p.dport in SKIP_UDP_PORTS):
            continue
        key = (p.proto, p.src, p.sport, p.dst, p.dport)
        fl = table.get(key)
        if fl is None:
            if len(table) >= MAX_FLOWS * 2:
                continue
            fl = table[key] = Flow("tcp" if p.proto == 6 else "udp", p.src, p.sport, p.dst, p.dport, p.n)
        fl.packets += 1
        if p.proto == 6:
            flags = p.fields.get("tcp.flags", (0, 1))[0]
            seq = p.fields.get("tcp.seq", (0, 4))[0]
            if flags & 0x02:
                fl.syn = seq
            if p.payload:
                fl.segs.append((seq, p.payload))
        elif p.payload:
            fl.segs.append(p.payload)
    return list(table.values())


def flow_bytes(fl):
    if fl.proto == "tcp":
        return _tcp_bytes(fl)
    data = b"".join(fl.segs)
    return data[:MAX_STREAM], 0


# ---------------------------------------------------------------------------
# file signatures
# ---------------------------------------------------------------------------

def file_type(data):
    """Extension for data starting with a known signature, else None."""
    if data[:4] == b"RIFF" and data[8:12] in RIFF_TYPES:
        return RIFF_TYPES[data[8:12]]
    if data[:2] == b"MZ" and len(data) > 0x40:
        off = int.from_bytes(data[0x3C:0x40], "little")
        if off + 4 <= len(data) and data[off:off + 4] == b"PE\x00\x00":
            return "exe"
    for magic, ext, _inside in MAGICS:
        if data.startswith(magic):
            return ext
    return None


def find_files(data, limit=MAX_PER_STREAM):
    """[(offset, ext)] of files inside data: at offset 0, then strong signatures."""
    found = []
    ext = file_type(data)
    if ext:
        found.append((0, ext))
    if ext in ("zip", "pcap", "pcapng", "ole", "sqlite", "7z", "rar", "tar"):
        return found          # containers: their own module walks the content
    for magic, mext, inside in MAGICS:
        if not inside:
            continue
        start = 1
        while len(found) < limit:
            i = data.find(magic, start)
            if i < 0:
                break
            found.append((i, mext))
            start = i + 1
            if mext in ("zip",):  # local headers of the same archive repeat: carve once
                break
    for m in re.finditer(rb"RIFF....(WAVE|AVI |WEBP)", data[1:]):
        found.append((m.start() + 1, RIFF_TYPES[m.group(1)]))
        if len(found) >= limit:
            break
    found.sort()
    # drop a signature that falls inside the previous carved file of the same family
    out = []
    for off, e in found:
        if out and e == out[-1][1] == "jpg":
            continue      # JPEG thumbnails inside a JPEG
        out.append((off, e))
    return out[:limit]


def decoded_layers(data):
    """Files sent encoded: base64 or hex runs of the stream that decode to a known file."""
    out = []
    for rx, dec, label in ((B64_RUN, _b64, "base64"), (HEX_RUN, _hex, "hex")):
        for m in rx.finditer(data):
            run = m.group(0)
            # words just before the encoded block ("data follows\n...") match the
            # alphabet too: start the decoding at each of the first lines
            starts = [0] + [i + 1 for i, c in enumerate(run[:400]) if c == 0x0A][:3]
            for st in starts:
                raw = dec(run[st:])
                if raw and len(raw) >= 16 and file_type(raw):
                    out.append((label, m.start() + st, raw))
                    break
            if len(out) >= 4:
                return out
    return out


def _b64(blob):
    s = re.sub(rb"\s", b"", blob)
    i = s.find(b"=")
    if 0 <= i < len(s) - 2:      # padding ends the data: text after it is not part of it
        s = s[:i]
    s = s.rstrip(b"=")
    s = s[:len(s) - len(s) % 4] if len(s) % 4 == 1 else s
    try:
        return base64.b64decode(s + b"=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _hex(blob):
    s = re.sub(rb"[\s:]", b"", blob)
    try:
        return bytes.fromhex(s[:len(s) // 2 * 2].decode())
    except ValueError:
        return None


def describe(data):
    ext = file_type(data)
    if ext:
        return ext
    sample = data[:4096]
    printable = sum(32 <= c < 127 or c in (9, 10, 13) for c in sample) / max(1, len(sample))
    if printable > 0.95:
        return "text"
    return "binary"


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def extract(ctx, pkts):
    """Write streams_raw/, hunt every stream, carve files and send them to their module."""
    fls = [f for f in flows(pkts) if f.segs]
    if not fls:
        return
    if len(fls) > MAX_FLOWS:
        ctx.note(f"raw streams: {len(fls)} flows, only the {MAX_FLOWS} first are rebuilt")
        fls = fls[:MAX_FLOWS]
    rawdir = ctx.subdir("streams_raw")
    filedir = os.path.join(rawdir, "files")
    index = ["id\tproto\tflow\tpackets\tbytes\tcontent\tholes"]
    carved = []
    for n, fl in enumerate(fls, 1):
        data, gaps = flow_bytes(fl)
        if len(data) < MIN_SAVE and not file_type(data):
            continue
        if data.startswith(SKIP_START):
            index.append(f"{n}\t{fl.proto}\t{fl.name}\t{fl.packets}\t{len(data)}\t"
                         f"skipped (HTTP/TLS/SSH: see objects/ and streams/)\t{gaps}")
            continue
        sid = f"{fl.proto}_{n:04d}"
        path = os.path.join(rawdir, f"{sid}.bin")
        with open(path, "wb") as fh:
            fh.write(data)
        kinds = []
        if len(data) <= HUNT_MAX:
            ctx.hunt_bytes(data, f"streams_raw/{sid}.bin ({fl.name})")
        for off, ext in find_files(data):
            if len(carved) >= MAX_CARVED:
                break
            carved.append(_save(filedir, f"{sid}_at{off}.{ext}", data[off:]))
            kinds.append(f"{ext}@{off}")
        for label, off, raw in decoded_layers(data):
            if len(carved) >= MAX_CARVED:
                break
            ext = file_type(raw)
            carved.append(_save(filedir, f"{sid}_{label}_at{off}.{ext}", raw))
            kinds.append(f"{label}>{ext}@{off}")
        index.append(f"{n}\t{fl.proto}\t{fl.name}\t{fl.packets}\t{len(data)}\t"
                     f"{', '.join(kinds) or describe(data)}\t{gaps}")
    with open(os.path.join(rawdir, "index.tsv"), "w") as fh:
        fh.write("\n".join(index) + "\n")
    ctx.note(f"{len(index) - 1} raw TCP/UDP stream(s) rebuilt -> streams_raw/ (index.tsv)")
    if carved:
        ctx.note(f"{len(carved)} file(s) found inside raw streams -> streams_raw/files/: "
                 + ", ".join(os.path.basename(c) for c in carved[:10]))
        ctx.artifact(filedir, "(files carried by raw TCP/UDP streams)")
        for c in carved:
            ctx.add_child(c)


def _save(d, name, data):
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, name)
    with open(p, "wb") as fh:
        fh.write(data)
    return p
