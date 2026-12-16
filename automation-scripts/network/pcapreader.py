"""Minimal pure-Python pcap / pcapng reader and IPv4/IPv6/TCP/UDP/ICMP dissector.

No dependency, streaming, tolerant to truncated captures. Gives access to every
header field (IP ID, TTL, flow label, extension header options, TCP seq/window/
urgent pointer, ICMP id/seq...), which is what covert channel hunting needs and
what tshark field exports make slow and awkward.
"""

import struct

MAX_RECORD = 256 * 1024 * 1024

# linktypes
LT_NULL, LT_ETHERNET, LT_RAW, LT_LOOP, LT_LINUX_SLL, LT_IPV4, LT_IPV6, LT_LINUX_SLL2 = \
    0, 1, 101, 108, 113, 228, 229, 276
RAW_LINKTYPES = {LT_RAW, 12, 14, LT_IPV4, LT_IPV6}

PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp6"}
IPV6_EXT = {0: "hbh", 43: "routing", 60: "dstopts"}


class Packet:
    __slots__ = ("n", "ts", "ver", "src", "dst", "proto", "sport", "dport", "fields", "payload")

    def __init__(self, n, ts):
        self.n, self.ts = n, ts
        self.ver = self.src = self.dst = self.proto = None
        self.sport = self.dport = None
        self.fields = {}     # name -> (int value, width in bytes) or bytes
        self.payload = b""   # transport payload

    @property
    def proto_name(self):
        return PROTO_NAMES.get(self.proto, f"ip{self.proto}")


# ---------------------------------------------------------------------------
# capture files
# ---------------------------------------------------------------------------


def _read_pcap(fh, head):
    magic = head[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    else:
        e = ">"
    ns = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    rest = fh.read(20)
    if len(rest) < 20:
        return
    linktype = struct.unpack(e + "I", rest[16:20])[0] & 0x0FFFFFFF
    div = 1e9 if ns else 1e6
    while True:
        rh = fh.read(16)
        if len(rh) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(e + "IIII", rh)
        if incl > MAX_RECORD:
            return
        data = fh.read(incl)
        if not data:
            return
        yield sec + frac / div, linktype, data


def _tsresol(opts, e):
    """if_tsresol option of an IDB, as a divisor."""
    i = 0
    while i + 4 <= len(opts):
        code, ln = struct.unpack(e + "HH", opts[i:i + 4])
        if code == 0:
            break
        val = opts[i + 4:i + 4 + ln]
        if code == 9 and val:
            v = val[0]
            return 2 ** (v & 0x7F) if v & 0x80 else 10 ** v
        i += 4 + ln + (-ln % 4)
    return 1e6


def _read_pcapng(fh, head):
    e = "<"
    ifaces = []  # (linktype, divisor)
    buf = head
    while True:
        if len(buf) < 8:
            buf += fh.read(8 - len(buf))
            if len(buf) < 8:
                return
        btype_raw = buf[:4]
        if btype_raw == b"\x0a\x0d\x0d\x0a":
            more = fh.read(4) if len(buf) < 12 else b""
            buf += more
            bom = buf[8:12]
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            ifaces = []
        btype, blen = struct.unpack(e + "II", buf[:8])
        if blen < 12 or blen > MAX_RECORD:
            return
        body = buf[8:] + fh.read(blen - len(buf))
        buf = b""
        if len(body) < blen - 8:
            return
        body = body[:blen - 12]
        if btype == 1 and len(body) >= 8:  # IDB
            lt = struct.unpack(e + "H", body[:2])[0]
            ifaces.append((lt, _tsresol(body[8:], e)))
        elif btype == 6 and len(body) >= 20:  # EPB
            iface, th, tl, cap, _orig = struct.unpack(e + "IIIII", body[:20])
            lt, div = ifaces[iface] if iface < len(ifaces) else (LT_ETHERNET, 1e6)
            yield ((th << 32) | tl) / div, lt, body[20:20 + cap]
        elif btype == 3 and len(body) >= 4:  # SPB
            lt = ifaces[0][0] if ifaces else LT_ETHERNET
            yield 0.0, lt, body[4:]
        elif btype == 2 and len(body) >= 20:  # OPB (obsolete)
            iface, _drops, th, tl, cap, _orig = struct.unpack(e + "HHIIII", body[:20])
            lt, div = ifaces[iface] if iface < len(ifaces) else (LT_ETHERNET, 1e6)
            yield ((th << 32) | tl) / div, lt, body[20:20 + cap]


def read_frames(path):
    """Yield (timestamp, linktype, frame bytes). Stops quietly on damage."""
    with open(path, "rb") as fh:
        head = fh.read(4)
        if head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            yield from _read_pcap(fh, head)
        elif head == b"\x0a\x0d\x0d\x0a":
            yield from _read_pcapng(fh, head)


# ---------------------------------------------------------------------------
# dissection
# ---------------------------------------------------------------------------


def _l3_from_link(linktype, data):
    """Return the IP packet inside a frame, or None."""
    if linktype == LT_ETHERNET:
        off, et = 14, data[12:14]
        while et in (b"\x81\x00", b"\x88\xa8") and len(data) >= off + 4:
            et, off = data[off + 2:off + 4], off + 4
        return data[off:] if et in (b"\x08\x00", b"\x86\xdd") else None
    if linktype in RAW_LINKTYPES:
        return data
    if linktype in (LT_NULL, LT_LOOP):
        return data[4:]
    if linktype == LT_LINUX_SLL:
        return data[16:] if data[14:16] in (b"\x08\x00", b"\x86\xdd") else None
    if linktype == LT_LINUX_SLL2:
        return data[20:] if data[0:2] in (b"\x08\x00", b"\x86\xdd") else None
    return None


def _ipv4(p, d):
    if len(d) < 20:
        return None
    ihl = (d[0] & 0x0F) * 4
    if ihl < 20 or len(d) < ihl:
        return None
    tot = struct.unpack(">H", d[2:4])[0]
    f = p.fields
    p.ver, p.proto = 4, d[9]
    p.src, p.dst = ".".join(map(str, d[12:16])), ".".join(map(str, d[16:20]))
    f["ip.tos"] = (d[1], 1)
    f["ip.id"] = (struct.unpack(">H", d[4:6])[0], 2)
    f["ip.flags_frag"] = (struct.unpack(">H", d[6:8])[0], 2)
    f["ip.ttl"] = (d[8], 1)
    if ihl > 20:
        f["ip.options"] = d[20:ihl]
    end = tot if ihl <= tot <= len(d) else len(d)
    return d[ihl:end]


def _ipv6_addr(b):
    return ":".join(b[i:i + 2].hex() for i in range(0, 16, 2))


def _ipv6(p, d):
    if len(d) < 40:
        return None
    v = struct.unpack(">I", d[:4])[0]
    f = p.fields
    p.ver = 6
    f["ipv6.tc"] = ((v >> 20) & 0xFF, 1)
    f["ipv6.flow"] = (v & 0xFFFFF, 3)
    f["ipv6.hlim"] = (d[7], 1)
    p.src, p.dst = _ipv6_addr(d[8:24]), _ipv6_addr(d[24:40])
    nh, rest = d[6], d[40:]
    ext = {}
    for _ in range(8):
        if nh in IPV6_EXT and len(rest) >= 2:
            ln = (rest[1] + 1) * 8
            ext.setdefault(IPV6_EXT[nh], b"")
            ext[IPV6_EXT[nh]] += rest[2:ln]
            nh, rest = rest[0], rest[ln:]
        elif nh == 44 and len(rest) >= 8:  # fragment
            f["ipv6.frag_id"] = (struct.unpack(">I", rest[4:8])[0], 4)
            nh, rest = rest[0], rest[8:]
        elif nh == 51 and len(rest) >= 2:  # AH
            nh, rest = rest[0], rest[(rest[1] + 2) * 4:]
        else:
            break
    for name, data in ext.items():
        f[f"ipv6.{name}"] = data
    p.proto = nh
    return rest


def _transport(p, d):
    f = p.fields
    if p.proto == 6 and len(d) >= 20:
        p.sport, p.dport = struct.unpack(">HH", d[:4])
        off = (d[12] >> 4) * 4
        f["tcp.seq"] = (struct.unpack(">I", d[4:8])[0], 4)
        f["tcp.ack"] = (struct.unpack(">I", d[8:12])[0], 4)
        f["tcp.reserved"] = (d[12] & 0x0F, 1)
        f["tcp.flags"] = (d[13], 1)
        f["tcp.window"] = (struct.unpack(">H", d[14:16])[0], 2)
        f["tcp.urgent"] = (struct.unpack(">H", d[18:20])[0], 2)
        f["tcp.sport"] = (p.sport, 2)
        if 20 < off <= len(d):
            f["tcp.options"] = d[20:off]
        p.payload = d[max(off, 20):]
    elif p.proto == 17 and len(d) >= 8:
        p.sport, p.dport, _ln, ck = struct.unpack(">HHHH", d[:8])
        f["udp.sport"] = (p.sport, 2)
        f["udp.checksum"] = (ck, 2)
        p.payload = d[8:]
    elif p.proto in (1, 58) and len(d) >= 8:
        f["icmp.type"] = (d[0], 1)
        f["icmp.code"] = (d[1], 1)
        f["icmp.id"] = (struct.unpack(">H", d[4:6])[0], 2)
        f["icmp.seq"] = (struct.unpack(">H", d[6:8])[0], 2)
        p.sport = p.dport = d[0]  # type, so echo requests and replies split
        p.payload = d[8:]
    else:
        p.payload = d


def dissect(n, ts, linktype, frame):
    """Return a Packet, or None if the frame holds no IP packet."""
    d = _l3_from_link(linktype, frame)
    if not d:
        return None
    p = Packet(n, ts)
    ver = d[0] >> 4
    rest = _ipv4(p, d) if ver == 4 else _ipv6(p, d) if ver == 6 else None
    if rest is None:
        return None
    _transport(p, rest)
    return p


def packets(path, limit=None):
    """Yield dissected IP packets of a capture (at most `limit`)."""
    n = 0
    for ts, lt, frame in read_frames(path):
        n += 1
        p = dissect(n, ts, lt, frame)
        if p is not None:
            yield p
        if limit and n >= limit:
            return
