"""Generic covert channel hunting in captures.

Data hidden "in plain sight" rarely sits where tshark's usual exports look: it
hides in header fields (IP ID, TTL, IPv6 flow label or extension header
options, TCP sequence / window / urgent pointer, ICMP id / seq, UDP source
port...), in a few bytes of a custom protocol buried among normal traffic, or
in timing. No protocol knowledge is assumed:

1. packets are grouped by direction (src, dst, transport), then split into
   sub-groups: per destination port, per payload length and per value of
   low-cardinality payload bytes (a "message type"), so a handful of carrier
   packets hidden among thousands of normal ones get their own group;
2. in every group, each header field that varies is turned into byte streams
   (full values, low byte, lowest bit, two-valued fields as bits) and each
   payload into its varying columns;
3. streams are rebuilt in arrival order and sorted by every "counter" field
   (distinct values: ICMP seq, message id, ...), since carriers are often sent
   out of order;
4. every stream goes through the flag hunter (XOR and encodings included) and
   the text-like ones are written to covert_channels.txt for a human eye.
"""

import time
from collections import defaultdict

from network import pcapreader

MIN_PACKETS = 6           # smaller groups cannot carry a meaningful message
MAX_PACKETS = 300_000     # packets read from the capture
MAX_GROUPS = 60           # direction groups analysed (largest first)
MAX_SUBGROUPS = 24        # sub-groups per direction group
MAX_ORDERS = 3            # counter fields used to re-sort a group
HEAD_COLUMNS = 24         # payload bytes looked at for "message type" / counters
WINDOW_COLUMNS = 48       # payload bytes searched for text-like column windows
MAX_WINDOW = 8            # widest column window (bytes per packet)
MAX_REPORTED = 400        # text-like candidates written to covert_channels.txt
MIN_REPORTED_LEN = 10     # shorter text-like streams are mostly chance
TIME_BUDGET = 120         # seconds


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def printable_ratio(b):
    if not b:
        return 0.0
    return 1 - len(b.translate(None, PRINTABLE)) / len(b)


PRINTABLE = bytes(list(range(32, 127)) + [9, 10, 13])


def bits_to_bytes(bits, lsb_first=False):
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        chunk = bits[i:i + 8]
        if lsb_first:
            chunk = chunk[::-1]
        v = 0
        for b in chunk:
            v = (v << 1) | b
        out.append(v)
    return bytes(out)


def is_counter_like(values):
    """Constant step (+1, +k...): a sequence number, not data."""
    if len(values) < 3:
        return False
    steps = {(values[i + 1] - values[i]) for i in range(len(values) - 1)}
    return len(steps) == 1


def int_streams(name, series):
    """Byte streams from an integer header field series [(value, width)]."""
    vals = [v for v, _ in series]
    width = series[0][1]
    out = []
    if len(set(vals)) <= 1:
        return out
    if not is_counter_like(vals):
        out.append((f"{name}", b"".join(v.to_bytes(width, "big") for v in vals)))
        if width > 1:
            out.append((f"{name} low byte", bytes(v & 0xFF for v in vals)))
            out.append((f"{name} high byte", bytes((v >> (8 * (width - 1))) & 0xFF for v in vals)))
    distinct = sorted(set(vals))
    bitsets = []
    if len(distinct) == 2:
        lo = distinct[0]
        bitsets.append((f"{name} two values as bits", [0 if v == lo else 1 for v in vals]))
    lsb = [v & 1 for v in vals]
    if 0 < sum(lsb) < len(lsb) and len(distinct) > 2:
        bitsets.append((f"{name} lowest bit", lsb))
    for label, bits in bitsets:
        if len(bits) >= 16:
            inv = [1 - b for b in bits]
            out.append((label, bits_to_bytes(bits)))
            out.append((label + " inverted", bits_to_bytes(inv)))
            out.append((label + " lsb-first", bits_to_bytes(bits, lsb_first=True)))
    return out


def bytes_streams(name, items):
    """Byte streams from a variable-length field series [bytes]."""
    items = [b for b in items if b]
    if len(items) < MIN_PACKETS or len(set(items)) <= 1:
        return []
    out = [(f"{name} concatenated", b"".join(items))]
    m = min(len(b) for b in items)
    if m:
        cols = [i for i in range(m) if len({b[i] for b in items}) > 1]
        if cols and len(cols) < m:
            out.append((f"{name} varying bytes {cols[0]}..{cols[-1]}" if len(cols) > 1
                        else f"{name} byte {cols[0]}",
                        b"".join(bytes(b[i] for i in cols) for b in items)))
        out += column_windows(name, items, set(cols), min(m, WINDOW_COLUMNS))
    return out


def column_windows(name, items, varying, limit):
    """A few bytes per packet at a fixed offset, among other varying bytes
    (ids, checksums, noise): keep, for each start column, the widest window of
    varying columns whose concatenation across packets reads as text."""
    out, last_end = [], -1
    for start in range(limit):
        if start not in varying:
            continue
        best = None
        for w in range(1, MAX_WINDOW + 1):
            end = start + w
            if end > limit or (end - 1) not in varying:
                break
            stream = b"".join(b[start:end] for b in items)
            if printable_ratio(stream) >= 0.9:
                best = (end, stream)
        if best and best[0] > last_end:
            last_end = best[0]
            out.append((f"{name}[{start}:{best[0]}] per packet", best[1], set(range(start, best[0]))))
    return out


def timing_streams(pkts):
    """Inter-arrival times with two clearly separated clusters -> bits."""
    ts = [p.ts for p in pkts]
    if len(ts) < 17 or not any(ts):
        return []
    deltas = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]
    lo, hi = min(deltas), max(deltas)
    if hi <= 0 or hi - lo < 1e-4:
        return []
    mid = (lo + hi) / 2
    low = [d for d in deltas if d < mid]
    high = [d for d in deltas if d >= mid]
    if len(low) < 4 or len(high) < 4:
        return []
    spread = max(max(low) - min(low), max(high) - min(high))
    if (min(high) - max(low)) < 2 * spread:  # not two clean clusters
        return []
    bits = [0 if d < mid else 1 for d in deltas]
    return [("inter-arrival time as bits", bits_to_bytes(bits)),
            ("inter-arrival time as bits inverted", bits_to_bytes([1 - b for b in bits]))]


# ---------------------------------------------------------------------------
# grouping
# ---------------------------------------------------------------------------

def subgroups(pkts):
    """Yield (label, packets) sub-groups of one direction group."""
    yield "all", pkts
    seen = {tuple(p.n for p in pkts)}

    def emit(label, group):
        key = tuple(p.n for p in group)
        if len(group) >= MIN_PACKETS and key not in seen:
            seen.add(key)
            return label, group
        return None

    by_port = defaultdict(list)
    for p in pkts:
        by_port[p.dport].append(p)
    if len(by_port) > 1:
        for port, g in sorted(by_port.items(), key=lambda kv: -len(kv[1]))[:8]:
            r = emit(f"dport {port}", g)
            if r:
                yield r
    by_len = defaultdict(list)
    for p in pkts:
        by_len[len(p.payload)].append(p)
    if len(by_len) > 1:
        for ln, g in sorted(by_len.items(), key=lambda kv: -len(kv[1]))[:6]:
            r = emit(f"payload length {ln}", g)
            if r:
                yield r
    # "message type" bytes: few distinct values; minority values are the interesting ones
    total = len(pkts)
    for col in range(HEAD_COLUMNS):
        vals = defaultdict(list)
        for p in pkts:
            if len(p.payload) > col:
                vals[p.payload[col]].append(p)
        if not 2 <= len(vals) <= 8:
            continue
        for v, g in vals.items():
            if len(g) <= total * 0.6:
                r = emit(f"payload[{col}] == 0x{v:02x}", g)
                if r:
                    yield r


def _dense(vals):
    """Counters and message ids are dense: n distinct values over a small range."""
    return max(vals) - min(vals) < 4 * len(vals)


def counters(pkts):
    """Fields that look like a message counter: all distinct, dense, not already in order."""
    out = []
    names = [n for n, v in pkts[0].fields.items() if isinstance(v, tuple)]
    for name in names:
        vals = [p.fields.get(name, (None,))[0] for p in pkts]
        if None in vals or len(set(vals)) != len(vals) or not _dense(vals):
            continue
        if vals == sorted(vals):
            continue  # arrival order already
        out.append((name, lambda p, n=name: p.fields[n][0], set()))
    for col in range(HEAD_COLUMNS):
        if not all(len(p.payload) > col for p in pkts):
            continue
        vals = [p.payload[col] for p in pkts]
        if len(set(vals)) == len(vals) and _dense(vals) and vals != sorted(vals):
            out.append((f"payload[{col}]", lambda p, c=col: p.payload[c], {col}))
    # 16-bit big-endian counters in the payload head
    for col in range(HEAD_COLUMNS - 1):
        if not all(len(p.payload) > col + 1 for p in pkts):
            continue
        vals = [int.from_bytes(p.payload[col:col + 2], "big") for p in pkts]
        if len(set(vals)) == len(vals) and _dense(vals) and vals != sorted(vals):
            out.append((f"payload[{col}:{col + 2}]", lambda p, c=col: p.payload[c:c + 2], {col, col + 1}))
    return out[:MAX_ORDERS]


def group_streams(pkts):
    """All candidate streams of one (sub)group, in arrival order."""
    out = []
    names = set()
    for p in pkts:
        names.update(p.fields)
    for name in sorted(names):
        series = [p.fields.get(name) for p in pkts]
        if any(s is None for s in series):
            continue
        if isinstance(series[0], tuple):
            out += int_streams(name, series)
        else:
            out += bytes_streams(name, series)
    out += bytes_streams("payload", [p.payload for p in pkts])
    out += timing_streams(pkts)
    return out


# ---------------------------------------------------------------------------
# main entry
# ---------------------------------------------------------------------------

def analyse(ctx, path=None):
    """Hunt covert channels; returns the list of packets (for other analyses)."""
    path = path or ctx.target
    start = time.time()
    pkts = []
    try:
        for p in pcapreader.packets(path, limit=MAX_PACKETS):
            pkts.append(p)
    except (OSError, ValueError, IndexError) as e:
        ctx.note(f"covert channels: capture reader stopped early ({e})")
    if not pkts:
        return pkts
    if len(pkts) >= MAX_PACKETS:
        ctx.note(f"covert channels: only the first {MAX_PACKETS} packets analysed")

    anomalies(ctx, pkts)

    groups = defaultdict(list)
    for p in pkts:
        groups[(p.src, p.dst, p.proto_name)].append(p)
    ranked = sorted((g for g in groups.values() if len(g) >= MIN_PACKETS), key=len, reverse=True)

    reported = []
    hunted = 0
    timed_out = False
    for g in ranked[:MAX_GROUPS]:
        p0 = g[0]
        gname = f"{p0.src} > {p0.dst} {p0.proto_name}"
        for i, (sub, pk) in enumerate(subgroups(g)):
            if i >= MAX_SUBGROUPS:
                break
            orders = [("arrival", pk, set())] + [(f"sorted by {n}", sorted(pk, key=k), cols)
                                                  for n, k, cols in counters(pk)]
            for oname, opk, ocols in orders:
                for label, data, *wcols in group_streams(opk):
                    if len(data) < 6:
                        continue
                    if wcols and ocols & wcols[0]:
                        continue  # a payload window is never sorted by its own bytes
                    src = f"covert: {gname} [{sub}] {label} ({oname})"
                    before = len(ctx.flags)
                    ctx.hunt_bytes(data, src)
                    hunted += 1
                    r = printable_ratio(data)
                    if len(ctx.flags) > before or (r >= 0.8 and len(data) >= MIN_REPORTED_LEN):
                        reported.append((len(ctx.flags) > before, r, src, data))
            if time.time() - start > TIME_BUDGET:
                timed_out = True
                break
        if timed_out:
            ctx.note(f"covert channels: time budget ({TIME_BUDGET}s) reached, remaining groups skipped")
            break

    write_report(ctx, reported, hunted, len(pkts))
    return pkts


def write_report(ctx, reported, hunted, npk):
    reported.sort(key=lambda r: (not r[0], -r[1], -len(r[3])))
    seen, lines = set(), []
    for has_flag, ratio, src, data in reported:
        if data in seen:
            continue
        seen.add(data)
        txt = data.decode("latin-1")
        shown = "".join(c if 32 <= ord(c) < 127 else "." for c in txt[:600])
        lines.append(f"## {'FLAG ' if has_flag else ''}{src}  printable={ratio:.2f} len={len(data)}\n{shown}\n")
        if len(lines) >= MAX_REPORTED:
            break
    with open(ctx.path("covert_channels.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"# {hunted} candidate streams from {npk} packets; text-like ones below, best first\n\n")
        fh.write("\n".join(lines))
    if lines:
        ctx.note(f"covert channels: {len(lines)} text-like stream(s) rebuilt from header fields / "
                 "payload columns / timing -> covert_channels.txt")


def anomalies(ctx, pkts):
    """Notes on header features normal traffic rarely uses."""
    counts = defaultdict(int)
    for p in pkts:
        f = p.fields
        if "ip.options" in f:
            counts["IPv4 options"] += 1
        for ext in ("ipv6.hbh", "ipv6.dstopts", "ipv6.routing"):
            if ext in f:
                counts[f"IPv6 {ext[5:]} extension header"] += 1
        if f.get("ipv6.flow", (0,))[0]:
            counts["IPv6 non-zero flow label"] += 1
        if f.get("tcp.reserved", (0,))[0]:
            counts["TCP reserved bits set"] += 1
        if f.get("tcp.urgent", (0,))[0] and not f.get("tcp.flags", (0,))[0] & 0x20:
            counts["TCP urgent pointer without URG flag"] += 1
        if p.proto in (1, 58) and len(p.payload) > 64:
            counts["ICMP with a large payload"] += 1
    for what, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        ctx.note(f"Unusual: {what} in {n} packet(s)")

