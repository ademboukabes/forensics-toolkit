"""Industrial / IoT protocols: detection on any port, Modbus register decoding,
verbose dumps of the other ICS protocols tshark knows.

tshark only dissects Modbus, S7comm or DNP3 on their standard ports; on any
other port the payload shows up as plain "data". The payloads are checked
against each protocol's framing (Modbus MBAP header, TPKT, DNP3 start bytes)
and the matching ports are passed to every tshark call with `-d` (decode as).
"""

from collections import Counter, defaultdict

STANDARD = {"mbtcp": {502}, "tpkt": {102}, "dnp3": {20000}}

# ICS / IoT protocols dumped in verbose when present (tshark filter names)
VERBOSE_PROTOCOLS = ["s7comm", "dnp3", "enip", "cip", "hart_ip", "bacnet", "iec60870_104",
                     "opcua", "mqtt", "coap", "goose", "omron", "pn_io", "knxip"]
VERBOSE_MAX_CHARS = 20 * 1024 * 1024


def _is_mbap(p):
    return len(p) >= 8 and p[2:4] == b"\x00\x00" and int.from_bytes(p[4:6], "big") == len(p) - 6 \
        and p[7] & 0x7F in range(1, 0x2C)


def _is_tpkt(p):
    return len(p) >= 7 and p[0] == 3 and p[1] == 0 and int.from_bytes(p[2:4], "big") == len(p)


def _is_dnp3(p):
    return len(p) >= 10 and p[:2] == b"\x05\x64"


CHECKS = [("mbtcp", _is_mbap), ("tpkt", _is_tpkt), ("dnp3", _is_dnp3)]


def detect_decode_as(pkts, min_hits=3, min_ratio=0.8):
    """Return tshark decode-as rules [(transport, port, protocol)] for ICS
    protocols found on non-standard ports."""
    samples = defaultdict(list)  # (transport, server port) -> payloads
    for p in pkts:
        if p.proto not in (6, 17) or len(p.payload) < 7:
            continue
        port = min(p.sport, p.dport)  # the server side is usually the lower port
        key = ("tcp" if p.proto == 6 else "udp", port)
        if len(samples[key]) < 50:
            samples[key].append(p.payload)
    rules = []
    for (transport, port), payloads in samples.items():
        for proto, check in CHECKS:
            if proto == "tpkt" and transport != "tcp":
                continue
            if port in STANDARD[proto]:
                continue
            hits = sum(1 for pl in payloads if check(pl))
            if hits >= min_hits and hits >= min_ratio * len(payloads):
                rules.append((transport, port, proto))
                break
    return rules


def decode_as_args(rules):
    args = []
    modbus_port = None
    for transport, port, proto in rules:
        args += ["-d", f"{transport}.port=={port},{proto}"]
        if proto == "mbtcp" and modbus_port is None:
            modbus_port = port
    if modbus_port is not None:
        # decode-as alone does not tell tshark which side is the server: queries
        # and responses are then not told apart and register data is not decoded
        args += ["-o", f"mbtcp.tcp.port:{modbus_port}"]
    return args


# ---------------------------------------------------------------------------
# Modbus
# ---------------------------------------------------------------------------

def _values(field):
    out = []
    for v in field.split(","):
        v = v.strip()
        if v:
            try:
                out.append(int(v, 0))
            except ValueError:
                pass
    return out


def modbus_streams(rows):
    """Turn Modbus rows into byte streams.

    rows: (frame, src, dst, sport, dport, unit, func, ref, values) with values
    a list of 16-bit register values. Returns [(label, bytes)].
    """
    writes = defaultdict(list)       # (dst, dport, unit, register) -> values in order
    all_writes = defaultdict(list)   # (dst, dport, unit) -> values in order
    reads = defaultdict(list)        # (src, sport, unit) -> values from read responses
    for _frame, src, dst, sport, dport, unit, func, ref, values in rows:
        if not values:
            continue
        if func in (6, 16):
            if dport < sport:  # request (client -> server)
                writes[(dst, dport, unit, ref)].extend(values)
                all_writes[(dst, dport, unit)].extend(values)
        elif func in (3, 4, 23):
            if sport < dport:  # response (server -> client)
                reads[(src, sport, unit)].extend(values)

    out = []

    def add(label, vals):
        if len(vals) < 3:
            return
        out.append((label + " (16-bit values)", b"".join((v & 0xFFFF).to_bytes(2, "big") for v in vals)))
        out.append((label + " (low bytes)", bytes(v & 0xFF for v in vals)))

    for (dst, port, unit, ref), vals in writes.items():
        add(f"modbus writes {dst}:{port} unit {unit} register {ref}", vals)
    for (dst, port, unit), vals in all_writes.items():
        add(f"modbus writes {dst}:{port} unit {unit} all registers", vals)
    for (src, port, unit), vals in reads.items():
        add(f"modbus read responses {src}:{port} unit {unit}", vals)
    return out


def parse_modbus_tsv(text):
    rows = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 9 or not parts[0].strip().isdigit():
            continue
        frame, src, dst, sport, dport, unit, func, ref, vals = parts[:9]
        try:
            rows.append((int(frame), src, dst, int(sport or 0), int(dport or 0),
                         int(unit or -1), int((func or "0").split(",")[0], 0),
                         int((ref or "-1").split(",")[0], 0), _values(vals)))
        except ValueError:
            continue
    return rows


def modbus(ctx, tshark):
    """Dump Modbus traffic and rebuild what was written to / read from registers."""
    fields = ["frame.number", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "mbtcp.unit_id",
              "modbus.func_code", "modbus.reference_num", "modbus.regval_uint16"]
    args = ["-Y", "modbus", "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a"]
    for f in fields:
        args += ["-e", f]
    _, out = tshark(ctx, "modbus registers", args, "modbus.tsv")
    rows = parse_modbus_tsv(out)
    if not rows:
        return
    funcs = Counter(r[6] for r in rows)
    ctx.note("Modbus: %d PDUs, function codes %s -> modbus.tsv"
             % (len(rows), ", ".join(f"{k}x{v}" for k, v in sorted(funcs.items()))))
    lines = []
    for label, data in modbus_streams(rows):
        ctx.hunt_bytes(data, label)
        shown = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:2000])
        lines.append(f"## {label}\n{shown}\n")
    if lines:
        with open(ctx.path("modbus_registers.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        ctx.note("Modbus register values rebuilt as text per unit / register -> modbus_registers.txt")


def verbose_dumps(ctx, tshark, protos):
    for proto in VERBOSE_PROTOCOLS:
        if proto not in protos:
            continue
        _, out = tshark(ctx, f"{proto} verbose", ["-Y", proto, "-O", proto, "-V"], None, hunt=False)
        out = out[:VERBOSE_MAX_CHARS]
        with open(ctx.path(f"ics_{proto}.txt"), "w", encoding="utf-8") as fh:
            fh.write(out)
        ctx.hunt(out, f"ics_{proto}.txt")
        ctx.note(f"ICS/IoT protocol {proto} present: verbose dissection -> ics_{proto}.txt")
