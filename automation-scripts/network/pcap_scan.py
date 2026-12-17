#!/usr/bin/env python3
"""PCAP / PCAPNG triage with tshark.

- Capture info, protocol hierarchy, conversations, endpoints.
- HTTP requests (with auth headers and POST bodies), DNS queries, TLS SNI.
- Clear-text credentials (tshark credentials tap + FTP/Telnet/SMTP/POP/IMAP).
- Exported objects (HTTP, SMB, FTP-DATA, TFTP, IMF, DICOM).
- Follows TCP streams, extracts ICMP payloads (exfiltration).
- Decodes USB HID keyboard captures into typed text.
- Repairs corrupted captures (bad header, broken blocks, truncated) with pcapfix first.
- Covert channels: header fields, payload columns and timing of every packet
  group rebuilt into byte streams and hunted (see covert.py).
- ICS / IoT: Modbus, S7comm, DNP3 detected on any port (decode as), Modbus
  register values rebuilt as text, verbose dumps of the ICS protocols present.
"""

import argparse
import base64
import binascii
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.secrets import STORE  # noqa: E402
from common.utils import (add_common_args, context_from_args, hunt_dir,  # noqa: E402
                          safe_name, warn, which)
from network import covert, ics, streams  # noqa: E402

EXPORT_PROTOCOLS = ["http", "smb", "ftp-data", "tftp", "imf", "dicom"]
FOLLOW_BATCH = 20

# USB HID keyboard usage IDs -> (normal, shifted)
HID_KEYS = {i: (chr(ord("a") + i - 4), chr(ord("A") + i - 4)) for i in range(4, 30)}
HID_KEYS.update({
    30: ("1", "!"), 31: ("2", "@"), 32: ("3", "#"), 33: ("4", "$"), 34: ("5", "%"),
    35: ("6", "^"), 36: ("7", "&"), 37: ("8", "*"), 38: ("9", "("), 39: ("0", ")"),
    40: ("\n", "\n"), 41: ("[ESC]", "[ESC]"), 42: ("[BKSP]", "[BKSP]"), 43: ("\t", "\t"),
    44: (" ", " "), 45: ("-", "_"), 46: ("=", "+"), 47: ("[", "{"), 48: ("]", "}"),
    49: ("\\", "|"), 50: ("#", "~"), 51: (";", ":"), 52: ("'", '"'), 53: ("`", "~"),
    54: (",", "<"), 55: (".", ">"), 56: ("/", "?"), 57: ("[CAPS]", "[CAPS]"),
    79: ("[RIGHT]", "[RIGHT]"), 80: ("[LEFT]", "[LEFT]"), 81: ("[DOWN]", "[DOWN]"),
    82: ("[UP]", "[UP]"), 76: ("[DEL]", "[DEL]"),
})
HID_KEYS.update({58 + i: (f"[F{i + 1}]", f"[F{i + 1}]") for i in range(12)})


def tshark(ctx, label, args, outfile, **kw):
    decode_as = getattr(ctx, "decode_as", [])
    tls = getattr(ctx, "tls_opts", [])
    return ctx.run(label, ["tshark", "-n", "-r", ctx.target, *decode_as, *tls, *args], outfile, **kw)


def tls_setup(ctx):
    """Give tshark the TLS secrets found so far in the run (key log lines,
    RSA private keys). True when there is at least one."""
    kdir = os.path.join(ctx.outdir, "tls_keys")
    keylog = STORE.keylog_file(kdir)
    pems = STORE.privkey_files(kdir)
    opts = []
    if keylog:
        opts += ["-o", f"tls.keylog_file:{keylog}"]
    for pem in pems:
        opts += ["-o", f'uat:rsa_keys:"{pem}",""']
    ctx.tls_opts = opts
    return bool(opts)


def follow_tls(ctx, max_streams=50):
    """Decrypted TLS streams (needs tls_setup)."""
    _, out = tshark(ctx, "tls stream ids", ["-Y", "tls.app_data", "-T", "fields", "-e", "tcp.stream"],
                    None, hunt=False)
    ids = sorted({int(x) for x in out.split() if x.isdigit()})[:max_streams]
    for i in range(0, len(ids), FOLLOW_BATCH):
        batch = ids[i:i + FOLLOW_BATCH]
        args = ["-q"]
        for sid in batch:
            args += ["-z", f"follow,tls,ascii,{sid}"]
        tshark(ctx, f"follow tls {batch[0]}-{batch[-1]}", args,
               f"streams/tls_{batch[0]:05d}-{batch[-1]:05d}.txt")
    if ids:
        ctx.note(f"{len(ids)} TLS stream(s) decrypted -> streams/tls_*.txt")


def tls_retry(ctx):
    """Second pass on a TLS capture once keys were found elsewhere in the run."""
    if not tls_setup(ctx):
        return False
    repair(ctx)
    ctx.note("TLS secrets found elsewhere in the run: decrypting the capture")
    overview(ctx)
    application_layer(ctx)
    credentials(ctx)
    export_objects(ctx)
    follow_tls(ctx)
    ctx.write_summary()
    return True


def fields(ctx, label, display_filter, field_list, outfile):
    args = ["-Y", display_filter, "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a"]
    for f in field_list:
        args += ["-e", f]
    return tshark(ctx, label, args, outfile)


def overview(ctx):
    ctx.run("capinfos", ["capinfos", ctx.target], "capinfos.txt", hunt=False)
    _, phs = tshark(ctx, "protocol hierarchy", ["-q", "-z", "io,phs"], "protocol_hierarchy.txt", hunt=False)
    tshark(ctx, "tcp conversations", ["-q", "-z", "conv,tcp"], "conversations_tcp.txt", hunt=False)
    tshark(ctx, "udp conversations", ["-q", "-z", "conv,udp"], "conversations_udp.txt", hunt=False)
    tshark(ctx, "ip endpoints", ["-q", "-z", "endpoints,ip"], "endpoints_ip.txt", hunt=False)
    protos = sorted(set(re.findall(r"^\s*([a-z0-9_.\-]+)\s+frames:", phs, re.M)))
    if protos:
        ctx.note("Protocols: " + ", ".join(protos))
    return set(protos)


def application_layer(ctx):
    fields(ctx, "http requests", "http.request",
           ["frame.number", "ip.src", "ip.dst", "http.host", "http.request.method",
            "http.request.uri", "http.user_agent", "http.authorization", "http.cookie",
            "http.file_data"], "http_requests.tsv")
    fields(ctx, "http responses", "http.response",
           ["frame.number", "ip.src", "http.response.code", "http.content_type",
            "http.content_length_header", "http.server"], "http_responses.tsv")
    _, dns = fields(ctx, "dns queries", "dns.flags.response == 0",
                    ["frame.number", "ip.src", "dns.qry.name", "dns.qry.type"], "dns_queries.tsv")
    fields(ctx, "dns answers", "dns.flags.response == 1",
           ["dns.qry.name", "dns.a", "dns.aaaa", "dns.cname", "dns.txt"], "dns_answers.tsv")
    fields(ctx, "tls sni", "tls.handshake.extensions_server_name",
           ["ip.dst", "tls.handshake.extensions_server_name"], "tls_sni.tsv")
    dns_exfil_hint(ctx, dns)


def dns_exfil_hint(ctx, dns_tsv):
    """Rebuild data hidden in subdomain labels (classic DNS exfiltration).

    Queries are grouped by parent domain (everything after the first label);
    a parent with many distinct, long-ish first labels is reported and the
    labels are concatenated in capture order (the flag hunter then tries
    hex / base32 / base64 on the result).
    """
    by_parent = {}
    for line in dns_tsv.splitlines():
        parts = line.split("\t")
        if len(parts) < 3 or not parts[0].isdigit() or not parts[2]:
            continue
        for name in parts[2].split(","):
            labels = name.rstrip(".").split(".")
            if len(labels) < 3:
                continue
            by_parent.setdefault(".".join(labels[1:]), []).append(labels[0])
    for parent, subs in by_parent.items():
        uniq = list(dict.fromkeys(subs))  # keep order, drop retransmissions
        avg = sum(map(len, uniq)) / len(uniq)
        if len(uniq) < 4 or avg < 6:
            continue
        joined = "".join(uniq)
        fname = f"dns_exfil_{safe_name(parent)}.txt"
        with open(ctx.path(fname), "w") as fh:
            fh.write("\n".join(uniq) + "\n\n" + joined + "\n")
        ctx.note(f"Possible DNS exfiltration via *.{parent}: {len(uniq)} distinct labels -> {fname}")
        ctx.hunt(joined, fname)


def credentials(ctx):
    tshark(ctx, "credentials tap", ["-q", "-z", "credentials"], "credentials.txt")
    fields(ctx, "clear-text auth",
           'ftp.request.command == "USER" || ftp.request.command == "PASS" || '
           'pop.request.command == "USER" || pop.request.command == "PASS" || '
           'imap.request contains "LOGIN" || smtp.req.command == "AUTH" || smtp.auth.username || '
           'http.authorization || telnet.data',
           ["frame.number", "ip.src", "ip.dst", "ftp.request.command", "ftp.request.arg",
            "pop.request.parameter", "imap.request", "smtp.auth.username", "smtp.auth.password",
            "http.authorization", "telnet.data"], "cleartext_auth.tsv")
    _, http_auth = fields(ctx, "http auth", "http.authorization",
                          ["ip.src", "http.host", "http.authorization"], "http_auth.tsv")
    decoded = set()
    for line in http_auth.splitlines():
        m = re.search(r"Basic\s+([A-Za-z0-9+/=]+)", line)
        if m:
            try:
                decoded.add(base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("latin-1"))
            except (binascii.Error, ValueError):
                pass
    for cred in sorted(decoded):
        ctx.note(f"HTTP Basic credentials: {cred}")
        STORE.harvest(f"HTTP Basic credentials: {cred}", f"{os.path.basename(ctx.target)}: http_auth.tsv")
    fields(ctx, "ntlm", "ntlmssp.messagetype == 0x00000003",
           ["ntlmssp.auth.domain", "ntlmssp.auth.username", "ntlmssp.auth.hostname"], "ntlm_auth.tsv")
    fields(ctx, "kerberos", "kerberos.CNameString",
           ["ip.src", "kerberos.CNameString", "kerberos.realm", "kerberos.cipher"], "kerberos.tsv")


def export_objects(ctx):
    if not ctx.extract:
        return
    for proto in EXPORT_PROTOCOLS:
        d = ctx.subdir(f"objects/{proto}")
        tshark(ctx, f"export {proto}", ["-q", "--export-objects", f"{proto},{d}"], None, hunt=False)
        if not os.listdir(d):
            os.rmdir(d)
    if os.path.isdir(os.path.join(ctx.outdir, "objects")):
        hunt_dir(ctx, os.path.join(ctx.outdir, "objects"), "exported objects")


def follow_streams(ctx, max_streams):
    _, out = tshark(ctx, "tcp stream ids", ["-T", "fields", "-e", "tcp.stream"], None, hunt=False)
    ids = sorted({int(x) for x in out.split() if x.isdigit()})
    if not ids:
        return
    if len(ids) > max_streams:
        warn(f"{len(ids)} TCP streams, following the first {max_streams} (--streams to change)")
        ids = ids[:max_streams]
    for i in range(0, len(ids), FOLLOW_BATCH):
        batch = ids[i:i + FOLLOW_BATCH]
        args = ["-q"]
        for s in batch:
            args += ["-z", f"follow,tcp,ascii,{s}"]
        tshark(ctx, f"follow tcp {batch[0]}-{batch[-1]}", args,
               f"streams/tcp_{batch[0]:05d}-{batch[-1]:05d}.txt")
    ctx.note(f"{len(ids)} TCP stream(s) followed -> streams/")


def icmp_payloads(ctx, protos):
    if "icmp" not in protos:
        return
    _, out = fields(ctx, "icmp payloads", "icmp.type == 8 && data.data", ["data.data"], "icmp_payloads.tsv")
    raw = b""
    for line in out.splitlines():
        line = line.strip().replace(":", "")
        try:
            raw += bytes.fromhex(line)
        except ValueError:
            pass
    if raw:
        with open(ctx.path("icmp_payloads.bin"), "wb") as fh:
            fh.write(raw)
        ctx.note(f"ICMP echo payloads concatenated ({len(raw)} bytes) -> icmp_payloads.bin")
        ctx.hunt_path(ctx.path("icmp_payloads.bin"), "icmp_payloads.bin")


def decode_hid_keyboard(reports):
    """Turn 8-byte HID keyboard reports into text."""
    out = []
    caps = False
    prev = set()
    for rep in reports:
        if len(rep) < 8:
            continue
        if len(rep) > 8:  # some captures prepend a report id
            rep = rep[-8:]
        mod = rep[0]
        shift = bool(mod & 0x22)
        keys = {k for k in rep[2:8] if k}
        for k in sorted(keys - prev):  # only newly pressed keys
            if k == 57:
                caps = not caps
                continue
            if k not in HID_KEYS:
                out.append(f"[0x{k:02x}]")
                continue
            ch = HID_KEYS[k][1 if shift else 0]
            if caps and len(ch) == 1 and ch.isalpha():
                ch = ch.swapcase()
            if ch == "[BKSP]" and out and len(out[-1]) == 1:
                out.pop()
                continue
            out.append(ch)
        prev = keys
    return "".join(out)


def usb_keyboard(ctx, protos):
    if not any(p.startswith("usb") for p in protos):
        return
    _, out = tshark(ctx, "usb hid data", ["-T", "fields", "-e", "usbhid.data", "-e", "usb.capdata"],
                    "usb_raw.tsv", hunt=False)
    reports = []
    for line in out.splitlines():
        val = next((v for v in line.split("\t") if v.strip()), "")
        val = val.replace(":", "").strip()
        if len(val) in (16, 18):
            try:
                reports.append(bytes.fromhex(val))
            except ValueError:
                pass
    if not reports:
        ctx.note("USB traffic present but no 8-byte keyboard reports (mouse? storage? check usb_raw.tsv)")
        return
    text = decode_hid_keyboard(reports)
    with open(ctx.path("usb_keyboard.txt"), "w") as fh:
        fh.write(text + "\n")
    ctx.note(f"USB keyboard decoded ({len(reports)} reports) -> usb_keyboard.txt")
    ctx.hunt(text, "usb_keyboard.txt")


PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
PCAPNG_BOM = (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d")  # byte-order magic, offset 8 of the SHB


def looks_pcapng(path, head):
    return (head[:4] == PCAPNG_SHB or head[8:12] in PCAPNG_BOM
            or path.lower().endswith(".pcapng") or PCAPNG_SHB in head[:4096])


def capture_ok(ctx, path, label):
    """True if capinfos reads the whole capture without error and finds packets."""
    rc, out = ctx.run(label, ["capinfos", "-c", "-M", path], None, hunt=False)
    if rc is None:  # capinfos missing: trust the magic
        return True
    m = re.search(r"Number of packets:\s*(\d+)", out)
    return rc == 0 and bool(m) and int(m.group(1)) > 0


def repair(ctx):
    """Run pcapfix on a damaged capture and switch the analysis to the fixed file.

    Damaged = unknown magic, or capinfos fails (broken blocks, truncated file).
    """
    with open(ctx.target, "rb") as fh:
        head = fh.read(4096)
    valid_magic = head[:4] in PCAP_MAGICS or head[:4] == PCAPNG_SHB
    if valid_magic and capture_ok(ctx, ctx.target, "capinfos check"):
        return
    ctx.note("Capture looks damaged " + ("(unknown magic)" if not valid_magic else "(capinfos error)")
             + ": trying pcapfix")
    if not which("pcapfix"):
        ctx.tools["pcapfix"] = "missing (pcapfix)"
        warn("pcapfix not installed (apt install pcapfix): analysing the damaged file as is")
        return
    modes = [["-n"], []] if looks_pcapng(ctx.target, head) else [[], ["-n"]]
    for mode in modes:
        fixed = ctx.path("fixed_" + safe_name(os.path.basename(ctx.target)))
        if os.path.exists(fixed):
            os.remove(fixed)
        label = "pcapfix" + (" -n (pcapng)" if mode else " (pcap)")
        ctx.run(label, ["pcapfix", *mode, "-o", fixed, ctx.target], label.replace(" ", "_") + ".txt",
                hunt=False)
        if os.path.isfile(fixed) and capture_ok(ctx, fixed, "capinfos check (fixed)"):
            ctx.note(f"Capture repaired by {label} -> {os.path.basename(fixed)}: analysing the fixed file")
            ctx.artifact(fixed, "repaired capture")
            ctx.hunt_path(ctx.target, "raw original capture")
            ctx.target = fixed
            return
    ctx.note("pcapfix could not repair the capture: analysing it as is (see pcapfix_*.txt)")


def scan(ctx, max_streams=200):
    if not which("tshark"):
        warn("tshark not installed: only the raw flag hunt will run (apt install tshark / brew install wireshark)")
        ctx.tools["tshark"] = "missing (tshark)"
        covert.analyse(ctx)  # pure Python, no tshark needed
        ctx.hunt_path(ctx.target, "raw pcap")
        return ctx.write_summary()
    repair(ctx)
    pkts = covert.analyse(ctx)
    if ctx.extract:
        streams.extract(ctx, pkts)
    rules = ics.detect_decode_as(pkts)
    del pkts
    if rules:
        ctx.decode_as = ics.decode_as_args(rules)
        ctx.note("Protocol on a non-standard port, decoded as: "
                 + ", ".join(f"{t.upper()} {port} -> {proto}" for t, port, proto in rules))
    keys = tls_setup(ctx)
    protos = overview(ctx)
    if "tls" in protos:
        if keys:
            ctx.note("TLS traffic: decrypting with the key log / private keys found in the run")
        else:
            ctx.note("TLS traffic and no key yet: a key log (SSLKEYLOGFILE) or RSA key found later "
                     "in this run is used automatically")
            ctx.locked.append("tls")
    if protos & {"mbtcp", "modbus"}:
        ics.modbus(ctx, tshark)
    ics.verbose_dumps(ctx, tshark, protos)
    application_layer(ctx)
    credentials(ctx)
    export_objects(ctx)
    follow_streams(ctx, max_streams)
    if keys and "tls" in protos:
        follow_tls(ctx)
    icmp_payloads(ctx, protos)
    usb_keyboard(ctx, protos)
    ctx.hunt_path(ctx.target, "raw pcap")
    return ctx.write_summary()


def main(argv=None):
    ap = argparse.ArgumentParser(description="PCAP triage (tshark)")
    ap.add_argument("target")
    ap.add_argument("--streams", type=int, default=200, help="max TCP streams to follow (default 200)")
    add_common_args(ap)
    args = ap.parse_args(argv)
    if not os.path.isfile(args.target):
        ap.error(f"not a file: {args.target}")
    scan(context_from_args(args, args.target, "network"), args.streams)


if __name__ == "__main__":
    main()
