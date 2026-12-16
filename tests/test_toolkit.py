"""Unit tests for the pure-Python parts (no external tool needed).

Run: python -m unittest discover -s tests -v
"""

import base64
import codecs
import os
import re
import struct
import sys
import tempfile
import unittest
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "automation-scripts"))
sys.path.insert(0, ROOT)

from archive import archive_scan  # noqa: E402
from common import utils  # noqa: E402
from memory import memory_scan  # noqa: E402
from network import covert, ics, pcap_scan, pcapreader  # noqa: E402
from steganography import stego_scan  # noqa: E402

import forensic  # noqa: E402

FLAG = "flag{s0m3_h1dd3n_th1ng}"


def make_png(width=4, height=4, trailing=b""):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + b"\x10\x20\x30" * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"") + trailing)


class FlagHunt(unittest.TestCase):
    def setUp(self):
        self.re, self.reb = utils.build_flag_regex()

    def flags(self, text):
        return {(f["flag"], f["encoding"]) for f in utils.hunt_text(text, self.re, "t")}

    def test_plain(self):
        self.assertIn((FLAG, "plain"), self.flags(f"junk {FLAG} junk"))

    def test_default_prefixes_include_shellmates(self):
        self.assertIn(("shellmates{bsides_algiers}", "plain"), self.flags("x shellmates{bsides_algiers} y"))

    def test_case_insensitive_prefix(self):
        self.assertIn(("CTF{abc}", "plain"), self.flags("xx CTF{abc} yy"))

    def test_rot13(self):
        self.assertIn((FLAG, "rot13"), self.flags(codecs.encode(FLAG, "rot13")))

    def test_reversed(self):
        self.assertIn((FLAG, "reversed"), self.flags(FLAG[::-1]))

    def test_base64(self):
        self.assertIn((FLAG, "base64"), self.flags("data=" + base64.b64encode(FLAG.encode()).decode()))

    def test_hex(self):
        self.assertIn((FLAG, "hex"), self.flags(FLAG.encode().hex()))

    def test_base32(self):
        self.assertIn((FLAG, "base32"), self.flags(base64.b32encode(FLAG.encode()).decode()))

    def test_double_base64(self):
        once = base64.b64encode(FLAG.encode())
        twice = base64.b64encode(once).decode()
        self.assertIn((FLAG, "base64>base64"), self.flags(twice))

    def test_custom_prefix_and_regex(self):
        r, _ = utils.build_flag_regex(prefixes=["shellmates"])
        self.assertTrue(utils.hunt_text("shellmates{ok}", r, "t"))
        self.assertFalse(utils.hunt_text("flag{nope}", r, "t"))
        r, _ = utils.build_flag_regex(custom_regex=r"SECRET-\d{4}")
        self.assertEqual(utils.hunt_text("SECRET-1337", r, "t")[0]["flag"], "SECRET-1337")

    def test_hunt_file_ascii_utf16_and_chunk_boundary(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(os.urandom(100) + b"A" * 30 + FLAG.encode() + b"\x00" * 50)
            fh.write(("CTF{wide_one}").encode("utf-16le"))
            path = fh.name
        try:
            # tiny chunks force the flag to straddle chunk boundaries
            res = {(f["flag"], f["encoding"]) for f in utils.hunt_file(path, self.reb, chunk_size=7)}
            self.assertIn((FLAG, "ascii"), res)
            self.assertIn(("CTF{wide_one}", "utf-16le"), res)
        finally:
            os.unlink(path)


def xor(data, key):
    return bytes(b ^ key for b in data)


class XorHunt(unittest.TestCase):
    def setUp(self):
        self.re, self.reb = utils.build_flag_regex()
        self.needles = utils.xor_needles(utils.DEFAULT_PREFIXES)

    def flags(self, text):
        return {(f["flag"], f["encoding"]) for f in
                utils.hunt_text(text, self.re, "t", needles=self.needles)}

    def test_single_byte_xor_in_text(self):
        blob = xor(FLAG.encode(), 0x37).decode("latin-1")
        self.assertIn((FLAG, "xor(0x37)"), self.flags("junk " + blob + " junk"))

    def test_uppercase_prefix_under_xor(self):
        flag = "FLAG{UPPER_case}"
        self.assertIn((flag, "xor(0x11)"), self.flags(xor(flag.encode(), 0x11).decode("latin-1")))

    def test_hex_then_xor_then_base64(self):
        layer = xor(base64.b64encode(FLAG.encode()), 0x42).hex()
        self.assertIn((FLAG, "hex>xor(0x42)>base64"), self.flags(f"payload: {layer}\n"))

    def test_layer_found_after_many_binary_hex_blobs(self):
        # hex blobs also match the base64 alphabet: they must not exhaust the XOR budget
        layer = xor(base64.b64encode(FLAG.encode()), 0x42).hex()
        noise = [f"id={os.urandom(8).hex()} data={os.urandom(24).hex()}" for _ in range(200)]
        noise.insert(150, f"id={os.urandom(8).hex()} data={layer}")
        self.assertIn(FLAG, {f for f, _ in self.flags("\n".join(noise))})

    def test_base64_then_xor(self):
        layer = base64.b64encode(xor(b"note: " + FLAG.encode() + b" end", 0x99)).decode()
        found = {f for f, _ in self.flags(layer)}
        self.assertIn(FLAG, found)

    def test_xor_chance_prefix_match_is_rejected(self):
        # "ctf{" XORed, then binary garbage up to a "}": not a flag
        junk = bytes([0x01, 0x9C, 0x98, 0x12, 0xF4])
        data = xor(b"ctf{", 0x52) + xor(junk, 0x52) + xor(b"}", 0x52)
        res = utils.xor_known_prefix(data, self.needles, self.reb)
        self.assertEqual(res, [])

    def test_hunt_file_xor_across_chunks(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(os.urandom(5000) + xor(FLAG.encode(), 0xA5) + os.urandom(5000))
        self.addCleanup(os.unlink, fh.name)
        res = utils.hunt_file(fh.name, self.reb, chunk_size=4999, needles=self.needles)
        self.assertIn((FLAG, "xor(0xa5)"), {(f["flag"], f["encoding"]) for f in res})

    def test_context_needles(self):
        with tempfile.TemporaryDirectory() as d:
            t = os.path.join(d, "x")
            open(t, "w").close()
            ctx = utils.Context(t, "generic", out_root=d, quiet=True, prefixes=["shellmates"])
            self.assertIn(b"shellmates{", ctx.xor_needles)
            ctx = utils.Context(t, "generic", out_root=d, quiet=True, flag_regex=r"X\{\w+\}")
            self.assertEqual(ctx.xor_needles, [])  # custom regex: no known plaintext

    def test_random_data_has_no_false_positive_and_is_fast(self):
        import random
        import time
        rnd = random.Random(1)
        text = "\n".join(bytes(rnd.randrange(256) for _ in range(64)).hex() for _ in range(3000))
        start = time.time()
        self.assertEqual(self.flags(text), set())
        self.assertLess(time.time() - start, 5)


class Strings(unittest.TestCase):
    def test_ascii_and_utf16(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "bin")
            with open(src, "wb") as fh:
                fh.write(b"\x01\x02hello_world\x00\xff" + "wide_string".encode("utf-16le") + b"\x01")
            a, u = os.path.join(d, "a"), os.path.join(d, "u")
            utils.extract_strings(src, a, u, chunk_size=5)
            with open(a) as fa, open(u) as fu:
                self.assertIn("hello_world", fa.read())
                self.assertIn("wide_string", fu.read())


    def test_long_nul_run_is_fast(self):
        # regression: a regex anchored at the chunk end was quadratic on NUL runs
        import time
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "zeros")
            with open(src, "wb") as fh:
                fh.write(b"\x00" * (8 * 1024 * 1024) + b"end_marker_string")
            start = time.time()
            utils.extract_strings(src, os.path.join(d, "a"), os.path.join(d, "u"), chunk_size=1 << 20)
            self.assertLess(time.time() - start, 5)
            with open(os.path.join(d, "a")) as fa:
                self.assertIn("end_marker_string", fa.read())


class Network(unittest.TestCase):
    def test_dns_exfil_rebuild(self):
        secret = b"flag{dns_exfil}".hex()
        rows = [f"{i}\t10.0.0.5\t{secret[j:j + 8]}.x.evil.com\t1"
                for i, j in enumerate(range(0, len(secret), 8), 1)]
        rows.append("99\t10.0.0.5\twww.google.com\t1")
        with tempfile.TemporaryDirectory() as d:
            ctx = utils.Context(os.path.join(d, "x.pcap"), "network", out_root=d, quiet=True)
            pcap_scan.dns_exfil_hint(ctx, "\n".join(rows))
            self.assertIn("flag{dns_exfil}", {f["flag"] for f in ctx.flags})

    def test_hid_keyboard(self):
        def rep(mod, key):
            return bytes([mod, 0, key, 0, 0, 0, 0, 0])
        # "Hi!" + backspace + "?" + enter
        seq = [rep(0x02, 0x0b), rep(0, 0), rep(0, 0x0c), rep(0, 0), rep(0x02, 0x1e), rep(0, 0),
               rep(0, 0x2a), rep(0, 0), rep(0x20, 0x38), rep(0, 0), rep(0, 0x28)]
        self.assertEqual(pcap_scan.decode_hid_keyboard(seq), "Hi?\n")

    def test_hid_held_key_not_repeated(self):
        r = bytes([0, 0, 0x04, 0, 0, 0, 0, 0])
        self.assertEqual(pcap_scan.decode_hid_keyboard([r, r, r]), "a")


class PcapRepair(unittest.TestCase):
    def test_looks_pcapng(self):
        self.assertTrue(pcap_scan.looks_pcapng("x.bin", b"\x0a\x0d\x0d\x0a" + b"\0" * 8))
        self.assertTrue(pcap_scan.looks_pcapng("x.bin", b"BAD!\0\0\0\0\x4d\x3c\x2b\x1a"))
        self.assertTrue(pcap_scan.looks_pcapng("cap.PCAPNG", b"junk"))
        self.assertFalse(pcap_scan.looks_pcapng("cap.pcap", b"\xd4\xc3\xb2\xa1" + b"\0" * 20))


def ipv4_udp(src, dst, sport, dport, payload, ttl=64, ip_id=1):
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), ip_id, 0, ttl, 17, 0,
                     bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip + udp


def write_pcap(path, frames, step=0.01):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        t = 1700000000.0
        for fr in frames:
            if isinstance(fr, tuple):
                t, fr = fr
            else:
                t += step
            fh.write(struct.pack("<IIII", int(t), int(round((t % 1) * 1e6)), len(fr), len(fr)) + fr)


def write_pcapng(path, frames):
    def block(btype, body):
        body += b"\0" * (-len(body) % 4)
        ln = 12 + len(body)
        return struct.pack("<II", btype, ln) + body + struct.pack("<I", ln)
    with open(path, "wb") as fh:
        fh.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        fh.write(block(1, struct.pack("<HHI", 1, 0, 65535)))
        for i, fr in enumerate(frames):
            ts = (1700000000 + i) * 1000000
            fh.write(block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(fr), len(fr)) + fr))


def bits_of(data):
    return [(b >> (7 - i)) & 1 for b in data for i in range(8)]


class PcapReader(unittest.TestCase):
    def test_pcap_and_pcapng_fields(self):
        frames = [ipv4_udp("10.0.0.1", "10.0.0.2", 1234, 53, b"hello", ttl=77, ip_id=4242)]
        with tempfile.TemporaryDirectory() as d:
            for name, writer in (("a.pcap", write_pcap), ("a.pcapng", write_pcapng)):
                path = os.path.join(d, name)
                writer(path, frames)
                pkts = list(pcapreader.packets(path))
                self.assertEqual(len(pkts), 1, name)
                p = pkts[0]
                self.assertEqual((p.src, p.dst, p.proto_name, p.sport, p.dport), ("10.0.0.1", "10.0.0.2", "udp", 1234, 53))
                self.assertEqual(p.fields["ip.ttl"], (77, 1))
                self.assertEqual(p.fields["ip.id"], (4242, 2))
                self.assertEqual(p.payload, b"hello")

    def test_truncated_capture_stops_quietly(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.pcap")
            write_pcap(path, [ipv4_udp("1.1.1.1", "2.2.2.2", 1, 2, b"x" * 50)] * 3)
            with open(path, "r+b") as fh:
                fh.truncate(os.path.getsize(path) - 30)
            pkts = list(pcapreader.packets(path))
            # the cut packet is kept with what is left of it: every byte can matter
            self.assertEqual(len(pkts), 3)
            self.assertEqual(len(pkts[0].payload), 50)
            self.assertEqual(len(pkts[2].payload), 20)


class Covert(unittest.TestCase):
    def run_covert(self, frames):
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        path = os.path.join(d, "c.pcap")
        write_pcap(path, frames)
        ctx = utils.Context(path, "network", out_root=d, quiet=True)
        covert.analyse(ctx)
        return {f["flag"] for f in ctx.flags}

    def test_bits_to_bytes(self):
        self.assertEqual(covert.bits_to_bytes(bits_of(b"Hi")), b"Hi")
        self.assertEqual(covert.bits_to_bytes([0, 0, 0, 1, 0, 0, 1, 0], lsb_first=True), b"H")

    def test_ttl_bits(self):
        frames = [ipv4_udp("10.0.0.1", "10.0.0.2", 5000, 9999, b"ok", ttl=200 if b else 60)
                  for b in bits_of(FLAG.encode())]
        self.assertIn(FLAG, self.run_covert(frames))

    def test_ip_id_bytes(self):
        msg = FLAG.encode() + b"\0"
        frames = [ipv4_udp("10.0.0.1", "10.0.0.2", 5000, 80, b"", ip_id=int.from_bytes(msg[i:i + 2], "big"))
                  for i in range(0, len(msg) - 1, 2)]
        self.assertIn(FLAG, self.run_covert(frames))

    def test_rare_message_type_sorted_by_id(self):
        import random
        rnd = random.Random(3)
        msg = FLAG.encode() + b"\0" * (-len(FLAG) % 2)
        carriers = [b"\xAA" + bytes([7, i]) + msg[2 * i:2 * i + 2] + os.urandom(3)
                    for i in range(len(msg) // 2)]
        rnd.shuffle(carriers)
        frames = [b"\xAA" + bytes([1, i & 0xFF]) + os.urandom(5) for i in range(300)]
        for c in carriers:
            frames.insert(rnd.randrange(len(frames)), c)
        frames = [ipv4_udp("10.0.0.1", "10.0.0.2", 7000, 7001, f) for f in frames]
        found = self.run_covert(frames)
        self.assertIn(FLAG, found)
        self.assertEqual(len(found), 1)  # no wrongly ordered variant

    def test_timing_bits(self):
        frames, t = [], 1700000000.0
        for i, b in enumerate([0] + bits_of(FLAG.encode())):
            t += 0.8 if b else 0.1
            frames.append((t, ipv4_udp("10.0.0.1", "10.0.0.2", 1, 2, b"ping", ip_id=i)))
        self.assertIn(FLAG, self.run_covert(frames))

    def test_random_traffic_gives_no_flag(self):
        frames = [ipv4_udp("10.0.0.%d" % (i % 5), "10.0.1.1", 1000 + i % 7, 53, os.urandom(40), ip_id=i)
                  for i in range(2000)]
        self.assertEqual(self.run_covert(frames), set())


class Ics(unittest.TestCase):
    def mbap(self, pdu, tid=1, unit=1):
        return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu

    def test_framing_checks(self):
        self.assertTrue(ics._is_mbap(self.mbap(struct.pack(">BHH", 3, 0, 2))))
        self.assertFalse(ics._is_mbap(b"GET / HTTP/1.1\r\n"))
        self.assertTrue(ics._is_tpkt(b"\x03\x00\x00\x07\x02\xf0\x80"))
        self.assertTrue(ics._is_dnp3(b"\x05\x64\x05\xc0\x01\x00\x00\x04\xe9\x21"))

    def test_detect_decode_as_on_odd_port_only(self):
        class P:
            def __init__(self, sport, dport, payload):
                self.proto, self.sport, self.dport, self.payload = 6, sport, dport, payload
        pdu = struct.pack(">BHH", 3, 0, 2)
        pkts = [P(40000 + i, 5020, self.mbap(pdu, tid=i)) for i in range(5)]
        pkts += [P(40000 + i, 502, self.mbap(pdu, tid=i)) for i in range(5)]
        rules = ics.detect_decode_as(pkts)
        self.assertEqual(rules, [("tcp", 5020, "mbtcp")])
        args = ics.decode_as_args(rules)
        self.assertIn("tcp.port==5020,mbtcp", args)
        self.assertIn("mbtcp.tcp.port:5020", args)

    def test_modbus_register_writes_to_text(self):
        tsv = "\n".join(f"{i}\t10.0.0.1\t10.0.0.9\t40000\t5020\t1\t16\t300\t{ord(c)}"
                        for i, c in enumerate(FLAG))
        tsv += "\n99\t10.0.0.9\t10.0.0.1\t5020\t40000\t1\t3\t\t1,2,3"
        streams = dict(ics.modbus_streams(ics.parse_modbus_tsv(tsv)))
        low = streams["modbus writes 10.0.0.9:5020 unit 1 register 300 (low bytes)"]
        self.assertEqual(low, FLAG.encode())


class Memory(unittest.TestCase):
    def test_interesting_files_xp_and_modern(self):
        hit = memory_scan.INTERESTING_FILE.search
        self.assertTrue(hit(r"\Documents and Settings\Robert\Application Data\KB00207877.exe"))
        self.assertTrue(hit(r"\Users\bob\Desktop\secret.txt"))
        self.assertTrue(hit(r"\Documents and Settings\Robert\My Documents\notes.txt"))
        self.assertTrue(hit(r"\Users\bob\AppData\Local\Temp\x.ps1"))
        self.assertFalse(hit(r"\WINDOWS\system32\kernel32.dll"))
        self.assertFalse(hit(r"\Documents and Settings\Robert\Start Menu\desktop.ini"))

    def test_only_loaded_plugins_are_available(self):
        help_text = ("The following plugins could not be loaded:\n"
                     "volatility3.plugins.windows.hashdump, volatility3.plugins.windows.registry.hashdump\n"
                     "PLUGIN windows.pslist.PsList windows.registry.hivelist.HiveList windows.info.Info")
        found = set(re.findall(r"(?<![\w.])((?:windows|linux|mac|banners|timeliner)\.[\w.]+\.[A-Z]\w*)", help_text))
        self.assertEqual(memory_scan.pick(["windows.registry.hashdump", "windows.hashdump"], found), None)
        self.assertEqual(memory_scan.pick(["windows.pslist"], found), "windows.pslist")

    def test_read_table_and_suspicious(self):
        with tempfile.TemporaryDirectory() as d:
            ctx = utils.Context(os.path.join(d, "m.raw"), "memory", out_root=d, quiet=True)
            with open(ctx.path("windows.pslist.txt"), "w") as fh:
                fh.write("$ vol\n\nVolatility 3\n\nPID\tPPID\tImageFileName\tOffset(V)\n\n"
                         "4\t0\tSystem\t0x1\n1640\t1484\tmimikatz.exe\t0x2\n")
            with open(ctx.path("windows.malfind.txt"), "w") as fh:
                fh.write("PID\tProcess\tStart VPN\n1484\texplorer.exe\t0x1\n00 00 00 ...\n")
            memory_scan.note_suspicious(ctx, "windows")
            notes = " ".join(ctx.notes)
            self.assertIn("mimikatz.exe", notes)
            self.assertIn("explorer.exe (1484)", notes)
            self.assertNotIn("System", notes.split("malfind")[0])


class Stego(unittest.TestCase):
    def test_png_trailing_detection(self):
        data = make_png(trailing=b"PK\x03\x04" + FLAG.encode())
        end = stego_scan.png_end(data)
        self.assertEqual(data[end:end + 4], b"PK\x03\x04")

    def test_kind(self):
        with tempfile.NamedTemporaryFile(suffix=".dat", delete=False) as fh:
            fh.write(make_png())
        try:
            self.assertEqual(stego_scan.kind(fh.name), "png")
        finally:
            os.unlink(fh.name)


class Archive(unittest.TestCase):
    def test_kind(self):
        self.assertEqual(archive_scan.kind(b"PK\x03\x04rest"), "zip")
        self.assertEqual(archive_scan.kind(b"7z\xbc\xaf\x27\x1c\x00"), "7z")
        self.assertEqual(archive_scan.kind(b"Rar!\x1a\x07\x01\x00"), "rar")
        self.assertEqual(archive_scan.kind(b"\x1f\x8b\x08\x00"), "gzip")
        self.assertEqual(archive_scan.kind(b"\0" * 257 + b"ustar\x0000"), "tar")
        self.assertIsNone(archive_scan.kind(b"hello world"))

    def test_parse_listing(self):
        listing = """7-Zip [64] 16.02
Listing archive: x.zip

--
Path = x.zip
Type = zip

----------
Path = docs
Folder = +

Path = docs/flag.txt
Folder = -
Size = 25
Encrypted = +
Method = ZipCrypto Store

Path = readme.txt
Folder = -
Size = 10
Encrypted = -
Method = Deflate
"""
        entries = archive_scan.parse_listing(listing)
        self.assertEqual([e["Path"] for e in entries], ["docs", "docs/flag.txt", "readme.txt"])
        self.assertEqual(entries[1]["Encrypted"], "+")
        self.assertIn("ZipCrypto", entries[1]["Method"])

    def test_candidate_passwords_order(self):
        class Ctx:
            target = "/x/Secret.Box.zip"
            passwords = ["given1", "infected"]
        pws = archive_scan.candidate_passwords(Ctx())
        self.assertEqual(pws[:3], ["", "given1", "infected"])
        self.assertIn("Secret", pws)
        self.assertEqual(len(pws), len(set(pws)))


class Detect(unittest.TestCase):
    def write(self, data, suffix=""):
        fh = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
        fh.write(data)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        return fh.name

    def test_types(self):
        self.assertEqual(forensic.detect(self.write(b"\xd4\xc3\xb2\xa1" + b"\0" * 20)), "network")
        self.assertEqual(forensic.detect(self.write(b"\x0a\x0d\x0d\x0a" + b"\0" * 20)), "network")
        self.assertEqual(forensic.detect(self.write(make_png())), "stego")
        self.assertEqual(forensic.detect(self.write(b"PAGEDU64" + b"\0" * 100)), "memory")
        self.assertEqual(forensic.detect(self.write(b"\0" * 510 + b"\x55\xaa")), "disk")
        self.assertEqual(forensic.detect(self.write(b"\xeb\x52\x90NTFS    " + b"\0" * 500)), "disk")
        # pcapng whose block type was overwritten: the byte-order magic still gives it away
        self.assertEqual(forensic.detect(self.write(b"xxxx\x1c\x00\x00\x00\x4d\x3c\x2b\x1a" + b"\0" * 50)),
                         "network")
        self.assertEqual(forensic.detect(self.write(b"garbage header" + b"\0" * 50, ".pcap")), "network")
        self.assertEqual(forensic.detect(self.write(b"PK\x03\x04" + b"\0" * 100)), "archive")
        self.assertEqual(forensic.detect(self.write(b"7z\xbc\xaf\x27\x1c" + b"\0" * 100)), "archive")
        self.assertEqual(forensic.detect(self.write(b"just text")), "generic")


class Children(unittest.TestCase):
    def test_pick_children_types_priority_and_stego_cap(self):
        with tempfile.TemporaryDirectory() as d:
            def w(name, data):
                p = os.path.join(d, name)
                with open(p, "wb") as fh:
                    fh.write(data)
                return p
            text = w("notes.txt", b"just text")
            pcap = w("c.pcap", b"\xd4\xc3\xb2\xa1" + b"\0" * 20)
            zp = w("a.zip", b"PK\x03\x04" + b"\0" * 100)
            pngs = [w(f"i{i}.png", make_png()) for i in range(forensic.MAX_STEGO_CHILDREN + 5)]
            picked = forensic.pick_children([text, *pngs, pcap, zp, zp])
            self.assertNotIn(text, picked)
            self.assertEqual(picked[:2], [zp, pcap])  # archives first, no duplicates
            self.assertEqual(sum(p.endswith(".png") for p in picked), forensic.MAX_STEGO_CHILDREN)

    def test_content_id(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a"), os.path.join(d, "b")
            for p in (a, b):
                with open(p, "wb") as fh:
                    fh.write(b"same content")
            self.assertEqual(forensic.content_id(a), forensic.content_id(b))


class EndToEnd(unittest.TestCase):
    """Runs the stego module on a crafted PNG; external tools may be missing."""

    def test_stego_png_with_appended_flag(self):
        with tempfile.TemporaryDirectory() as d:
            img = os.path.join(d, "chall.png")
            hidden = base64.b64encode(FLAG.encode())
            with open(img, "wb") as fh:
                fh.write(make_png(trailing=b"\n" + hidden + b"\n"))
            ctx = utils.Context(img, "stego", out_root=os.path.join(d, "reports"), quiet=True, timeout=30)
            data = stego_scan.scan(ctx)
            self.assertIn(FLAG, {f["flag"] for f in data["flags"]})
            self.assertTrue(os.path.isfile(os.path.join(ctx.outdir, "trailing_data.bin")))
            self.assertTrue(os.path.isfile(os.path.join(ctx.outdir, "summary.md")))


if __name__ == "__main__":
    unittest.main()
