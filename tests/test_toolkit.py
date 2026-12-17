"""Unit tests for the pure-Python parts (no external tool needed).

Run: python -m unittest discover -s tests -v
"""

import base64
import codecs
import contextlib
import io
import json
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
from common import cryptotry, encodings, htmlreport, keyfind, psdecode, utils  # noqa: E402
from common.secrets import STORE, SecretStore  # noqa: E402
from coredump import coredump_scan  # noqa: E402
from memory import memory_scan  # noqa: E402
from network import covert, ics, pcap_scan, pcapreader, streams  # noqa: E402
from steganography import audio, pngfix, stego_scan  # noqa: E402
from windows import windows_scan  # noqa: E402

import forensic  # noqa: E402

FLAG = "flag{s0m3_h1dd3n_th1ng}"


def make_png(width=4, height=4, trailing=b""):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + b"\x10\x20\x30" * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"") + trailing)



class GenericFlags(unittest.TestCase):
    """Flags whose prefix was not given are reported apart, without noise."""

    def setUp(self):
        self.known, _ = utils.build_flag_regex(["flag"])

    def test_unknown_prefix_found(self):
        text = "username=admin&password=x&note=cspp{http_p0st_sn1ffed}"
        self.assertEqual(utils.generic_flags(text, self.known), ["cspp{http_p0st_sn1ffed}"])
        self.assertEqual(utils.generic_flags("CTF2025{l33t_h4x}x NeWcTf{some-thing-here}", self.known),
                         ["CTF2025{l33t_h4x}", "NeWcTf{some-thing-here}"])

    def test_known_prefix_not_repeated(self):
        self.assertEqual(utils.generic_flags("flag{already_found} synt{nyernql_sbhaq}", self.known), [])

    def test_code_is_not_a_flag(self):
        noise = ("\\textbf{bold_text} ${HOME_DIR} function{a_b} obj.x{y_z} "
                 "struct{int a; int b;} body{color:red} a{bb} word{abcdef} fa{03hd3_hn} if{some_thing} "
                 "@media{x_y_z} #id{aa_bb} f\"{key_name}\" x{_____}")
        self.assertEqual(utils.generic_flags(noise, self.known), [])

    def test_context_reports_maybe_apart(self):
        with tempfile.TemporaryDirectory() as d:
            ctx = utils.Context(os.path.join(d, "x.bin"), "generic", out_root=d, prefixes=["flag"], quiet=True)
            enc = base64.b64encode(b"hidden: xyz{b64_unknown_prefix}").decode()
            ctx.hunt("a cspp{plain_one} b " + enc, "t.txt", harvest=False)
            self.assertEqual(ctx.flags, [])
            self.assertEqual({m["flag"] for m in ctx.maybe}, {"cspp{plain_one}", "xyz{b64_unknown_prefix}"})
            ctx2 = utils.Context(os.path.join(d, "y.bin"), "generic", out_root=d, flag_regex=r"X\{.*?\}", quiet=True)
            ctx2.hunt("cspp{plain_one}", "t.txt", harvest=False)
            self.assertEqual(ctx2.maybe, [])

class Encodings(unittest.TestCase):
    """A known prefix found under every common encoding, without noise."""

    FLAG = "shellmates{y0u_f0und_m3_h3r3}"

    def setUp(self):
        self.rx, self.rxb = utils.build_flag_regex(["shellmates"])
        self.nd = utils.xor_needles(["shellmates"])

    def found(self, text):
        return {f["encoding"] for f in utils.hunt_text("noise " + text + " end\n", self.rx, "t", needles=self.nd)
                if f["flag"].lower() == self.FLAG}

    @staticmethod
    def xor(data, key):
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

    def test_numeric_and_escaped(self):
        fb = self.FLAG.encode()
        cases = {
            "hex": [" ".join(f"{b:02x}" for b in fb), "".join(f"\\x{b:02x}" for b in fb),
                    ",".join(f"0x{b:02x}" for b in fb)],
            "decimal": [" ".join(str(b) for b in fb)],
            "octal": [" ".join(f"{b:o}" for b in fb)],
            "binary": [" ".join(f"{b:08b}" for b in fb), "".join(f"{b:08b}" for b in fb),
                       " ".join(f"{b:07b}" for b in fb)],
            "url": ["".join(f"%{b:02x}" for b in fb)],
            "html": ["".join(f"&#{b};" for b in fb)],
        }
        for enc, texts in cases.items():
            for t in texts:
                self.assertIn(enc, self.found(t), t[:40])

    def test_base_n_and_compression(self):
        fb = self.FLAG.encode()
        self.assertIn("ascii85", self.found(base64.a85encode(fb).decode()))
        self.assertIn("ascii85", self.found("<~" + base64.a85encode(fb).decode() + "~>"))
        self.assertIn("base85", self.found(base64.b85encode(fb).decode()))
        self.assertIn("base64>zlib", self.found(base64.b64encode(zlib.compress(fb)).decode()))
        self.assertIn("reversed>base64", self.found(base64.b64encode(fb).decode()[::-1]))
        n, b58 = int.from_bytes(fb, "big"), ""
        while n:
            n, r = divmod(n, 58)
            b58 = encodings._B58[r] + b58
        self.assertIn("base58", self.found(b58))

    def test_letter_substitutions(self):
        f = self.FLAG
        caesar = "".join(chr((ord(c) - 97 + 5) % 26 + 97) if c.islower() else c for c in f)
        self.assertIn("caesar(shift 5)", self.found(caesar))
        atbash = "".join(chr(219 - ord(c)) if c.islower() else c for c in f)
        self.assertIn("atbash", self.found(atbash))
        rot47 = "".join(chr(33 + (ord(c) - 33 + 47) % 94) for c in f)
        self.assertIn("rot47", self.found(rot47))

    def test_split_and_unicode(self):
        f = self.FLAG
        self.assertIn("split characters", self.found(" ".join(f)))
        self.assertIn("split characters", self.found("\r\n".join(f)))
        full = "".join(chr(ord(c) + 0xFEE0) for c in f).encode("utf-8").decode("latin-1")
        self.assertIn("unicode", self.found(full))
        self.assertIn("utf-16", self.found(f.encode("utf-16be").decode("latin-1")))
        tags = "".join(chr(0xE0000 + ord(c)) for c in f).encode("utf-8").decode("latin-1")
        self.assertIn("unicode tags", self.found(tags))
        zw = "".join(f"{b:08b}" for b in f.encode()).replace("0", "\u200b").replace("1", "\u200c")
        self.assertIn("zero-width binary", self.found(zw.encode("utf-8").decode("latin-1")))

    def test_morse_text(self):
        inv = {v: k for k, v in encodings.MORSE.items()}
        self.assertIn("morse", self.found(" ".join(inv[c] for c in self.FLAG.upper())))
        words = ["SHELLMATES{Y0U", "F0UND", "M3", "H3R3}"]
        self.assertIn("morse", self.found(" / ".join(" ".join(inv[c] for c in w) for w in words)))

    def test_repeating_key_xor(self):
        fb = self.FLAG.encode()
        for key in (b"k3y", b"Xk9!q", b"supersecret"):
            enc = self.xor(fb, key)
            found = self.found(enc.decode("latin-1"))
            self.assertTrue(any(key.hex() in e for e in found), (key, found))
        # under base64, and in a binary file
        self.assertTrue(any("6b6579" in e for e in self.found(base64.b64encode(self.xor(fb, b"key")).decode())))
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "blob.bin")
            data = os.urandom(200_000)
            with open(p, "wb") as fh:
                fh.write(data[:100_000] + self.xor(fb, b"Xk9!q") + data[100_000:])
            hits = utils.hunt_file(p, self.rxb, needles=self.nd)
            self.assertEqual([h["flag"] for h in hits], [self.FLAG])

    def test_partial_flag_and_prefix_password(self):
        STORE.reset()
        with tempfile.TemporaryDirectory() as d:
            ctx = utils.Context(os.path.join(d, "x.bin"), "generic", out_root=d, prefixes=["shellmates"], quiet=True)
            self.assertIn("shellmates", STORE.passwords())
            self.assertIn("Shellmates", STORE.passwords())
            ctx.hunt("part one: shellmates{first_half_\n", "a", harvest=False)
            ctx.hunt("shellmates{complete_flag} and shellmates{other", "b", harvest=False)
            self.assertEqual([m["flag"] for m in ctx.maybe], ["shellmates{first_half_", "shellmates{other"])
            self.assertTrue(all(m["partial"] for m in ctx.maybe))
            # a cut flag that a complete one explains is dropped from the report
            ctx.hunt("shellmates{first_half_and_second}", "c", harvest=False)
            self.assertEqual([m["flag"] for m in ctx.open_maybe()], ["shellmates{other"])
            with contextlib.redirect_stdout(io.StringIO()):
                data = ctx.write_summary(announce=False)
            self.assertEqual([m["flag"] for m in data["possible_flags"]], ["shellmates{other"])
        STORE.reset()

    def test_no_noise_on_random_data(self):
        rnd = __import__("random").Random(7)
        for _ in range(20):
            blob = bytes(rnd.randrange(256) for _ in range(4000))
            self.assertEqual(utils.hunt_text(blob.decode("latin-1"), self.rx, "t", needles=self.nd), [])
            self.assertEqual(utils.hunt_text(blob.hex(), self.rx, "t", needles=self.nd), [])
        numbers = " ".join(str(rnd.randrange(256)) for _ in range(3000))
        self.assertEqual(utils.hunt_text(numbers, self.rx, "t", needles=self.nd), [])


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


# ---------------------------------------------------------------------------
# Secrets shared between files
# ---------------------------------------------------------------------------


class Secrets(unittest.TestCase):
    def harvest(self, text):
        s = SecretStore()
        s.harvest(text, "t")
        return s

    def test_command_lines(self):
        s = self.harvest("zip -r -P 'Tr1cky_P4ss!' a.zip x\n7z a -pS3venZip a.7z x\n"
                         "steghide embed -cf a.jpg -ef b -p \"stego pass\"\n"
                         "openssl enc -aes-256-cbc -pbkdf2 -k hunter22 -in f -out f.enc\n")
        self.assertEqual(set(s.passwords()), {"Tr1cky_P4ss!", "S3venZip", "stego pass", "hunter22"})

    def test_assignments_urls_protocols(self):
        s = self.harvest("DB_PASSWORD=sup3rs3cret\nconst password = \"jsPassw0rd\";\n"
                         "url = ftp://bob:b0bpw@10.0.0.1/x\nPASS ftpS3cret\na001 LOGIN alice al1cepw\n")
        self.assertEqual(set(s.passwords()), {"sup3rs3cret", "jsPassw0rd", "b0bpw", "ftpS3cret", "al1cepw"})

    def test_noise_is_rejected(self):
        s = self.harvest("usage: tool --password PASSWORD\npassword: <password>\nping: 3ms\nTests passed: 49\n"
                         "PWD=/home/bob\npassword = ${PASS}\nLogin successful for user admin\n"
                         "cmd = ['7z', 'x', f'-p{password}', path]\n7z x -p(passwords) a.7z\n")
        self.assertEqual(s.passwords(), [])

    def test_keys_ivs_keylog_pem_hashes(self):
        pem = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
        s = self.harvest("openssl enc -aes-128-cbc -K 00112233445566778899aabbccddeeff -iv 0102030405060708090a0b0c0d0e0f10\n"
                         "AES_KEY = b\"0123456789abcdef\"\nCLIENT_RANDOM 00aa 11bb\n" + pem + "\n"
                         "Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\n")
        self.assertIn(bytes.fromhex("00112233445566778899aabbccddeeff"), s.values("key"))
        self.assertIn(b"0123456789abcdef", s.values("key"))
        self.assertEqual(s.values("iv"), [bytes(range(1, 17))])
        self.assertEqual(s.values("keylog"), ["CLIENT_RANDOM 00aa 11bb"])
        self.assertEqual(len(s.values("privkey")), 1)
        self.assertEqual(s.values("hash"), ["Administrator:8846f7eaee8fb117ad06bdd830b7586c"])

    def test_key_candidates_derive_from_passwords(self):
        import hashlib
        s = SecretStore()
        s.add("password", "pw123", "t")
        keys = dict((v, k) for k, v in s.key_candidates())
        self.assertIn(hashlib.sha256(b"pw123").digest(), keys)
        self.assertIn(hashlib.md5(b"pw123").digest(), keys)

    def test_since_and_write(self):
        s = SecretStore()
        s.add("password", "first1", "a")
        seq = s.seq
        s.add("password", "second2", "b")
        self.assertEqual(s.passwords(since=seq), ["second2"])
        self.assertFalse(s.add("password", "first1", "c"))  # already known
        with tempfile.TemporaryDirectory() as d:
            paths = s.write(d)
            with open(paths[0]) as fh:
                self.assertIn("second2", fh.read())

    def test_context_harvests_text_not_binary(self):
        STORE.reset()
        self.addCleanup(STORE.reset)
        with tempfile.TemporaryDirectory() as d:
            txt, binf = os.path.join(d, "run.sh"), os.path.join(d, "blob.bin")
            with open(txt, "w") as fh:
                fh.write("unzip -P Hidd3nPass x.zip\n")
            with open(binf, "wb") as fh:
                fh.write(bytes(range(256)) * 20 + b"password=NotFromBinary\x00" + bytes(range(256)) * 20)
            ctx = utils.Context(txt, "generic", out_root=os.path.join(d, "r"), quiet=True)
            ctx.hunt_path(txt)
            ctx.hunt_path(binf)
            self.assertEqual(STORE.passwords(), ["Hidd3nPass"])


# ---------------------------------------------------------------------------
# Ciphers tried with the secrets
# ---------------------------------------------------------------------------


class CryptoTry(unittest.TestCase):
    def setUp(self):
        self.re = utils.build_flag_regex()[1]

    def test_rc4_vector(self):
        self.assertEqual(cryptotry.rc4(b"Key", b"Plaintext").hex(), "bbf316e8d940af0ad3")

    def test_rc4_and_xor_with_found_secrets(self):
        msg = b"exfil: " + FLAG.encode() + b" end of message"
        for ct, keys, label in ((cryptotry.rc4(b"S3cr3tK3y", msg), [("k", b"S3cr3tK3y")], "rc4"),
                                (cryptotry.xor_repeat(msg, b"xorkey"), [("k", b"xorkey")], "xor")):
            hits = cryptotry.try_decrypt(ct, keys, flag_re_bytes=self.re)
            self.assertTrue(hits, label)
            self.assertIn(FLAG.encode(), hits[0][1])
            self.assertTrue(hits[0][0].startswith(label))

    def test_keystream(self):
        ks = os.urandom(200)
        ct = cryptotry.xor_bytes(FLAG.encode() * 3, ks)
        hits = cryptotry.try_decrypt(ct, keystreams=[("rc4 state", ks)], flag_re_bytes=self.re)
        self.assertIn(FLAG.encode(), hits[0][1])

    def test_wrong_key_finds_nothing(self):
        ct = cryptotry.rc4(b"right", FLAG.encode() * 4)
        self.assertEqual(cryptotry.try_decrypt(ct, [("k", b"wrong")], flag_re_bytes=self.re), [])

    def test_judge_unwrap_looks_encrypted(self):
        self.assertEqual(cryptotry.judge(zlib.compress(b"some readable text " * 10)), "zlib")
        self.assertEqual(cryptotry.judge(b"PK\x03\x04rest"), "zip")
        self.assertIsNone(cryptotry.judge(os.urandom(64)))
        raw = os.urandom(48)
        self.assertEqual(cryptotry.unwrap(base64.b64encode(raw)), raw)
        self.assertEqual(cryptotry.unwrap(raw.hex().encode()), raw)
        self.assertTrue(cryptotry.looks_encrypted(os.urandom(4096)))
        self.assertTrue(cryptotry.looks_encrypted(os.urandom(48)))
        self.assertFalse(cryptotry.looks_encrypted(b"hello world, plain text here " * 20))

    @unittest.skipUnless(cryptotry.HAVE_CRYPTO, "pycryptodome not installed")
    def test_aes_modes_and_openssl(self):
        import hashlib
        from Crypto.Cipher import AES
        key, iv = os.urandom(32), os.urandom(16)
        pt = b"report: " + FLAG.encode() + b" " * 9
        pad = lambda d: d + bytes([16 - len(d) % 16]) * (16 - len(d) % 16)  # noqa: E731
        cbc = iv + AES.new(key, AES.MODE_CBC, iv).encrypt(pad(pt))
        ctr = AES.new(key, AES.MODE_CTR, nonce=iv[:8])
        ctr_ct = iv[:8] + ctr.encrypt(pt)
        gcm = AES.new(key, AES.MODE_GCM, nonce=iv[:12])
        g_ct, tag = gcm.encrypt_and_digest(pt)
        for ct in (cbc, ctr_ct, iv[:12] + g_ct + tag):
            hits = cryptotry.try_decrypt(ct, [("k", key)], flag_re_bytes=self.re)
            self.assertTrue(hits)
            self.assertIn(FLAG.encode(), hits[0][1])
        # openssl enc -aes-256-cbc -pbkdf2 -k pw
        salt = os.urandom(8)
        d = hashlib.pbkdf2_hmac("sha256", b"pw-2026", salt, 10000, 48)
        enc = b"Salted__" + salt + AES.new(d[:32], AES.MODE_CBC, d[32:]).encrypt(pad(pt))
        hits = cryptotry.try_decrypt(enc, passwords=["nope", "pw-2026"], flag_re_bytes=self.re)
        self.assertIn(FLAG.encode(), hits[0][1])
        self.assertIn("pbkdf2", hits[0][0])


# ---------------------------------------------------------------------------
# Keys in memory
# ---------------------------------------------------------------------------


def rc4_ksa(key):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    return s


def rc4_after(key, n):
    """RC4 state (S, i, j) after n keystream bytes."""
    s, i, j = rc4_ksa(key), 0, 0
    for _ in range(n):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
    return s, i, j


class KeyFind(unittest.TestCase):
    def test_fips197_expansion(self):
        self.assertEqual(keyfind.expand_key(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))[-16:].hex(),
                         "d014f9a8c9ee2589e13f0cc8b6630ca6")
        k256 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
        self.assertEqual(keyfind.expand_key(k256)[-16:].hex(), "fe4890d1e6188d0b046df344706c631e")

    def test_aes_schedules_both_layouts(self):
        k1, k2 = os.urandom(16), os.urandom(32)
        blob = bytearray(os.urandom(200_000))
        blob[50_000:60_000] = bytes(10_000)
        blob[1003:1003 + 176] = keyfind.expand_key(k1)
        blob[100_016:100_016 + 240] = keyfind._swap_words(keyfind.expand_key(k2))
        found = {(o, k, lay) for o, k, lay in keyfind.find_aes_keys(bytes(blob))}
        self.assertEqual(found, {(1003, k1, "bytes"), (100_016, k2, "uint32 words")})
        self.assertEqual(keyfind.find_aes_keys(os.urandom(100_000) + bytes(50_000)), [])

    def test_rc4_states_and_rewind(self):
        key, msg = b"K3y!", FLAG.encode() * 3
        s, i, j = rc4_after(key, len(msg))
        blob = bytearray(os.urandom(100_000))
        blob[5_000:5_008] = struct.pack("<II", i, j)
        blob[5_008:5_008 + 1024] = struct.pack("<256I", *s)  # OpenSSL RC4_KEY {x, y, data[256]}
        blob[40_000:40_256] = bytes(s)
        blob[40_256:40_258] = bytes([i, j])
        found = keyfind.find_rc4_states(bytes(blob))
        self.assertEqual([(o, st) for o, _s, st, _ij in found], [(5_008, 4), (40_000, 1)])
        for _o, st_s, _st, ijs in found:
            self.assertIn((i, j), ijs)
            starts = dict(keyfind.rc4_rewind(st_s, i, j, 10_000))
            self.assertEqual(starts[len(msg)], rc4_ksa(key))

    def test_streams_and_regions(self):
        z = zlib.compress(b"compressed secret " * 20)
        blob = os.urandom(300) + z + bytes(500)
        found = keyfind.find_streams(blob)
        self.assertIn((300, "zlib", b"compressed secret " * 20), found)
        regions = keyfind.random_regions(bytes(256) + os.urandom(256) + bytes(256))
        self.assertEqual(regions, [(256, 256)])


def elf_core(segments, name=b"victim", args=b"./victim --run"):
    """Minimal ELF64 core: PT_NOTE (NT_PRPSINFO) + one PT_LOAD per segment."""
    ph_n = 1 + len(segments)
    prps = bytearray(136)
    prps[40:40 + len(name)] = name
    prps[56:56 + len(args)] = args
    note = struct.pack("<III", 5, len(prps), 3) + b"CORE\x00\x00\x00\x00" + bytes(prps)
    off = 64 + 56 * ph_n
    eh = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 4, 183, 1, 0, 64, 0, 0, 64, 56,
                                                         ph_n, 0, 0, 0)
    phs = struct.pack("<IIQQQQQQ", 4, 0, off, 0, 0, len(note), 0, 4)
    data_off = off + len(note)
    body = b""
    for vaddr, seg in segments:
        phs += struct.pack("<IIQQQQQQ", 1, 6, data_off + len(body), vaddr, 0, len(seg), len(seg), 4096)
        body += seg
    return eh + phs + note + body


class CoreDump(unittest.TestCase):
    def test_parse(self):
        core = elf_core([(0x400000, b"A" * 64), (0x7fff0000, b"B" * 32)])
        self.assertTrue(coredump_scan.is_elf_core(core[:64]))
        info = coredump_scan.parse_elf_core(core)
        self.assertEqual([(v, n) for _o, v, n, _f in info["segments"]], [(0x400000, 64), (0x7fff0000, 32)])
        lines = coredump_scan.describe_core(info)
        self.assertIn("Process: victim (pid 0)", lines)
        self.assertIn("Command line: ./victim --run", lines)

    def test_rc4_state_after_encryption_decrypts_the_dump(self):
        STORE.reset()
        self.addCleanup(STORE.reset)
        key = os.urandom(16)
        msg = b"C2 config: " + FLAG.encode() + b" sleep=60\n"
        ks = cryptotry.rc4(key, bytes(len(msg)))
        s, i, j = rc4_after(key, len(msg))
        heap = bytearray(os.urandom(64) + bytes(4096))
        heap[256:256 + len(msg)] = cryptotry.xor_bytes(msg, ks)
        heap[1024:1032] = struct.pack("<II", i, j)
        heap[1032:1032 + 1024] = struct.pack("<256I", *s)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "app.core")
            with open(p, "wb") as fh:
                fh.write(elf_core([(0x555500000000, bytes(heap))]))
            ctx = utils.Context(p, "coredump", out_root=os.path.join(d, "r"), quiet=True, timeout=30)
            data = coredump_scan.scan(ctx)
            self.assertIn(FLAG, {f["flag"] for f in data["flags"]})
            self.assertTrue(os.path.isfile(os.path.join(ctx.outdir, "crypto_keys.txt")))


class PowerShell(unittest.TestCase):
    def test_encoded_command_variants(self):
        enc = base64.b64encode(f"Write-Output '{FLAG}'".encode("utf-16le")).decode()
        for switch in ("-e", "-ec", "-enc", "-EncodedCommand", "/enc"):
            found = psdecode.decode(f"powershell.exe -NoP -W Hidden {switch} {enc}")
            self.assertEqual(found, [("-EncodedCommand", f"Write-Output '{FLAG}'")], switch)

    def test_nested_compressed_layers(self):
        inner = base64.b64encode(zlib.compress(f"$f='{FLAG}'".encode())[2:-4]).decode()
        stage = f"IEX(New-Object IO.Compression.DeflateStream([IO.MemoryStream][Convert]::FromBase64String('{inner}'),0))"
        outer = base64.b64encode(stage.encode("utf-16le")).decode()
        texts = [t for _k, t in psdecode.decode(f"powershell -enc {outer}")]
        self.assertIn(f"$f='{FLAG}'", texts)

    def test_hunter_reads_base64_utf16(self):
        r, _ = utils.build_flag_regex()
        enc = base64.b64encode(f"echo {FLAG}".encode("utf-16le")).decode()
        self.assertIn((FLAG, "base64>utf16"), {(f["flag"], f["encoding"]) for f in utils.hunt_text(enc, r, "t")})


# ---------------------------------------------------------------------------
# Windows artefacts
# ---------------------------------------------------------------------------

# the generators live in docker/selftest in the repo, in selftest/ in the image
for _d in (os.path.join(ROOT, "docker", "selftest"), os.path.join(ROOT, "selftest")):
    if os.path.isfile(os.path.join(_d, "gen_windows.py")):
        sys.path.insert(0, _d)
import gen_windows  # noqa: E402


def have(module):
    try:
        __import__(module)
        return True
    except ImportError:
        return False


class Windows(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(windows_scan.kind(b"ElfFile\x00" + bytes(24)), "evtx")
        self.assertEqual(windows_scan.kind(b"regf" + bytes(28)), "hive")
        self.assertEqual(windows_scan.kind(b"\x1e\x00\x00\x00SCCA" + bytes(24)), "prefetch")
        self.assertEqual(windows_scan.kind(b"MAM\x04" + bytes(28)), "prefetch")
        self.assertEqual(windows_scan.kind(windows_scan.LNK_MAGIC + bytes(12)), "lnk")
        self.assertIsNone(windows_scan.kind(b"MZ" + bytes(30)))

    def test_prefetch_v30(self):
        pf = bytearray(0x200)
        struct.pack_into("<I", pf, 0, 30)
        pf[4:8] = b"SCCA"
        exe = "EVIL.EXE".encode("utf-16le")
        pf[16:16 + len(exe)] = exe
        names = "\\VOLUME{x}\\TEMP\\EVIL.EXE\x00\\VOLUME{x}\\WINDOWS\\NTDLL.DLL\x00".encode("utf-16le")
        struct.pack_into("<II", pf, 0x64, 0x100, len(names))
        pf[0x100:0x100 + len(names)] = names
        ft = gen_windows.filetime(gen_windows.datetime(2026, 3, 14, 9, 0, tzinfo=gen_windows.timezone.utc))
        struct.pack_into("<Q", pf, 0x80, ft)
        struct.pack_into("<I", pf, 0xD0, 3)
        info = windows_scan.parse_prefetch(bytes(pf))
        self.assertEqual((info["exe"], info["runs"]), ("EVIL.EXE", 3))
        self.assertEqual(windows_scan.iso(info["last_runs"][0]), "2026-03-14 09:00:00")
        self.assertIn("\\VOLUME{x}\\TEMP\\EVIL.EXE", info["files"])

    def test_lnk(self):
        target = b"C:\\Users\\bob\\Downloads\\invoice.pdf.exe\x00"
        linkinfo = struct.pack("<IIIIIII", 28 + len(target) + 1, 28, 1, 0, 28, 0, 28 + len(target)) + target + b"\x00"
        args = "-k secret".encode("utf-16le")
        lnk = bytearray(windows_scan.LNK_MAGIC + bytes(0x4C - 20))
        struct.pack_into("<I", lnk, 0x14, 0x02 | 0x20 | 0x80)
        data = bytes(lnk) + linkinfo + struct.pack("<H", len(args) // 2) + args
        info = windows_scan.parse_lnk(data)
        self.assertEqual(info["target"], "C:\\Users\\bob\\Downloads\\invoice.pdf.exe")
        self.assertEqual(info["arguments"], "-k secret")

    def test_hive_type(self):
        self.assertEqual(windows_scan.hive_type("x", ["Select", "ControlSet001", "Setup"], ""), "SYSTEM")
        self.assertEqual(windows_scan.hive_type("x", ["SAM"], ""), "SAM")
        self.assertEqual(windows_scan.hive_type("x", ["Software", "Environment", "Console"], ""), "NTUSER")
        self.assertEqual(windows_scan.hive_type("x", [], "\\??\\C:\\Windows\\System32\\config\\SOFTWARE"), "SOFTWARE")

    @unittest.skipUnless(have("dissect.eventlog") or have("Evtx"), "no EVTX parser installed")
    def test_generated_case_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            gen_windows.main(d)
            case = os.path.join(d, "win_case")
            files = [os.path.join(case, f) for f in sorted(os.listdir(case))]
            ctx = utils.Context(case, "windows", out_root=os.path.join(d, "r"), quiet=True, timeout=60)
            data = windows_scan.scan(ctx, files)
            flags = {f["flag"] for f in data["flags"]}
            self.assertIn("flag{evtx_scriptblock_reassembled}", flags)
            self.assertIn("flag{encoded_powershell_in_4688}", flags)


# ---------------------------------------------------------------------------
# Final pass: secrets of the run reused on what stayed locked
# ---------------------------------------------------------------------------


class FinalPass(unittest.TestCase):
    def setUp(self):
        STORE.reset()
        forensic._pending.clear()
        forensic._blob_ids.clear()
        self.addCleanup(STORE.reset)

    def args(self, out):
        import argparse
        ap = argparse.ArgumentParser()
        utils.add_common_args(ap)
        a = ap.parse_args(["-o", out, "-q"])
        a.module, a.streams, a.vol = "auto", 10, None
        return a

    def test_detect_new_types(self):
        with tempfile.TemporaryDirectory() as d:
            def w(name, data):
                p = os.path.join(d, name)
                with open(p, "wb") as fh:
                    fh.write(data)
                return p
            self.assertEqual(forensic.detect(w("c", elf_core([(0, b"x" * 64)]))), "coredump")
            self.assertEqual(forensic.detect(w("m", b"MDMP" + bytes(60))), "coredump")
            self.assertEqual(forensic.detect(w("e", b"ElfFile\x00" + bytes(60))), "windows")
            self.assertEqual(forensic.detect(w("h", b"regf" + bytes(60))), "windows")

    def test_encrypted_file_opened_by_a_key_seen_elsewhere(self):
        with tempfile.TemporaryDirectory() as d:
            blob = os.path.join(d, "secret.bin")
            with open(blob, "wb") as fh:
                fh.write(cryptotry.rc4(b"Rc4P4ssw0rd", b"loot: " + FLAG.encode() + b" " + os.urandom(64).hex().encode()))
            forensic.note_blobs([blob], 0)
            self.assertEqual([p.what for p in forensic._pending], ["blob"])
            STORE.harvest("openssl rc4 -k Rc4P4ssw0rd -in loot -out secret.bin", "notes")
            forensic.final_pass(self.args(os.path.join(d, "out")))
            summaries = []
            for root, _dirs, files in os.walk(os.path.join(d, "out")):
                summaries += [os.path.join(root, f) for f in files if f == "summary.json"]
            text = "".join(open(p).read() for p in summaries)
            self.assertIn(FLAG, text)
            self.assertTrue(forensic._pending[0].done)

    @unittest.skipUnless(utils.which("7z") and utils.which("zip"), "7z / zip not installed")
    def test_locked_archive_retried(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "loot.txt")
            with open(src, "w") as fh:
                fh.write(FLAG)
            z = os.path.join(d, "a.zip")
            subprocess.run(["zip", "-q", "-j", "-P", "N0tInAnyList!", z, src], check=True)
            a = self.args(os.path.join(d, "out"))
            forensic.run_one(z, a)
            self.assertEqual([p.what for p in forensic._pending], ["archive"])
            STORE.harvest("zip -P 'N0tInAnyList!' a.zip loot.txt", "script")
            forensic.final_pass(a)
            self.assertTrue(forensic._pending[0].done)


# ---------------------------------------------------------------------------
# raw streams, PNG repair, audio decoders, HTML report
# ---------------------------------------------------------------------------

def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def tcp_pkt(n, src, sport, dst, dport, seq, payload=b"", flags=0x18):
    p = pcapreader.Packet(n, float(n))
    p.src, p.dst, p.proto, p.sport, p.dport = src, dst, 6, sport, dport
    p.fields = {"tcp.seq": (seq, 4), "tcp.flags": (flags, 1)}
    p.payload = payload
    return p


def udp_pkt(n, src, sport, dst, dport, payload):
    p = pcapreader.Packet(n, float(n))
    p.src, p.dst, p.proto, p.sport, p.dport = src, dst, 17, sport, dport
    p.payload = payload
    return p


def tcp_send(data, isn, mss=100, start=1):
    pk = [tcp_pkt(start, "10.0.0.1", 5000, "10.0.0.2", 4444, isn, flags=0x02)]
    segs = [tcp_pkt(start + 1 + i, "10.0.0.1", 5000, "10.0.0.2", 4444, (isn + 1 + off) & 0xFFFFFFFF,
                    data[off:off + mss]) for i, off in enumerate(range(0, len(data), mss))]
    if len(segs) > 5:
        segs[1], segs[3] = segs[3], segs[1]      # out of order
        segs.insert(5, segs[2])                   # retransmission
    return pk + segs


def zip_bytes(name, text):
    import io
    import zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, text)
    return b.getvalue()


class RawStreams(unittest.TestCase):
    def test_tcp_reassembly(self):
        data = bytes(range(256)) * 8
        fl = streams.flows(tcp_send(data, 1000))
        self.assertEqual(len(fl), 1)
        self.assertEqual(streams.flow_bytes(fl[0]), (data, 0))

    def test_tcp_sequence_wraps(self):
        data = os.urandom(1500)
        fl = streams.flows(tcp_send(data, 0xFFFFFF00))
        self.assertEqual(streams.flow_bytes(fl[0])[0], data)

    def test_hole_is_zero_filled(self):
        pk = [tcp_pkt(1, "a", 1, "b", 2, 99, flags=0x02), tcp_pkt(2, "a", 1, "b", 2, 100, b"AAAA"),
              tcp_pkt(3, "a", 1, "b", 2, 108, b"CCCC")]
        self.assertEqual(streams.flow_bytes(streams.flows(pk)[0]), (b"AAAA\0\0\0\0CCCC", 1))

    def test_files_found(self):
        z = zip_bytes("a.txt", "x" * 100)
        png = b"\x89PNG\r\n\x1a\n" + b"\0" * 40
        self.assertEqual(streams.find_files(z), [(0, "zip")])
        self.assertEqual(streams.find_files(b"hello " * 10 + png), [(60, "png")])
        enc = b"data follows\n" + base64.encodebytes(z) + b"\nbye"
        layers = streams.decoded_layers(enc)
        self.assertEqual([(l[0], streams.file_type(l[2])) for l in layers], [("base64", "zip")])
        self.assertIsNone(streams.file_type(b"just some text, nothing else"))

    def test_extract_sends_files_to_their_module(self):
        z = zip_bytes("loot/flag.txt", "padding\n" * 30 + "flag{raw_tcp_zip}")
        pk = tcp_send(z, 5, mss=20)
        pk += [udp_pkt(100 + i, "10.0.0.3", 7000, "10.0.0.4", 9999, ln + b"\n")
               for i, ln in enumerate(base64.encodebytes(z).split(b"\n")) if ln]
        pk += [udp_pkt(200, "10.0.0.3", 53, "10.0.0.4", 53, b"dns is skipped")]
        with tempfile.TemporaryDirectory() as d:
            ctx = utils.Context(os.path.join(d, "c.pcap"), "network", out_root=d, quiet=True)
            streams.extract(ctx, pk)
            kids = sorted(os.path.basename(c) for c in ctx.children)
            self.assertEqual(kids, ["tcp_0001_at0.zip", "udp_0002_base64_at0.zip"])
            for c in ctx.children:
                with open(c, "rb") as fh:
                    self.assertEqual(fh.read(), z)
            index = _read(os.path.join(ctx.outdir, "streams_raw", "index.tsv"))
            self.assertIn("10.0.0.1:5000 > 10.0.0.2:4444", index)
            self.assertNotIn(":53", index)

    def test_http_left_to_export_objects(self):
        pk = tcp_send(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n" + zip_bytes("a", "b" * 400), 1, mss=60)
        with tempfile.TemporaryDirectory() as d:
            ctx = utils.Context(os.path.join(d, "c.pcap"), "network", out_root=d, quiet=True)
            streams.extract(ctx, pk)
            self.assertEqual(ctx.children, [])


def build_png(w, h, color=2, rows=None):
    import zlib as z
    stride = w * {0: 1, 2: 3, 6: 4}[color]
    raw = b"".join(b"\0" + (rows(y) if rows else bytes([y % 256]) * stride) for y in range(h))
    ihdr = struct.pack(">IIBBBBB", w, h, 8, color, 0, 0, 0)
    return (pngfix.SIG + pngfix.chunk(b"IHDR", ihdr) + pngfix.chunk(b"IDAT", z.compress(raw))
            + pngfix.chunk(b"IEND", b""))


def set_ihdr(png, w=None, h=None, fix_crc=False):
    body = bytearray(png[16:29])
    if w:
        body[0:4] = struct.pack(">I", w)
    if h:
        body[4:8] = struct.pack(">I", h)
    out = bytearray(png)
    out[16:29] = body
    if fix_crc:
        out[29:33] = struct.pack(">I", zlib.crc32(b"IHDR" + bytes(body)) & 0xFFFFFFFF)
    return bytes(out)


class PngRepair(unittest.TestCase):
    def test_clean_png_untouched(self):
        rep = pngfix.repair(build_png(30, 20))
        self.assertEqual((rep.fixes, rep.fixed), ([], None))

    def test_height_from_crc(self):
        rep = pngfix.repair(set_ihdr(build_png(60, 90), h=40))
        self.assertEqual((rep.width, rep.height), (60, 90))
        self.assertEqual(pngfix.repair(rep.fixed).fixes, [])

    def test_width_from_crc(self):
        rep = pngfix.repair(set_ihdr(build_png(77, 20), w=50))
        self.assertEqual((rep.width, rep.height), (77, 20))

    def test_both_sides_from_crc(self):
        rep = pngfix.repair(set_ihdr(build_png(33, 21), w=10, h=10))
        self.assertEqual((rep.width, rep.height), (33, 21))

    def test_height_from_pixel_data_when_crc_recomputed(self):
        rep = pngfix.repair(set_ihdr(build_png(40, 120, color=0), h=30, fix_crc=True))
        self.assertEqual(rep.height, 120)
        self.assertTrue(any("120 rows" in f for f in rep.fixes))

    def test_signature_chunk_names_and_iend(self):
        png = build_png(8, 8)
        png = b"\0" * 8 + png[8:]
        png = png.replace(b"IDAT", b"idat", 1)
        png = png[:png.find(b"IEND") - 4]
        rep = pngfix.repair(png)
        self.assertEqual(rep.fixed, build_png(8, 8))
        self.assertEqual(len(rep.fixes), 3)

    def test_text_and_unknown_chunks_extracted(self):
        png = build_png(4, 4)
        i = png.find(b"IDAT") - 4
        ztxt = pngfix.chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(b"flag{in_ztxt}"))
        priv = pngfix.chunk(b"flAg", b"secret bytes")
        rep = pngfix.repair(png[:i] + ztxt + priv + png[i:])
        self.assertIsNone(rep.fixed)
        names = [n for n, _ in rep.extra]
        self.assertTrue(any(n.startswith("zTXt") for n in names) and any("flAg" in n for n in names))
        self.assertIn(b"flag{in_ztxt}", b"".join(b for _, b in rep.extra))

    def test_damaged_signature_detected_as_png(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.bin")
            with open(p, "wb") as fh:
                fh.write(b"\0" * 8 + build_png(4, 4)[8:])
            self.assertEqual(stego_scan.kind(p), "png")


@unittest.skipUnless(have("numpy"), "numpy not installed")
class AudioDecoders(unittest.TestCase):
    RATE = 8000
    MORSE = {v: k for k, v in audio.MORSE.items()}

    def tone(self, freqs, sec):
        import numpy as np
        t = np.arange(int(self.RATE * sec)) / self.RATE
        return sum(np.sin(2 * np.pi * f * t) for f in freqs) * 0.3 / len(freqs)

    def gap(self, sec):
        import numpy as np
        return np.zeros(int(self.RATE * sec))

    def morse(self, text, unit, freq=700):
        import numpy as np
        parts = [self.gap(0.3)]
        for word in text.split():
            for ch in word:
                for sym in self.MORSE[ch]:
                    parts += [self.tone([freq], unit if sym == "." else 3 * unit), self.gap(unit)]
                parts.append(self.gap(2 * unit))
            parts.append(self.gap(4 * unit))
        x = np.concatenate(parts)
        return x + np.random.default_rng(1).normal(0, 0.01, len(x))

    def test_morse_any_speed(self):
        for unit in (0.04, 0.08, 0.2):
            self.assertEqual(audio.morse_decode(self.morse("SOS 2024 CTF_FLAG", unit))[0], "SOS 2024 CTF_FLAG")

    def test_no_morse_in_noise_or_dtmf(self):
        import numpy as np
        rng = np.random.default_rng(2)
        self.assertIsNone(audio.morse_decode(rng.normal(0, 0.2, self.RATE * 3)))
        keys = np.concatenate([np.concatenate([self.tone([697, 1209], 0.1), self.gap(0.1)]) for _ in range(20)])
        self.assertIsNone(audio.morse_decode(keys))

    def dtmf(self, keys, press=0.08, gap=0.06, letter_gap=None):
        import numpy as np
        f = {"1": (697, 1209), "2": (697, 1336), "3": (697, 1477), "4": (770, 1209), "5": (770, 1336),
             "6": (770, 1477), "7": (852, 1209), "8": (852, 1336), "9": (852, 1477), "0": (941, 1336),
             "*": (941, 1209), "#": (941, 1477)}
        parts = [self.gap(0.2)]
        for grp in keys:
            for k in grp:
                parts += [self.tone(f[k], press), self.gap(gap)]
            if letter_gap:
                parts.append(self.gap(letter_gap))
        return np.concatenate(parts)

    def test_dtmf_digits_and_decimal_ascii(self):
        digits = "".join(str(ord(c)) for c in "flag{d}")
        presses = audio.dtmf_presses(self.dtmf([digits]))
        got = "".join(k for k, _s, _e in presses)
        self.assertEqual(got, digits)
        self.assertEqual(audio.decimal_ascii(got), "flag{d}")
        self.assertEqual(audio.dtmf_presses(self.dtmf(["*#0"]))[1][0], "#")

    def test_dtmf_multitap(self):
        x = self.dtmf(["44", "33", "555", "555", "666"], letter_gap=0.4)
        self.assertEqual(audio.multitap(audio.dtmf_presses(x)), "hello")

    def test_decimal_ascii_rejects_non_text(self):
        self.assertIsNone(audio.decimal_ascii("000000"))
        self.assertIsNone(audio.decimal_ascii("12"))


class HtmlReport(unittest.TestCase):
    def report(self, root, name, target, flags=(), module="stego"):
        d = os.path.join(root, name)
        os.makedirs(d)
        data = {"target": target, "module": module, "elapsed_seconds": 1,
                "flags": [{"flag": f, "encoding": "plain", "source": "x.txt"} for f in flags],
                "possible_flags": [], "notes": ["note <b>bold</b>"], "artifacts": [], "tools": {"file": "ok"}}
        with open(os.path.join(d, "summary.json"), "w") as fh:
            json.dump(data, fh)
        with open(os.path.join(d, "out file.txt"), "w") as fh:
            fh.write("x")
        return d

    def test_index_tree_and_inherited_flags(self):
        with tempfile.TemporaryDirectory() as root:
            parent = self.report(root, "stego_a.png_1", "/work/a.png")
            self.report(root, "stego_fixed.png_2", f"/work/ftk-reports/{os.path.basename(parent)}/fixed.png",
                        flags=["flag{child}"])
            htmlreport.write_index(root, rerender=True)
            index = _read(os.path.join(root, "index.html"))
            self.assertLess(index.index("a.png"), index.index("fixed.png"))
            self.assertIn("extracted: ", index)
            page = _read(os.path.join(parent, "report.html"))
            self.assertIn("flag{child}", page)
            self.assertIn("extracted from this file", page)
            self.assertIn("note &lt;b&gt;bold&lt;/b&gt;", page)
            self.assertIn('href="out%20file.txt"', page)

    def test_hostile_names_escaped(self):
        with tempfile.TemporaryDirectory() as root:
            self.report(root, "generic_x_1", "/work/<script>alert(1)</script>.bin", flags=["flag{<i>}"])
            htmlreport.write_index(root, rerender=True)
            for f in ("index.html", os.path.join("generic_x_1", "report.html")):
                html_text = _read(os.path.join(root, f))
                self.assertNotIn("<script>", html_text)
                self.assertNotIn("<i>", html_text)


if __name__ == "__main__":
    unittest.main()
