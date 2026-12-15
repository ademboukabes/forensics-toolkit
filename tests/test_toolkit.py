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
from network import pcap_scan  # noqa: E402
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
