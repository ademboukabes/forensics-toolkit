"""Challenges for raw streams, PNG repair and audio signals (known flags).

raw_tcp.pcap  : a zip sent over a bare TCP socket (netcat), segments out of
                order and one retransmitted; flag inside the zip (deflated,
                so not readable in the capture).
udp_b64.pcap  : a PNG sent as base64 lines in UDP datagrams; the flag is in a
                compressed zTXt chunk of that PNG.
png_crc.png   : height lowered in IHDR, CRC left as is; QR code in the hidden rows.
png_data.png  : height lowered and CRC recomputed, PNG signature wiped; text in
                the hidden rows (OCR).
morse.wav     : morse code with noise.
dtmf.wav      : DTMF digits = decimal ASCII codes of the flag.
multitap.wav  : DTMF phone keypad multi-tap message.
sstv.wav      : Robot 36 SSTV transmission of a QR code.
"""
import base64
import io
import math
import random
import struct
import sys
import wave
import zipfile
import zlib

import qrcode
from PIL import Image, ImageDraw, ImageFont
from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap

OUT = sys.argv[1]
random.seed(7)


def font(size):
    for path in ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
                 "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"):
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            pass
    return ImageFont.load_default(size=size)


def qr(text, box=6):
    q = qrcode.QRCode(border=2, box_size=box)
    q.add_data(text)
    q.make(fit=True)
    return q.make_image(fill_color="black", back_color="white").convert("RGB")


# ---------------------------------------------------------------------------
# pcaps
# ---------------------------------------------------------------------------

def tcp_transfer(cli, srv, sport, dport, data, t0, mss=900):
    e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    cs, ss = 7000, 900000
    pk = [e / IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="S", seq=cs),
          e / IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="SA", seq=ss, ack=cs + 1),
          e / IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="A", seq=cs + 1, ack=ss + 1)]
    segs = []
    for off in range(0, len(data), mss):
        segs.append(e / IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="PA", seq=cs + 1 + off,
                                                  ack=ss + 1) / Raw(data[off:off + mss]))
    # reorder two segments and retransmit one
    if len(segs) > 3:
        segs[1], segs[2] = segs[2], segs[1]
        segs.insert(4, segs[0].copy())
    pk += segs
    end = cs + 1 + len(data)
    pk += [e / IP(src=cli, dst=srv) / TCP(sport=sport, dport=dport, flags="FA", seq=end, ack=ss + 1),
           e / IP(src=srv, dst=cli) / TCP(sport=dport, dport=sport, flags="FA", seq=ss + 1, ack=end + 1)]
    for i, p in enumerate(pk):
        p.time = t0 + i * 0.01
    return pk


def raw_tcp():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("loot/notes.txt", "exfiltrated notes\n" * 40 + "flag{netcat_zip_carved}\n" + "eof\n" * 20)
        z.writestr("loot/random.bin", bytes(random.getrandbits(8) for _ in range(6000)))
    data = buf.getvalue()
    assert b"flag{" not in data
    shell = tcp_transfer("10.1.1.5", "10.1.1.9", 51000, 22222,
                         b"id\nuid=0(root) gid=0(root)\nls /tmp\nloot.zip\n", 1700000000.0)
    zipped = tcp_transfer("10.1.1.5", "10.1.1.9", 51001, 4444, data, 1700000005.0)
    wrpcap(f"{OUT}/raw_tcp.pcap", shell + zipped)


def png_with_ztxt(flag):
    img = Image.new("RGB", (48, 48), (200, 40, 40))
    b = io.BytesIO()
    img.save(b, "PNG")
    png = b.getvalue()
    body = b"Comment\x00\x00" + zlib.compress(flag.encode() * 3)
    ch = struct.pack(">I", len(body)) + b"zTXt" + body + struct.pack(">I", zlib.crc32(b"zTXt" + body) & 0xFFFFFFFF)
    i = png.find(b"IDAT") - 4
    return png[:i] + ch + png[i:]


def udp_b64():
    png = png_with_ztxt("flag{udp_base64_png_ztxt}")
    assert b"flag{" not in png
    text = base64.b64encode(png)
    lines = [text[i:i + 76] + b"\n" for i in range(0, len(text), 76)]
    pk = []
    t = 1700000100.0
    for i, ln in enumerate(lines):
        p = Ether() / IP(src="10.2.2.7", dst="10.2.2.1") / UDP(sport=40000, dport=9999) / Raw(ln)
        p.time = t + i * 0.05
        pk.append(p)
        if i % 3 == 0:   # unrelated traffic in between
            q = Ether() / IP(src="10.2.2.7", dst="10.2.2.1") / UDP(sport=40001, dport=514) / Raw(b"<13>syslog ok")
            q.time = t + i * 0.05 + 0.01
            pk.append(q)
    wrpcap(f"{OUT}/udp_b64.pcap", pk)


# ---------------------------------------------------------------------------
# PNGs
# ---------------------------------------------------------------------------

def set_height(png, h, fix_crc):
    ihdr = bytearray(png[16:29])
    ihdr[4:8] = struct.pack(">I", h)
    out = bytearray(png)
    out[16:29] = ihdr
    if fix_crc:
        out[29:33] = struct.pack(">I", zlib.crc32(b"IHDR" + bytes(ihdr)) & 0xFFFFFFFF)
    return bytes(out)


def png_crc():
    img = Image.new("RGB", (420, 460), "white")
    d = ImageDraw.Draw(img)
    d.text((20, 40), "Nothing to see here", fill="black", font=font(28))
    img.paste(qr("flag{png_height_from_crc}", 7), (60, 200))
    b = io.BytesIO()
    img.save(b, "PNG")
    open(f"{OUT}/png_crc.png", "wb").write(set_height(b.getvalue(), 150, fix_crc=False))


def png_data():
    img = Image.new("L", (900, 260), 255)
    d = ImageDraw.Draw(img)
    d.text((20, 20), "holiday picture", fill=0, font=font(36))
    d.text((20, 170), "flag{rows_from_idat}", fill=0, font=font(48))
    b = io.BytesIO()
    img.save(b, "PNG")
    png = set_height(b.getvalue(), 100, fix_crc=True)
    open(f"{OUT}/png_data.png", "wb").write(b"\x00" * 8 + png[8:])


# ---------------------------------------------------------------------------
# audio
# ---------------------------------------------------------------------------

RATE = 44100


def write_wav(path, samples, rate=RATE):
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(b"".join(struct.pack("<h", max(-32767, min(32767, int(s * 32767)))) for s in samples))


def tone(freqs, seconds, amp=0.35):
    n = int(RATE * seconds)
    return [amp * sum(math.sin(2 * math.pi * f * i / RATE) for f in freqs) / len(freqs) for i in range(n)]


def silence(seconds):
    return [0.0] * int(RATE * seconds)


def noisy(samples, level=0.02):
    return [s + random.uniform(-level, level) for s in samples]


MORSE = {"A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.", "G": "--.", "H": "....",
         "I": "..", "J": ".---", "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---", "P": ".--.",
         "Q": "--.-", "R": ".-.", "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
         "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
         "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.", "_": "..--.-"}


def morse():
    unit = 0.06
    s = silence(0.5)
    for wi, word in enumerate("FLAG IS M0RS3_D3C0D3D".split()):
        if wi:
            s += silence(7 * unit)
        for ci, ch in enumerate(word):
            if ci:
                s += silence(3 * unit)
            for si, sym in enumerate(MORSE[ch]):
                if si:
                    s += silence(unit)
                s += tone([650], unit if sym == "." else 3 * unit)
    s += silence(0.5)
    write_wav(f"{OUT}/morse.wav", noisy(s))


DTMF = {"1": (697, 1209), "2": (697, 1336), "3": (697, 1477), "4": (770, 1209), "5": (770, 1336),
        "6": (770, 1477), "7": (852, 1209), "8": (852, 1336), "9": (852, 1477), "0": (941, 1336),
        "*": (941, 1209), "#": (941, 1477)}


def dtmf():
    digits = "".join(str(ord(c)) for c in "flag{dtmf_decimal_ascii}")
    s = silence(0.3)
    for d in digits:
        s += tone(DTMF[d], 0.09) + silence(0.07)
    write_wav(f"{OUT}/dtmf.wav", noisy(s, 0.01))


def multitap():
    keys = {c: k for k, letters in {"2": "abc", "3": "def", "4": "ghi", "5": "jkl", "6": "mno", "7": "pqrs",
                                    "8": "tuv", "9": "wxyz"}.items() for c in letters}
    pads = {"2": "abc", "3": "def", "4": "ghi", "5": "jkl", "6": "mno", "7": "pqrs", "8": "tuv", "9": "wxyz"}
    s = silence(0.3)
    for c in "keypadmessage":
        k = keys[c]
        for _ in range(pads[k].index(c) + 1):
            s += tone(DTMF[k], 0.08) + silence(0.06)
        s += silence(0.35)
    write_wav(f"{OUT}/multitap.wav", noisy(s, 0.01))


def sstv():
    from pysstv.color import Robot36
    img = Image.new("RGB", (320, 240), "white")
    code = qr("flag{sstv_qr_decoded}", 6).resize((220, 220), Image.NEAREST)
    img.paste(code, (50, 10))
    Robot36(img, 44100, 16).write_wav(f"{OUT}/sstv.wav")


raw_tcp()
udp_b64()
png_crc()
png_data()
morse()
dtmf()
multitap()
sstv()
