#!/usr/bin/env python3
"""Steganography triage for images and audio.

- Metadata (exiftool), structure checks (pngcheck), trailing data after
  PNG IEND / JPEG EOI / GIF trailer.
- binwalk scan + extraction, zsteg -a (PNG/BMP).
- steghide with an empty password, stegseek seed check + wordlist crack (JPEG/BMP/WAV/AU).
- PNG repair: signature, size hidden by an edited IHDR (from the CRC or the pixel
  data), chunk names, CRCs, IEND; text and unknown chunks extracted.
- Bit-plane images and raw LSB streams (needs Pillow), QR codes / barcodes (zbar).
- Audio: spectrogram (sox), morse, DTMF, SSTV images, radio modulations (multimon-ng).
- Flag hunting everywhere.
"""

import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.secrets import STORE  # noqa: E402
from steganography import audio, pngfix  # noqa: E402
from common.utils import (add_common_args, binwalk_extract_cmd, context_from_args, extract_strings,  # noqa: E402
                          find_wordlist, hunt_dir, warn)

STEGHIDE_EXT = {"jpg", "jpeg", "bmp", "wav", "au"}
ZSTEG_EXT = {"png", "bmp"}
LSB_MAX_PIXELS = 1_000_000
AUDIO_EXT = {"wav", "mp3", "flac", "ogg", "au", "aiff", "m4a"}


def kind(path):
    with open(path, "rb") as fh:
        head = fh.read(16)
    if head.startswith(b"\x89PNG\r\n\x1a\n") or head[12:16] == b"IHDR":   # damaged signature too
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head.startswith(b"BM"):
        return "bmp"
    if head.startswith(b"RIFF") and head[8:12] == b"WAVE":
        return "wav"
    if head.startswith(b".snd"):
        return "au"
    if head.startswith(b"fLaC"):
        return "flac"
    if head.startswith(b"OggS"):
        return "ogg"
    if head.startswith(b"ID3") or head[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return "mp3"
    return os.path.splitext(path)[1].lower().lstrip(".") or "unknown"


def png_end(data):
    """Offset right after the IEND chunk, walking the chunk list."""
    pos = 8
    while pos + 8 <= len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        ctype = data[pos + 4:pos + 8]
        pos += 12 + length
        if ctype == b"IEND":
            return pos
    return None


def trailing_data(ctx, k):
    with open(ctx.target, "rb") as fh:
        data = fh.read()
    end = None
    if k == "png":
        end = png_end(data)
    elif k == "jpg":
        i = data.rfind(b"\xff\xd9")
        end = i + 2 if i != -1 else None
    elif k == "gif":
        i = data.rfind(b"\x00\x3b")
        end = i + 2 if i != -1 else None
    if end is None or end >= len(data):
        return
    extra = data[end:]
    if not extra.strip(b"\x00"):
        return
    out = ctx.path("trailing_data.bin")
    with open(out, "wb") as fh:
        fh.write(extra)
    ctx.note(f"{len(extra)} byte(s) after the end of the {k.upper()} -> trailing_data.bin "
             f"(starts with {extra[:16]!r})")
    ctx.artifact(out, "data appended after end of image")
    ctx.hunt_path(out, "trailing_data.bin")
    ctx.add_child(out)


def pillow_analysis(ctx, k):
    try:
        from PIL import Image
    except ImportError:
        warn("Pillow not installed: no bit planes / LSB extraction (pip install pillow)")
        return
    if k not in ("png", "bmp", "gif"):
        return
    try:
        img = Image.open(ctx.target)
        img.load()
    except Exception as e:  # noqa: BLE001
        warn(f"Pillow cannot open image: {e}")
        return
    ctx.note(f"Image: {img.size[0]}x{img.size[1]} mode={img.mode}")
    img = img.convert("RGBA")

    # Bit planes (like StegSolve): channel x bit -> black/white image (LUT, fast)
    planes = ctx.subdir("bitplanes")
    for cname, chan in zip("RGBA", img.split()):
        if cname == "A" and chan.getextrema() == (255, 255):
            continue
        for bit in range(8):
            chan.point(lambda v, b=bit: 255 if (v >> b) & 1 else 0).save(
                os.path.join(planes, f"{cname}_bit{bit}.png"))
    ctx.artifact(planes, "(bit planes, look at *_bit0.png first)")

    # Raw LSB streams (row order, MSB-first packing) for common channel orders.
    # Payloads sit at the start, so only the first LSB_MAX_PIXELS pixels are used.
    px = img.tobytes()[:LSB_MAX_PIXELS * 4]
    lsb_dir = ctx.subdir("lsb")
    orders = {"RGB": [0, 1, 2], "BGR": [2, 1, 0], "R": [0], "G": [1], "B": [2], "RGBA": [0, 1, 2, 3]}
    for name, chans in orders.items():
        bits = bytearray()
        for i in range(0, len(px), 4):
            for c in chans:
                bits.append(px[i + c] & 1)
        out = bytearray()
        for i in range(0, len(bits) - 7, 8):
            b = bits[i:i + 8]
            out.append(b[0] << 7 | b[1] << 6 | b[2] << 5 | b[3] << 4 | b[4] << 3 | b[5] << 2 | b[6] << 1 | b[7])
        p = os.path.join(lsb_dir, f"lsb_{name}.bin")
        with open(p, "wb") as fh:
            fh.write(bytes(out))
        ctx.hunt_path(p, f"lsb/lsb_{name}.bin")
        head = bytes(out[:32])
        if len(head) >= 8 and all(32 <= c < 127 for c in head[:8]):
            ctx.note(f"LSB {name} starts with printable text: {head!r}")


def scan(ctx):
    t = ctx.target
    k = kind(t)
    ctx.note(f"Detected type: {k}")
    ctx.run("file", ["file", "-b", t], "file.txt")
    ctx.run("exiftool", ["exiftool", "-a", "-u", "-g1", t], "exiftool.txt")
    n_a, n_u = extract_strings(t, ctx.path("strings_ascii.txt"), ctx.path("strings_utf16.txt"), min_len=5)
    for name in ("strings_ascii.txt", "strings_utf16.txt"):
        with open(ctx.path(name), encoding="latin-1") as fh:
            ctx.hunt(fh.read(), name)
    ctx.hunt_path(t, "raw file")

    if k == "png":
        ctx.run("pngcheck", ["pngcheck", "-vtp7f", t], "pngcheck.txt")
        pngfix.scan(ctx)
    trailing_data(ctx, k)

    ctx.run("binwalk", ["binwalk", t], "binwalk.txt")
    if ctx.extract:
        bw = ctx.subdir("binwalk_extracted")
        ctx.run("binwalk -e", binwalk_extract_cmd(bw, t), "binwalk_extract.txt", hunt=False)
        hunt_dir(ctx, bw, "binwalk")

    if k in ZSTEG_EXT:
        ctx.run("zsteg", ["zsteg", "-a", t], "zsteg.txt", timeout=min(ctx.timeout, 180))

    if k in STEGHIDE_EXT:
        out = ctx.path("steghide_emptypass.out")
        rc, _ = ctx.run("steghide (empty pass)",
                        ["steghide", "extract", "-sf", t, "-p", "", "-xf", out, "-f"],
                        "steghide.txt")
        if rc == 0 and os.path.isfile(out):
            ctx.note("steghide extracted data with an EMPTY password -> steghide_emptypass.out")
            ctx.artifact(out, "steghide, empty password")
            ctx.hunt_path(out, "steghide_emptypass.out")
            ctx.add_child(out)
        elif steghide_try(ctx, t, list(ctx.passwords) + STORE.passwords()):
            pass
        else:
            ctx.run("stegseek seed", ["stegseek", "--seed", "-sf", t], "stegseek_seed.txt")
            wl = find_wordlist(ctx.wordlist)
            if wl:
                out = ctx.path("stegseek.out")
                rc, _ = ctx.run("stegseek crack", ["stegseek", "--crack", "-sf", t, "-wl", wl, "-xf", out, "-f"],
                                "stegseek.txt")
                if rc == 0 and os.path.isfile(out):
                    ctx.note("stegseek cracked the passphrase -> stegseek.out (see stegseek.txt)")
                    ctx.artifact(out, "stegseek")
                    ctx.hunt_path(out, "stegseek.out")
                    ctx.add_child(out)
                else:
                    ctx.locked.append("steghide")
            else:
                warn("No wordlist found for stegseek (use -w /path/rockyou.txt)")
                ctx.locked.append("steghide")

    if k in AUDIO_EXT:
        spec = ctx.path("spectrogram.png")
        ctx.run("sox spectrogram", ["sox", t, "-n", "spectrogram", "-x", "2000", "-o", spec],
                "sox.txt", hunt=False)
        if os.path.isfile(spec):
            ctx.note("Spectrogram -> spectrogram.png (look for text/QR code)")
            ctx.artifact(spec, "audio spectrogram")
            qr_codes(ctx, spec, "spectrogram.png")
        audio.scan(ctx)

    if k in ("png", "jpg", "gif", "bmp"):
        qr_codes(ctx, t, "image")
        ocr(ctx, t)
    pillow_analysis(ctx, k)
    return ctx.write_summary()


def qr_codes(ctx, path, label):
    """QR codes and barcodes in an image (zbarimg)."""
    rc, out = ctx.run(f"zbarimg ({label})", ["zbarimg", "--raw", "-q", path],
                      "zbarimg.txt" if label == "image" else f"zbarimg_{label}.txt")
    if rc == 0 and out.strip():
        text = out.strip()
        ctx.note(f"QR code / barcode in {label}: {text[:200]}")


OCR_MAX_PIXELS = 8_000_000


def ocr(ctx, path):
    """Text drawn in the image (tesseract), hunted as read and with the usual OCR slips undone."""
    try:
        from PIL import Image
        with Image.open(path) as im:
            if im.size[0] * im.size[1] > OCR_MAX_PIXELS:
                return
    except Exception:  # noqa: BLE001 - unreadable image: nothing to read
        return
    rc, out = ctx.run("tesseract (ocr)", ["tesseract", path, "-", "--psm", "3"], "ocr.txt", hunt=False)
    text = (out or "").split("\n--- stderr")[0].strip()
    if rc != 0 or sum(c.isalnum() for c in text) < 4:
        return
    ctx.note("Text in the image (OCR): " + " ".join(text.split())[:200])
    ctx.hunt(text, "ocr.txt")
    squeezed = "".join(text.split())
    ctx.hunt(squeezed, "ocr.txt (spaces removed)")
    ctx.hunt(squeezed.translate(str.maketrans("()[]", "{}{}")), "ocr.txt (brackets read as braces)")


MAX_STEGHIDE_TRIES = 150


def steghide_try(ctx, t, passwords):
    """Try passwords given with --password or found in the run. True if one works."""
    for i, pw in enumerate(list(dict.fromkeys(p for p in passwords if p))[:MAX_STEGHIDE_TRIES]):
        out = ctx.path(f"steghide_password{i + 1}.out")
        rc, _ = ctx.run(f"steghide (password #{i + 1})",
                        ["steghide", "extract", "-sf", t, "-p", pw, "-xf", out, "-f"], None, hunt=False)
        if rc == 0 and os.path.isfile(out):
            ctx.note(f"steghide extracted data with the password '{pw}' -> {os.path.basename(out)}")
            ctx.artifact(out, "steghide, known password")
            ctx.hunt_path(out, os.path.basename(out))
            ctx.add_child(out)
            return True
    return False


def main(argv=None):
    ap = argparse.ArgumentParser(description="Steganography triage")
    ap.add_argument("target")
    add_common_args(ap)
    args = ap.parse_args(argv)
    if not os.path.isfile(args.target):
        ap.error(f"not a file: {args.target}")
    scan(context_from_args(args, args.target, "stego"))


if __name__ == "__main__":
    main()
