"""Audio signals hidden in a sound file: morse, DTMF, SSTV, radio modulations.

- morse: tone envelope (Goertzel on the dominant frequency), on/off runs,
  dit length estimated from the data, so any speed works;
- DTMF: Goertzel on the 8 DTMF frequencies, key presses with their timing,
  read as digits, as phone multi-tap text (444 33 -> "ie") and as decimal ASCII;
- SSTV: every image in the recording (Scottie, Martin, Robot, PD... modes
  detected from the VIS header), saved and sent to the stego module;
- multimon-ng: POCSAG, FLEX, AFSK1200 (APRS), EAS, ZVEI/CCIR tones.

Audio is first converted by sox to mono 16-bit PCM, so every format sox
reads works (wav, mp3, flac, ogg, au...).
"""

import os
import shutil
import subprocess

RATE = 8000                 # morse / DTMF analysis rate
MULTIMON_RATE = 22050       # what multimon-ng expects
MAX_SECONDS = 15 * 60
FRAME = 0.010               # 10 ms analysis frames

MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G", "....": "H",
    "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O", ".--.": "P",
    "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9", ".-.-.-": ".", "--..--": ",",
    "..--..": "?", ".----.": "'", "-.-.--": "!", "-..-.": "/", "-.--.": "(", "-.--.-": ")", ".-...": "&",
    "---...": ":", "-.-.-.": ";", "-...-": "=", ".-.-.": "+", "-....-": "-", "..--.-": "_", ".-..-.": '"',
    "...-..-": "$", ".--.-.": "@",
}
DTMF_LOW = (697, 770, 852, 941)
DTMF_HIGH = (1209, 1336, 1477, 1633)
DTMF_KEYS = ("123A", "456B", "789C", "*0#D")
MULTITAP = {"2": "abc", "3": "def", "4": "ghi", "5": "jkl", "6": "mno", "7": "pqrs", "8": "tuv", "9": "wxyz",
            "0": " "}


def _np():
    try:
        import numpy
        return numpy
    except ImportError:
        return None


def load(ctx, path, rate):
    """Mono float samples at `rate` (via sox), or None."""
    np = _np()
    if np is None or not shutil.which("sox"):
        return None
    try:
        p = subprocess.run(["sox", path, "-t", "raw", "-e", "signed-integer", "-b", "16", "-c", "1",
                            "-r", str(rate), "-", "trim", "0", str(MAX_SECONDS)],
                           capture_output=True, timeout=min(ctx.timeout, 300))
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0 or len(p.stdout) < rate // 5:
        return None
    x = np.frombuffer(p.stdout[:len(p.stdout) // 2 * 2], dtype="<i2").astype("float32") / 32768.0
    return x


def goertzel_frames(x, rate, freqs, frame):
    """Power of each frequency in consecutive frames: array (frames, len(freqs))."""
    np = _np()
    n = int(rate * frame)
    count = len(x) // n
    if count == 0:
        return np.zeros((0, len(freqs)))
    blocks = x[:count * n].reshape(count, n) * np.hanning(n)
    t = np.arange(n) / rate
    out = np.empty((count, len(freqs)), dtype="float64")
    for j, f in enumerate(freqs):
        c = np.cos(2 * np.pi * f * t)
        s = np.sin(2 * np.pi * f * t)
        out[:, j] = (blocks @ c) ** 2 + (blocks @ s) ** 2
    return out


def runs(bits):
    """[(value, length)] run-length encoding of a boolean sequence."""
    out = []
    for b in bits:
        if out and out[-1][0] == b:
            out[-1][1] += 1
        else:
            out.append([b, 1])
    return [(v, n) for v, n in out]


def _threshold(values):
    """Split point between the low and high groups of values (Otsu on log power)."""
    np = _np()
    v = np.log10(values + 1e-12)
    lo, hi = np.percentile(v, 5), np.percentile(v, 99)
    if hi - lo < 1.0:          # less than 10 dB of contrast: no on/off keying
        return None
    best, best_t = -1, None
    for t in np.linspace(lo, hi, 64)[1:-1]:
        a, b = v[v < t], v[v >= t]
        if len(a) == 0 or len(b) == 0:
            continue
        score = len(a) * len(b) * (a.mean() - b.mean()) ** 2
        if score > best:
            best, best_t = score, t
    return None if best_t is None else 10 ** best_t


# ---------------------------------------------------------------------------
# morse
# ---------------------------------------------------------------------------

def dominant_tone(x, rate):
    np = _np()
    n = min(len(x), rate * 60)
    spec = np.abs(np.fft.rfft(x[:n] * np.hanning(n)))
    freqs = np.fft.rfftfreq(n, 1 / rate)
    band = (freqs > 200) & (freqs < 3500)
    if not band.any():
        return None
    return float(freqs[band][np.argmax(spec[band])])


def morse_decode(x, rate=RATE):
    """(text, symbols) or None when the audio is not on/off keyed."""
    np = _np()
    f = dominant_tone(x, rate)
    if f is None:
        return None
    frame = 0.005
    p = goertzel_frames(x, rate, [f], frame)[:, 0]
    if len(p) < 20:
        return None
    t = _threshold(p)
    if t is None:
        return None
    seq = runs(list(p >= t))
    # drop glitches of one frame
    seq = [(v, n) for v, n in seq if n > 1] or seq
    merged = []
    for v, n in seq:
        if merged and merged[-1][0] == v:
            merged[-1] = (v, merged[-1][1] + n)
        else:
            merged.append((v, n))
    # leading / trailing silence is not a gap
    while merged and not merged[0][0]:
        merged.pop(0)
    while merged and not merged[-1][0]:
        merged.pop()
    ons = np.array([n for v, n in merged if v], dtype=float)
    if len(ons) < 4:
        return None
    # dit length: the short-on cluster (two-means on durations)
    lo, hi = ons.min(), ons.max()
    for _ in range(20):
        mid = (lo + hi) / 2
        a, b = ons[ons <= mid], ons[ons > mid]
        if len(a) == 0 or len(b) == 0:
            break
        lo, hi = a.mean(), b.mean()
    # real morse: dits and dahs, a dah about 3 dits, each group of a steady length
    # (DTMF, SSTV, music or speech fail at least one of these)
    if not 2.0 <= hi / max(lo, 1e-9) <= 4.5:
        return None
    dits, dahs = ons[ons <= (lo + hi) / 2], ons[ons > (lo + hi) / 2]
    if len(dahs) < 2 or len(dits) < 2:
        return None
    if dits.std() > 0.35 * dits.mean() or dahs.std() > 0.35 * dahs.mean():
        return None
    unit = lo
    out, sym, word = [], "", []
    symbols = []
    for v, n in merged:
        u = n / unit
        if v:
            sym += "." if u < 2 else "-"
        else:
            if u < 2:
                continue
            word.append(sym)
            symbols.append(sym)
            sym = ""
            if u >= 5:
                out.append(word)
                word = []
    if sym:
        word.append(sym)
        symbols.append(sym)
    if word:
        out.append(word)
    if len(symbols) < 3:
        return None
    known = sum(1 for s in symbols if s in MORSE)
    if known / len(symbols) < 0.8:
        return None
    if sum(1 for s in symbols if s in (".", "-")) > 0.6 * len(symbols):
        return None          # mostly E / T: clicks or pulses, not text
    text = " ".join("".join(MORSE.get(s, "?") for s in w) for w in out)
    code = " / ".join(" ".join(w) for w in out)
    return text, code


# ---------------------------------------------------------------------------
# DTMF
# ---------------------------------------------------------------------------

def dtmf_presses(x, rate=RATE):
    """[(key, start_s, end_s)] of DTMF key presses."""
    np = _np()
    freqs = DTMF_LOW + DTMF_HIGH
    p = goertzel_frames(x, rate, freqs, 0.020)
    if len(p) == 0:
        return []
    total = p.sum(axis=1)
    floor = np.percentile(total, 20)
    keys = []
    for row in range(len(p)):
        lowp, highp = p[row, :4], p[row, 4:]
        li, hi = int(lowp.argmax()), int(highp.argmax())
        lsorted, hsorted = np.sort(lowp), np.sort(highp)
        strong = total[row] > max(floor * 10, 1e-6)
        clear = lsorted[-1] > 8 * lsorted[-2] and hsorted[-1] > 8 * hsorted[-2]
        # both tones present at a sensible ratio (twist)
        twist = 0.05 < lowp[li] / max(highp[hi], 1e-12) < 20
        keys.append(DTMF_KEYS[li][hi] if strong and clear and twist else None)
    presses = []
    i = 0
    while i < len(keys):
        k = keys[i]
        if k is None:
            i += 1
            continue
        j = i
        while j + 1 < len(keys) and keys[j + 1] == k:
            j += 1
        if j - i + 1 >= 2:       # at least 40 ms
            presses.append((k, i * 0.020, (j + 1) * 0.020))
        i = j + 1
    # one press interrupted by a lost frame is still one press
    merged = []
    for k, s, e in presses:
        if merged and merged[-1][0] == k and s - merged[-1][2] <= 0.020:
            merged[-1] = (k, merged[-1][1], e)
        else:
            merged.append((k, s, e))
    return merged


def multitap(presses):
    """Phone keypad multi-tap text: presses of the same key close together form one letter."""
    if len(presses) < 2:
        return None
    gaps = [presses[i + 1][1] - presses[i][2] for i in range(len(presses) - 1)]
    lo, hi = min(gaps), max(gaps)
    if hi < 1.8 * lo:
        return None              # no short / long gap pattern
    cut = (lo + hi) / 2
    for _ in range(20):
        a = [g for g in gaps if g <= cut]
        b = [g for g in gaps if g > cut]
        if not a or not b:
            return None
        cut = (sum(a) / len(a) + sum(b) / len(b)) / 2
    groups, cur = [], presses[0][0]
    for i, g in enumerate(gaps):
        nxt = presses[i + 1][0]
        if g <= cut and nxt == cur[-1]:
            cur += nxt
        else:
            groups.append(cur)
            cur = nxt
    groups.append(cur)
    out = []
    for grp in groups:
        letters = MULTITAP.get(grp[0])
        if not letters:
            out.append(grp)
            continue
        out.append(letters[(len(grp) - 1) % len(letters)])
    return "".join(out)


def decimal_ascii(digits):
    """Digits read as ASCII codes (2 or 3 digits each), if that gives text."""
    out, i = [], 0
    while i < len(digits):
        for n in (3, 2):
            chunk = digits[i:i + n]
            if len(chunk) == n and chunk.isdigit() and 32 <= int(chunk) <= 126 and not (n == 3 and chunk[0] != "1"):
                out.append(chr(int(chunk)))
                i += n
                break
        else:
            return None
    text = "".join(out)
    return text if len(text) >= 3 else None


# ---------------------------------------------------------------------------
# SSTV, multimon-ng
# ---------------------------------------------------------------------------

def sstv_images(ctx, path):
    """Decode SSTV images; returns the saved paths."""
    try:
        import sstv
    except ImportError:
        return []
    wav = path
    if not open(path, "rb").read(12)[8:12] == b"WAVE":
        wav = ctx.path("audio_for_sstv.wav")
        r = subprocess.run(["sox", path, "-c", "1", "-b", "16", wav], capture_output=True)
        if r.returncode != 0:
            return []
    try:
        images = sstv.decode_from_wav(wav)
    except Exception as e:  # noqa: BLE001 - any decoder failure means "no SSTV"
        ctx.tools["sstv"] = f"error ({e.__class__.__name__})"
        return []
    ctx.tools["sstv"] = "ok"
    out = []
    for i, img in enumerate(images):
        mode = img.info.get("sstv_mode")
        complete = img.info.get("sstv_complete", True)
        p = ctx.path("sstv", f"sstv_{i + 1}.png")
        img.save(p)
        out.append(p)
        ctx.note(f"SSTV image {i + 1} decoded ({getattr(mode, 'name', None) or mode}"
                 f"{'' if complete else ', cut before its end'}) -> sstv/{os.path.basename(p)}: look at it")
    return out


def multimon(ctx, path):
    if not shutil.which("multimon-ng") or not shutil.which("sox"):
        return
    raw = ctx.path("audio_22050.raw")
    r = subprocess.run(["sox", path, "-t", "raw", "-e", "signed-integer", "-b", "16", "-c", "1",
                        "-r", str(MULTIMON_RATE), raw, "trim", "0", str(MAX_SECONDS)], capture_output=True)
    if r.returncode != 0:
        return
    demods = ["POCSAG512", "POCSAG1200", "POCSAG2400", "FLEX", "AFSK1200", "EAS", "ZVEI1", "CCIR", "FMSFSK"]
    argv = ["multimon-ng", "-q", "-t", "raw", "-c"]
    for d in demods:
        argv += ["-a", d]
    _, out = ctx.run("multimon-ng", argv + [raw], "multimon.txt", timeout=min(ctx.timeout, 300))
    os.remove(raw)
    lines = [ln for ln in out.splitlines() if ":" in ln and not ln.startswith(("multimon", "Enabled", "$"))]
    if lines:
        ctx.note(f"multimon-ng decoded {len(lines)} radio message(s) -> multimon.txt: {lines[0][:120]}")


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def scan(ctx):
    """Run every decoder on ctx.target (an audio file)."""
    if _np() is None:
        ctx.tools["audio decoders"] = "missing (numpy)"
        return
    x = load(ctx, ctx.target, RATE)
    if x is None:
        return
    report = []
    m = morse_decode(x)
    if m:
        text, code = m
        report += ["## morse", text, code, ""]
        ctx.note(f"Morse code decoded: {text}")
        ctx.hunt(text, "morse")
        ctx.hunt(text.replace(" ", ""), "morse (no spaces)")
    presses = dtmf_presses(x)
    if len(presses) >= 3:
        digits = "".join(k for k, _s, _e in presses)
        report += ["## DTMF", digits, "", "key\tstart_s\tend_s"]
        report += [f"{k}\t{s:.2f}\t{e:.2f}" for k, s, e in presses]
        ctx.note(f"DTMF tones decoded ({len(presses)} keys): {digits[:120]}")
        ctx.hunt(digits, "dtmf digits")
        mt = multitap(presses)
        if mt:
            report += ["", "multi-tap (phone keypad letters):", mt]
            ctx.note(f"DTMF read as phone multi-tap text: {mt[:120]}")
            ctx.hunt(mt, "dtmf multi-tap")
        da = decimal_ascii(digits)
        if da:
            report += ["", "decimal ASCII:", da]
            ctx.note(f"DTMF digits read as decimal ASCII: {da[:120]}")
            ctx.hunt(da, "dtmf decimal ascii")
        report.append("")
    del x
    if report:
        with open(ctx.path("audio_decoded.txt"), "w") as fh:
            fh.write("\n".join(report) + "\n")
        ctx.artifact(ctx.path("audio_decoded.txt"), "(morse / DTMF decoded)")
    for p in sstv_images(ctx, ctx.target):
        ctx.add_child(p)
    multimon(ctx, ctx.target)
