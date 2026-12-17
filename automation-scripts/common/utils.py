"""Shared helpers: safe command execution, flag hunting, reporting."""

import base64
import binascii
import codecs
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime

from common import encodings, htmlreport  # noqa: E402
from common.secrets import STORE

DEFAULT_PREFIXES = ["flag", "ctf", "shellmates", "htb", "thm", "picoctf", "ductf", "csawctf"]

# ---------------------------------------------------------------------------
# Terminal output
# ---------------------------------------------------------------------------

_USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
_print_lock = threading.Lock()


def _c(code, text):
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def info(msg):
    with _print_lock:
        print(_c("36", "[*]"), msg)


def good(msg):
    with _print_lock:
        print(_c("32", "[+]"), msg)


def warn(msg):
    with _print_lock:
        print(_c("33", "[!]"), msg)


def bad(msg):
    with _print_lock:
        print(_c("31", "[-]"), msg)


# ---------------------------------------------------------------------------
# Flag hunting
# ---------------------------------------------------------------------------


RUN_CONTEXTS = []   # every Context of this process, for the end-of-run recap


def build_flag_regex(prefixes=None, custom_regex=None):
    """Compile the flag regex (str) and its bytes twin.

    `prefixes` are matched case-insensitively and followed by {...}.
    `custom_regex` replaces the prefix-based regex entirely.
    """
    if custom_regex:
        pattern = custom_regex
    else:
        prefixes = prefixes or DEFAULT_PREFIXES
        alt = "|".join(re.escape(p) for p in prefixes)
        pattern = r"(?i)(?:%s)\{[^\s{}]{1,200}\}" % alt
    return re.compile(pattern), re.compile(pattern.encode())


# Flags whose prefix was not given (-p forgotten, unusual format): word{...}
# with a flag-like body. Kept apart from the real candidates.
GENERIC_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_\\$@.#%-])([A-Za-z][A-Za-z0-9]{2,15})\{([A-Za-z0-9_!?@#&*+.\-]{5,100})\}")
_GENERIC_STOP = {"textbf", "textit", "emph", "section", "subsection", "label", "ref", "cite", "begin", "end",
                 "url", "href", "include", "input", "mathrm", "frac", "item", "color", "style", "class",
                 "function", "return", "struct", "enum", "union", "if", "else", "for", "while", "do", "try",
                 "catch", "switch", "case", "lambda", "env", "var", "let", "const", "self", "this", "new"}


def generic_flags(text, known_re=None, limit=50):
    """Unknown-prefix flag lookalikes in text (plain only): list of strings."""
    out = []
    for m in GENERIC_FLAG_RE.finditer(text):
        prefix, body = m.group(1), m.group(2)
        if prefix.lower() in _GENERIC_STOP:
            continue
        # a flag body has words joined by _ / -, or mixes letters and digits (leet)
        if not ("_" in body or "-" in body or (re.search(r"[A-Za-z]", body) and re.search(r"\d", body))):
            continue
        if body.strip("_-.") == "" or len(set(body)) < 4:
            continue
        flag = m.group(0)
        # a known flag, or its rot13 / reversed form (already reported decoded)
        if known_re is not None and (known_re.fullmatch(flag) or known_re.fullmatch(codecs.encode(flag, "rot13"))
                                     or known_re.search(flag[::-1])):
            continue
        if flag not in out:
            out.append(flag)
            if len(out) >= limit:
                break
    return out


def xor_needles(prefixes):
    """Byte strings to look for under XOR: `prefix{` in lower, upper and title case.

    Empty when a custom regex is used (no known plaintext to rely on).
    """
    needles = set()
    for p in prefixes or []:
        for v in (p.lower(), p.upper(), p.capitalize()):
            if len(v) >= 2:
                needles.add((v + "{").encode())
    return sorted(needles)


def _xor_diff(data):
    """d[i] = data[i] ^ data[i+1]: invariant under a single-byte XOR key."""
    if len(data) < 2:
        return b""
    n = len(data) - 1
    x = int.from_bytes(data[:-1], "big") ^ int.from_bytes(data[1:], "big")
    return x.to_bytes(n, "big")


def xor_known_prefix(data, needles, flag_re_bytes, window=260):
    """Find flags hidden with a single-byte XOR key, using the flag prefix as
    known plaintext. Linear in len(data): searches the XOR-invariant
    difference stream, so the 255 keys are never tried one by one.

    Returns a list of (key, flag_bytes).
    """
    found = []
    if not needles or len(data) < 3:
        return found
    diff = _xor_diff(data)
    for needle in needles:
        nd = _xor_diff(needle)
        start = 0
        while True:
            i = diff.find(nd, start)
            if i < 0:
                break
            start = i + 1
            key = data[i] ^ needle[0]
            if key == 0:
                continue  # plain text: the normal hunt reports it
            chunk = data[i:i + window].translate(_XOR_TABLES[key])
            m = flag_re_bytes.match(chunk)
            # random data matches a short XORed prefix now and then: a real flag is
            # printable text, a chance match is followed by binary garbage. XOR 0x20
            # only swaps the case of text: ask a flag-like body there too.
            if m and not m.group(0).translate(None, _FLAG_CHARS) \
                    and (key != 0x20 or encodings._flag_like(m.group(0), len(needle), min_body=3)):
                found.append((key, m.group(0)))
    return found


_PRINTABLE = bytes(list(range(32, 127)) + [9, 10, 13])
_FLAG_CHARS = bytes(range(33, 127))
_XOR_TABLES = [bytes(b ^ k for b in range(256)) for k in range(256)]


def _printable_ratio_fast(data):
    return 1 - len(data.translate(None, _PRINTABLE)) / len(data) if data else 0.0


def _xor_printable_keys(raw, limit=3):
    """Single-byte keys that turn `raw` into (mostly) printable text.

    Everything runs in C (translate), about 1 ms for a 4 KB blob.
    """
    hits = []
    n = len(raw)
    for key in range(1, 256):
        out = raw.translate(_XOR_TABLES[key])
        r = 1 - len(out.translate(None, _PRINTABLE)) / n
        if r > 0.95:
            hits.append((r, key, out))
    hits.sort(key=lambda h: -h[0])
    return [(k, o) for _, k, o in hits[:limit]]


_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_B64URL_RE = re.compile(r"[A-Za-z0-9_\-]{16,}={0,2}")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_B32_RE = re.compile(r"\b[A-Z2-7]{16,}={0,6}")


def _printable_ratio(data):
    if not data:
        return 0
    ok = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return ok / len(data)


XOR_BLOB_MIN, XOR_BLOB_MAX = 8, 4096
XOR_BYTES_PER_TEXT = 1024 * 1024   # bytes of binary blobs given a XOR pass, per text
_ONLY_HEX = re.compile(r"[0-9a-fA-F]+")


def _decode_candidates(text):
    """Yield (encoding, decoded_text) for encoded blobs found in text.

    A decoded blob that is binary (not text) gets a single-byte XOR pass:
    keys turning it into text are yielded as e.g. `hex>xor(0x42)`, so the
    next layer (base64...) is decoded by the recursive hunt.
    """
    seen = set()
    xor_budget = [XOR_BYTES_PER_TEXT]

    def emit(kind, raw, xor_ok=True):
        if not raw or raw in seen:
            return None
        seen.add(raw)
        z = encodings.inflate(raw)
        if z and z[1]:
            return emit(f"{kind}>{z[0]}", z[1], xor_ok)
        if _printable_ratio(raw) > 0.85:
            return (kind, raw.decode("latin-1"))
        # UTF-16LE text (Windows: powershell -enc, registry, .NET strings)
        if len(raw) >= 8 and raw[1::2].count(0) >= len(raw) // 2 * 0.9 and _printable_ratio(raw[::2]) > 0.85:
            return (f"{kind}>utf16", raw.decode("utf-16le", errors="replace"))
        if xor_ok and XOR_BLOB_MIN <= len(raw) <= XOR_BLOB_MAX and xor_budget[0] >= len(raw):
            xor_budget[0] -= len(raw)
            # binary as is: the known-prefix XOR passes of the hunt need it
            xored.append((kind, raw.decode("latin-1")))
            for key, out in _xor_printable_keys(raw):
                xored.append((f"{kind}>xor(0x{key:02x})", out.decode("latin-1")))
        return None

    xored = []

    for m in _B64_RE.finditer(text):
        s = m.group(0)
        try:
            # a hex string also matches the base64 alphabet: its XOR pass is done as hex
            r = emit("base64", base64.b64decode(s + "=" * (-len(s) % 4)),
                     xor_ok=not _ONLY_HEX.fullmatch(s))
            if r:
                yield r
        except (binascii.Error, ValueError):
            pass
    for m in _B64URL_RE.finditer(text):
        s = m.group(0)
        if "-" not in s and "_" not in s:
            continue
        try:
            r = emit("base64url", base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
            if r:
                yield r
        except (binascii.Error, ValueError):
            pass
    for m in _HEX_RE.finditer(text):
        try:
            r = emit("hex", bytes.fromhex(m.group(0)))
            if r:
                yield r
        except ValueError:
            pass
    for m in _B32_RE.finditer(text):
        s = m.group(0)
        try:
            r = emit("base32", base64.b32decode(s + "=" * (-len(s) % 8)))
            if r:
                yield r
        except (binascii.Error, ValueError):
            pass
    # hex with separators, decimal / octal / binary bytes, URL / HTML escapes,
    # ascii85 / base85 / base58, written morse, reversed base64
    for kind, raw in encodings.structural_layers(text):
        r = emit(kind, raw, xor_ok=kind in ("hex", "binary"))
        if r:
            yield r
    yield from xored


def _xor_hunt(raw, needles, flag_re_bytes):
    """(label, flag) for flags XORed with a single-byte or repeating key."""
    out = [(f"xor(0x{key:02x})", flag) for key, flag in xor_known_prefix(raw, needles, flag_re_bytes)]
    # repeating-key XOR, the prefix giving the key
    xr = encodings.xor_repeating(raw, needles, flag_re_bytes)
    if not xr and _printable_ratio_fast(raw) < 0.85:
        xr = encodings.xor_repeating_full_prefix(raw, needles, flag_re_bytes)
    for key, flag in xr:
        out.append((f"xor(key {key.hex()}" + (f" '{key.decode()}'" if all(32 < b < 127 for b in key) else "")
                    + ")", flag))
    return [(label, flag.decode("latin-1")) for label, flag in out]


def hunt_text(text, flag_re, source, depth=2, needles=None):
    """Return a list of findings {flag, source, encoding} found in text.

    Looks for the flag in clear, rot13, reversed, single-byte XOR (when
    `needles` gives the known prefixes), and inside base64 / base64url / hex /
    base32 blobs, XORed or not (recursively up to `depth` layers).
    """
    found = []

    def add(flag, enc):
        found.append({"flag": flag, "source": source, "encoding": enc})

    for m in flag_re.finditer(text):
        add(m.group(0), "plain")
    for m in flag_re.finditer(codecs.encode(text, "rot13")):
        add(m.group(0), "rot13")
    for m in flag_re.finditer(text[::-1]):
        add(m.group(0), "reversed")
    if needles:
        fb = re.compile(flag_re.pattern.encode(), flag_re.flags & re.IGNORECASE)
        raw = text.encode("latin-1", errors="ignore")
        for label, flag in _xor_hunt(raw, needles, fb):
            add(flag, label)
        # the prefix written in another alphabet: Caesar, atbash, rot47,
        # one character per line, UTF-16, unicode lookalikes
        for enc, view in encodings.prefix_views(text, needles):
            for m in flag_re.finditer(view):
                add(m.group(0), enc)

    if depth > 0:
        fb = re.compile(flag_re.pattern.encode(), flag_re.flags & re.IGNORECASE) if needles else None
        for enc, decoded in _decode_candidates(text):
            raw = decoded.encode("latin-1", errors="ignore")
            if _printable_ratio_fast(raw[:4096]) < 0.85:
                # a binary layer: only a XOR (known prefix) can hide text in it
                if needles:
                    for label, flag in _xor_hunt(raw, needles, fb):
                        add(flag, f"{enc}>{label}")
                continue
            for f in hunt_text(decoded, flag_re, source, depth - 1, needles):
                f["encoding"] = enc if f["encoding"] == "plain" else f"{enc}>{f['encoding']}"
                found.append(f)
    return found


REPEATING_XOR_MAX = 512 * 1024 * 1024


def hunt_file(path, flag_re_bytes, source=None, chunk_size=16 * 1024 * 1024, needles=None):
    """Stream a (possibly huge) file and search the flag in ASCII, UTF-16LE
    and single-byte XOR (when `needles` gives the known prefixes).

    Works on multi-GB memory dumps without loading them in RAM.
    """
    source = source or path
    found = []
    seen = set()
    # Build a UTF-16LE version of the regex by searching on bytes with \x00 removed
    # from candidate windows. Simpler & robust: decode utf-16le windows separately.
    overlap = 512
    try:
        # repeating-key XOR costs a few passes per chunk: not on huge dumps
        repeating = bool(needles) and os.path.getsize(path) <= REPEATING_XOR_MAX
    except OSError:
        repeating = False
    try:
        with open(path, "rb") as fh:
            prev = b""
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                data = prev + chunk
                for m in flag_re_bytes.finditer(data):
                    v = m.group(0).decode("latin-1")
                    if v not in seen:
                        seen.add(v)
                        found.append({"flag": v, "source": source, "encoding": "ascii"})
                for key, flag in xor_known_prefix(data, needles, flag_re_bytes):
                    v = flag.decode("latin-1")
                    if v not in seen:
                        seen.add(v)
                        found.append({"flag": v, "source": source, "encoding": f"xor(0x{key:02x})"})
                if repeating:
                    for key, flag in encodings.xor_repeating(data, needles, flag_re_bytes):
                        v = flag.decode("latin-1")
                        if v not in seen:
                            seen.add(v)
                            found.append({"flag": v, "source": source, "encoding": f"xor(key {key.hex()})"})
                for codec in ("utf-16le", "utf-16be"):
                    for align in (0, 1):
                        try:
                            u = data[align:].decode(codec, errors="ignore").encode("latin-1", errors="ignore")
                        except Exception:
                            continue
                        for m in flag_re_bytes.finditer(u):
                            v = m.group(0).decode("latin-1")
                            if v not in seen:
                                seen.add(v)
                                found.append({"flag": v, "source": source, "encoding": codec})
                prev = data[-overlap:]
    except OSError as e:
        warn(f"Cannot read {path}: {e}")
    return found


# ---------------------------------------------------------------------------
# Hashing / file helpers
# ---------------------------------------------------------------------------


def hashes(path):
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def safe_name(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)[:120] or "out"


def which(tool):
    return shutil.which(tool)


# ---------------------------------------------------------------------------
# Analysis context
# ---------------------------------------------------------------------------


class Context:
    """Holds options, output directory and accumulated findings for one target."""

    def __init__(self, target, module, out_root="reports", timeout=300,
                 prefixes=None, flag_regex=None, extract=True, wordlist=None,
                 jobs=4, quiet=False, passwords=None):
        self.target = os.path.abspath(target)
        self.module = module
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.outdir = os.path.abspath(
            os.path.join(out_root, f"{module}_{safe_name(os.path.basename(target))}_{stamp}"))
        os.makedirs(self.outdir, exist_ok=True)
        self.timeout = timeout
        self.flag_re, self.flag_re_bytes = build_flag_regex(prefixes, flag_regex)
        self.xor_needles = [] if flag_regex else xor_needles(prefixes or DEFAULT_PREFIXES)
        self.extract = extract
        self.wordlist = wordlist
        self.jobs = max(1, jobs)
        self.quiet = quiet
        self.passwords = list(passwords or [])
        for p in self.passwords:
            STORE.add("password", p, "command line (--password)", 5)
        # challenge authors often reuse the event name as a password
        for p in prefixes or []:
            if len(p) >= 4:
                for v in dict.fromkeys((p, p.lower(), p.capitalize(), p.upper())):
                    STORE.add("password", v, "flag prefix (-p)", 1)
        self.partial_re = None
        if prefixes and not flag_regex:
            alt = "|".join(re.escape(p) for p in prefixes)
            self.partial_re = re.compile(r"(?i)(?:%s)\{[^\s{}]{4,200}" % alt)
        self.children = []  # extracted/carved files to send to their own module
        self.locked = []    # what stayed closed for lack of a secret: archive, steghide, tls
        self.flags = []
        self.maybe = []     # flag lookalikes with an unknown prefix
        self.generic = not flag_regex
        self.notes = []
        self.artifacts = []
        self.tools = {}  # tool label -> status
        self._lock = threading.Lock()
        self.started = time.time()
        RUN_CONTEXTS.append(self)

    # -- paths -------------------------------------------------------------
    def path(self, *parts):
        p = os.path.join(self.outdir, *parts)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        return p

    def subdir(self, name):
        p = os.path.join(self.outdir, name)
        os.makedirs(p, exist_ok=True)
        return p

    # -- findings ----------------------------------------------------------
    def add_flags(self, findings):
        with self._lock:
            known = {(f["flag"], f["source"]) for f in self.flags}
            for f in findings:
                key = (f["flag"], f["source"])
                if key not in known:
                    known.add(key)
                    self.flags.append(f)
                    good(f"FLAG? {f['flag']}  ({f['encoding']} in {f['source']})")

    def note(self, msg):
        with self._lock:
            self.notes.append(msg)
        info(msg)

    def artifact(self, path, desc=""):
        with self._lock:
            self.artifacts.append({"path": path, "desc": desc})

    def add_child(self, path):
        with self._lock:
            self.children.append(path)

    def add_maybe(self, text, source):
        if not self.generic:
            return
        # a lookalike that decodes to a real flag (Caesar, atbash...) is that flag, encoded
        found = [f for f in generic_flags(text, self.flag_re)
                 if not hunt_text(f, self.flag_re, "", depth=0, needles=self.xor_needles)]
        if not found:
            return
        with self._lock:
            known = {m["flag"] for m in self.maybe}
            for flag in found:
                if flag not in known and len(self.maybe) < 50:
                    known.add(flag)
                    self.maybe.append({"flag": flag, "source": source})
                    info(f"possible flag (unknown prefix): {flag}  in {source}")

    def open_maybe(self):
        """Possible flags, minus the cut ones a complete flag already explains."""
        found = [f["flag"].lower() for f in self.flags]
        return [m for m in self.maybe
                if not (m.get("partial") and any(f.startswith(m["flag"].lower()) for f in found))]

    def add_partial(self, text, source):
        """`prefix{...` with no closing brace: a flag cut in two, or split
        across packets / lines. Reported with the possible flags."""
        if self.partial_re is None or "{" not in text:
            return
        for n, m in enumerate(self.partial_re.finditer(text)):
            if n >= 20:
                break
            end = m.end()
            if end < len(text) and text[end] == "}":
                continue
            flag = m.group(0)
            with self._lock:
                if any(x["flag"] == flag for x in self.maybe) or len(self.maybe) >= 50:
                    continue
                self.maybe.append({"flag": flag, "source": source, "partial": True})
            info(f"partial flag (no closing brace): {flag}  in {source}")

    def hunt(self, text, source, harvest=True):
        self.add_flags(hunt_text(text, self.flag_re, source, needles=self.xor_needles))
        self.add_maybe(text, source)
        self.add_partial(text, source)
        # base64 / hex layers hiding a flag with an unknown prefix
        if self.generic and len(text) <= 2 * 1024 * 1024:
            for kind, decoded in _decode_candidates(text):
                if "xor" in kind:
                    continue
                for flag in generic_flags(decoded, self.flag_re, limit=5):
                    self.add_maybe(flag, f"{source} ({kind})")
        if harvest:
            STORE.harvest(text, f"{os.path.basename(self.target)}: {source}")

    def hunt_bytes(self, data, source, xor_max=64 * 1024):
        """Hunt in raw bytes: as text (encodings, known-prefix XOR) and, when the
        data is binary, after every single-byte XOR key that makes it text
        (so an XORed base64 layer is decoded too)."""
        text = data.decode("latin-1")
        self.hunt(text, source)
        if 8 <= len(data) <= xor_max and _printable_ratio_fast(data) < 0.85:
            for key, out in _xor_printable_keys(data):
                for f in hunt_text(out.decode("latin-1"), self.flag_re, source, needles=self.xor_needles):
                    f["encoding"] = f"xor(0x{key:02x})" + ("" if f["encoding"] == "plain" else ">" + f["encoding"])
                    self.add_flags([f])

    def hunt_path(self, path, source=None, decode_max=5 * 1024 * 1024):
        """Raw ASCII/UTF-16 hunt on any file, plus decoders on small files."""
        source = source or os.path.relpath(path, self.outdir)
        self.add_flags(hunt_file(path, self.flag_re_bytes, source=source, needles=self.xor_needles))
        try:
            if os.path.getsize(path) <= decode_max:
                with open(path, "rb") as fh:
                    data = fh.read()
                # secrets are read from text files; binaries go through `strings` first
                self.hunt(data.decode("latin-1"), source, harvest=_printable_ratio_fast(data[:4096]) > 0.9)
        except OSError:
            pass

    # -- command execution ---------------------------------------------------
    def run(self, label, argv, outfile=None, timeout=None, cwd=None, hunt=True,
            input_data=None):
        """Run argv (list, no shell), save stdout+stderr, hunt flags.

        Returns (returncode, stdout_text). Missing tools are recorded and skipped.
        """
        exe = argv[0]
        if not which(exe) and not os.path.isfile(exe):
            with self._lock:
                self.tools[label] = f"missing ({exe})"
            warn(f"{label}: '{exe}' not installed, skipped")
            return None, ""
        timeout = timeout or self.timeout
        if not self.quiet:
            info(f"{label}: {' '.join(argv)}")
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=timeout, cwd=cwd,
                                  input=input_data, stdin=None if input_data is not None
                                  else subprocess.DEVNULL)
            out = proc.stdout.decode("utf-8", errors="replace")
            err = proc.stderr.decode("utf-8", errors="replace")
            rc = proc.returncode
            status = "ok" if rc == 0 else f"exit {rc}"
        except subprocess.TimeoutExpired as e:
            out = (e.stdout or b"").decode("utf-8", errors="replace")
            err = f"TIMEOUT after {timeout}s"
            rc = -1
            status = "timeout"
            warn(f"{label}: timeout after {timeout}s (partial output kept)")
        with self._lock:
            self.tools[label] = status
        if outfile:
            with open(self.path(outfile), "w", encoding="utf-8") as fh:
                fh.write(f"$ {' '.join(argv)}\n\n{out}")
                if err.strip():
                    fh.write(f"\n--- stderr ---\n{err}")
        if hunt:
            self.hunt(out, outfile or label)
        return rc, out

    # -- reporting -----------------------------------------------------------
    def write_summary(self, announce=True):
        elapsed = round(time.time() - self.started, 1)
        data = {
            "target": self.target,
            "module": self.module,
            "elapsed_seconds": elapsed,
            "finished": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "flags": self.flags,
            "possible_flags": self.open_maybe(),
            "notes": self.notes,
            "artifacts": self.artifacts,
            "tools": self.tools,
        }
        with open(self.path("summary.json"), "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)

        lines = [f"# {self.module} report: {os.path.basename(self.target)}", "",
                 f"- Target: `{self.target}`", f"- Duration: {elapsed}s", ""]
        lines.append("## Flag candidates")
        if self.flags:
            for f in self.flags:
                lines.append(f"- `{f['flag']}`: {f['encoding']} in `{f['source']}`")
        else:
            lines.append("- none found automatically")
        maybe = self.open_maybe()
        if maybe:
            lines += ["", "## Possible flags (prefix not given, or flag cut without its closing brace)"]
            lines += [f"- `{m['flag']}`{' (no closing brace)' if m.get('partial') else ''} in `{m['source']}`"
                      for m in maybe]
        lines += ["", "## Notes"] + ([f"- {n}" for n in self.notes] or ["- none"])
        lines += ["", "## Extracted artifacts"]
        lines += [f"- `{a['path']}` {a['desc']}" for a in self.artifacts] or ["- none"]
        lines += ["", "## Tools", "| tool | status |", "|---|---|"]
        lines += [f"| {k} | {v} |" for k, v in sorted(self.tools.items())]
        with open(self.path("summary.md"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        try:
            htmlreport.write_report(data, self.outdir)
            htmlreport.write_index(os.path.dirname(self.outdir))
        except OSError as e:
            warn(f"HTML report not written: {e}")

        print()
        good(f"Report: {self.outdir}/summary.md  ({elapsed}s)")
        if not announce:
            pass
        elif self.flags:
            uniq = []
            for f in self.flags:
                if f["flag"] not in uniq:
                    uniq.append(f["flag"])
            good("Flag candidates:")
            for u in uniq:
                print("    " + _c("1;32", u))
        else:
            warn("No flag found automatically: check the notes and raw outputs.")
        other = [m for m in self.open_maybe() if m["flag"] not in {f["flag"] for f in self.flags}]
        if other and announce:
            warn("Possible flags: a prefix you did not give (rerun with -p <prefix>), or a flag cut in pieces:")
            for m in other[:10]:
                print("    " + _c("1;33", m["flag"]) + ("   (no closing brace: look for the rest)"
                                                       if m.get("partial") else ""))
        missing = [k for k, v in self.tools.items() if v.startswith("missing")]
        if missing:
            warn("Missing tools: " + ", ".join(sorted(missing)))
        return data


def run_recap(out=None):
    """End of a multi-report run: every flag and lookalike in one place."""
    ctxs = [c for c in RUN_CONTEXTS if c.flags or c.maybe]
    if len(RUN_CONTEXTS) < 2:
        if out and os.path.isdir(out):
            try:
                htmlreport.write_index(out, rerender=True)
            except OSError:
                pass
        return
    print()
    flags, maybe = {}, {}
    for c in RUN_CONTEXTS:
        for f in c.flags:
            flags.setdefault(f["flag"], c.outdir)
        for m in c.open_maybe():
            if m["flag"] not in flags:
                maybe.setdefault(m["flag"], c.outdir)
    low = [f.lower() for f in flags]
    maybe = {k: v for k, v in maybe.items() if k not in flags and not any(f.startswith(k.lower()) for f in low)}
    if flags:
        good(f"Run summary: {len(flags)} flag candidate(s)")
        for f, d in flags.items():
            print("    " + _c("1;32", f) + f"   ({os.path.basename(d)})")
    else:
        warn("Run summary: no flag found automatically: read summary.md of each report")
    if maybe:
        warn("Possible flags: a prefix you did not give (rerun with -p <prefix>), or a flag cut in pieces:")
        for f, d in list(maybe.items())[:10]:
            print("    " + _c("1;33", f) + f"   ({os.path.basename(d)})")
    if out and os.path.isdir(out):
        try:
            htmlreport.write_index(out, rerender=True)
            info(f"Open in a browser: {os.path.join(os.path.abspath(out), 'index.html')}")
        except OSError as e:
            warn(f"HTML index not written: {e}")
    return ctxs


def add_common_args(parser):
    parser.add_argument("-o", "--out", default="reports", help="report root directory (default: reports)")
    parser.add_argument("-p", "--prefix", action="append",
                        help="flag prefix, repeatable (e.g. -p shellmates). Default: flag, ctf, htb, ...")
    parser.add_argument("-r", "--regex", help="custom flag regex (overrides --prefix)")
    parser.add_argument("-t", "--timeout", type=int, default=300, help="per-tool timeout in seconds (default 300)")
    parser.add_argument("-j", "--jobs", type=int, default=4, help="parallel jobs (default 4)")
    parser.add_argument("-w", "--wordlist", help="wordlist for stegseek / brute force (default: rockyou if found)")
    parser.add_argument("-P", "--password", action="append", default=[],
                        help="password to try on archives / stego, repeatable")
    parser.add_argument("--no-extract", action="store_true", help="do not extract/carve files")
    parser.add_argument("-q", "--quiet", action="store_true", help="do not print every command")
    return parser


def context_from_args(args, target, module):
    return Context(target, module, out_root=args.out, timeout=args.timeout,
                   prefixes=[p for p in (args.prefix or []) if p] or None,
                   flag_regex=args.regex, extract=not args.no_extract,
                   wordlist=args.wordlist, jobs=args.jobs, quiet=args.quiet,
                   passwords=getattr(args, "password", None))


_BINWALK_RUN_AS = None


def binwalk_extract_cmd(directory, target):
    """binwalk extraction command; binwalk v2 refuses to extract as root
    unless --run-as=root is given (v3 has no such option)."""
    global _BINWALK_RUN_AS
    cmd = ["binwalk", "-e", "-C", directory]
    if hasattr(os, "geteuid") and os.geteuid() == 0 and which("binwalk"):
        if _BINWALK_RUN_AS is None:
            try:
                h = subprocess.run(["binwalk", "--help"], capture_output=True, timeout=30)
                _BINWALK_RUN_AS = b"--run-as" in h.stdout + h.stderr
            except (OSError, subprocess.TimeoutExpired):
                _BINWALK_RUN_AS = False
        if _BINWALK_RUN_AS:
            cmd.append("--run-as=root")
    return cmd + [target]


def find_wordlist(explicit=None):
    candidates = [explicit] if explicit else []
    candidates += [
        "/usr/share/wordlists/rockyou.txt",
        "/usr/share/wordlists/rockyou.txt.gz",
        os.path.expanduser("~/wordlists/rockyou.txt"),
        "/opt/homebrew/share/wordlists/rockyou.txt",
    ]
    for c in candidates:
        if c and os.path.isfile(c) and not c.endswith(".gz"):
            return c
    return None


# ---------------------------------------------------------------------------
# Portable strings (BSD/macOS `strings` has no UTF-16 support)
# ---------------------------------------------------------------------------

_ASCII_STR = re.compile(rb"[\x20-\x7e\t]{%d,}")
_UTF16_STR = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}")
_STR_BYTES = frozenset(list(range(0x20, 0x7f)) + [0x09, 0x00])


def extract_strings(path, out_ascii, out_utf16, min_len=6, max_bytes=None,
                    chunk_size=16 * 1024 * 1024):
    """Write ASCII and UTF-16LE strings of `path` to two files. Returns counts."""
    a_re = re.compile(_ASCII_STR.pattern % min_len)
    u_re = re.compile(_UTF16_STR.pattern % min_len)
    n_a = n_u = 0
    read = 0
    with open(path, "rb") as fh, open(out_ascii, "w", encoding="latin-1") as fa, \
            open(out_utf16, "w", encoding="latin-1") as fu:
        tail = b""
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            read += len(chunk)
            data = tail + chunk
            # carry a possibly unfinished trailing string over to the next chunk
            # (manual backward scan: a regex anchored at the end is quadratic
            # on long runs of NUL bytes, e.g. empty disk space)
            cut = len(data)
            limit = max(0, len(data) - 4096)
            while cut > limit and data[cut - 1] in _STR_BYTES:
                cut -= 1
            body, tail = data[:cut], data[cut:]
            for m in a_re.finditer(body):
                fa.write(m.group(0).decode("latin-1") + "\n")
                n_a += 1
            for m in u_re.finditer(body):
                fu.write(m.group(0).decode("utf-16le", errors="replace") + "\n")
                n_u += 1
            if max_bytes and read >= max_bytes:
                break
        for m in a_re.finditer(tail):
            fa.write(m.group(0).decode("latin-1") + "\n")
            n_a += 1
        for m in u_re.finditer(tail):
            fu.write(m.group(0).decode("utf-16le", errors="replace") + "\n")
            n_u += 1
    return n_a, n_u


def hunt_dir(ctx, directory, label, max_size=512 * 1024 * 1024):
    """Hunt flags in every file below `directory` (e.g. carved/extracted files)."""
    count = 0
    for root, _dirs, files in os.walk(directory):
        for name in files:
            p = os.path.join(root, name)
            try:
                if os.path.islink(p) or os.path.getsize(p) > max_size:
                    continue
            except OSError:
                continue
            count += 1
            ctx.add_child(p)
            ctx.hunt_path(p)
            # names can hold the flag too
            ctx.hunt(name, f"{label} filename")
    if count:
        ctx.note(f"{label}: {count} file(s) extracted to {os.path.relpath(directory, ctx.outdir)}/")
        ctx.artifact(directory, f"({label}, {count} files)")
    return count
