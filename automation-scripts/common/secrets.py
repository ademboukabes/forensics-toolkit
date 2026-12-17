"""Secrets shared between every file analysed in one run.

Everything a module sees (tool outputs, extracted text files) goes through
`harvest()`: passwords on command lines (7z -p, zip -P, openssl -k, steghide
-p...), `password=` style assignments, credentials in URLs and clear-text
protocols, hex keys and IVs, TLS key logs, PEM private keys, NTLM hashes.

The store is process-wide: a password read in a disk image is tried on a zip
analysed earlier (forensic.py retries what stayed locked once the run is
over), a key found in a core dump decrypts a `.enc` file given alongside.
"""

import codecs
import hashlib
import os
import re
import threading

MAX_PER_KIND = 300
MIN_PW, MAX_PW = 3, 64

# placeholders and words that follow `password=` in docs, help texts and code
STOP_WORDS = {
    "none", "null", "nil", "true", "false", "yes", "no", "xxx", "xxxx", "xxxxx",
    "password", "passwd", "pass", "pwd", "secret", "passphrase", "key", "token",
    "required", "optional", "n/a", "empty", "hidden", "redacted", "undefined", "unknown",
    "string", "str", "bytes", "bytearray", "value", "input", "default", "your_password",
    "yourpassword", "mypassword", "changeit", "example", "test", "user", "username",
    "self", "args", "kwargs", "options", "config", "get", "set", "env", "os", "sys",
    "int", "char", "void", "len", "size", "data", "buf", "buffer", "file", "path",
}
_PLACEHOLDER = re.compile(r"^(?:[$%]\{?\w+\}?|<[^>]*>|\{[^}]*\}|\[[^\]]*\]|\*+|\.+|#+|-+|_+|"
                          r"[\w.]+\(.*|.*\)$|\w+\.\w+\(?)$")

_Q = r"""(?:"([^"\n]{%d,%d})"|'([^'\n]{%d,%d})'|([^\s\x00-\x1f"'<>;,&|)]{%d,%d}))""" % (
    MIN_PW, MAX_PW, MIN_PW, MAX_PW, MIN_PW, MAX_PW)

# (regex, kind, confidence). Groups: the first non-empty one is the value.
PATTERNS = [
    # archive / crypto / stego tools on a command line (shell history, cmdline, scripts)
    (re.compile(r"\b(?:7z|7za|7zz|7zr|rar|unrar)\b[^\n]{0,200}?\s-p(?!\s)" + _Q), "password", 3),
    (re.compile(r"\b(?:zip|unzip|zipcloak)\b[^\n]{0,200}?\s(?:-P|--password)[ =]" + _Q), "password", 3),
    (re.compile(r"\bsteghide\b[^\n]{0,200}?\s(?:-p|--passphrase)\s+" + _Q), "password", 3),
    (re.compile(r"\bopenssl\b[^\n]{0,200}?\s-(?:k|pass\s+pass:)\s*" + _Q), "password", 3),
    (re.compile(r"\bgpg\b[^\n]{0,200}?--passphrase[ =]" + _Q), "password", 3),
    (re.compile(r"\b(?:sshpass|mysql|mysqldump)\b[^\n]{0,200}?\s-p\s*" + _Q), "password", 2),
    (re.compile(r"(?i)--pass(?:word|phrase)?[ =]" + _Q), "password", 2),
    # password = "..." in code, configs, env files, registry dumps
    (re.compile(r"(?i)(?<![a-z])(?:pass(?:word|wd|phrase|code)?|pwd|secret|psk|pin)"
                r"(?:[_-][a-z0-9]{1,12})?(?![a-z0-9])[\"']?\s*(?::=|=>|[:=])\s*" + _Q), "password", 2),
    # clear-text protocols
    (re.compile(r"(?m)^\s*PASS\s+(\S{%d,%d})\s*$" % (MIN_PW, MAX_PW)), "password", 2),
    (re.compile(r"(?m)^\S+\s+LOGIN\s+\"?[^\s\"]+\"?\s+\"?([^\s\"]{%d,%d})\"?\s*$" % (MIN_PW, MAX_PW)), "password", 2),
    (re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://[^:/\s@]{1,64}:([^@\s/]{%d,%d})@" % (MIN_PW, MAX_PW)), "password", 3),
    (re.compile(r"HTTP Basic credentials: [^:\n]*:(\S{%d,%d})" % (MIN_PW, MAX_PW)), "password", 3),
]

# key = hex / key = "string" ; iv = hex
KEY_ASSIGN = re.compile(
    r"(?i)(?<![a-z])((?:aes|rc4|xor|enc(?:ryption)?|secret|master|session|crypt)?[_-]?"
    r"(?:key|iv|nonce|salt))[\"']?\s*(?::=|=>|[:=])\s*"
    r"(?:b?\"([^\"\n]{4,128})\"|b?'([^'\n]{4,128})'|(?:0x)?([0-9a-fA-F]{16,128})\b)")
OPENSSL_LINE = re.compile(r"\bopenssl\b[^\n]{0,400}")
OPENSSL_HEX = re.compile(r"\s-(K|iv)\s+([0-9a-fA-F]{16,128})\b")
KEYLOG = re.compile(r"(?m)^(?:CLIENT_RANDOM|CLIENT_HANDSHAKE_TRAFFIC_SECRET|SERVER_HANDSHAKE_TRAFFIC_SECRET|"
                    r"CLIENT_TRAFFIC_SECRET_0|SERVER_TRAFFIC_SECRET_0|EXPORTER_SECRET|"
                    r"CLIENT_EARLY_TRAFFIC_SECRET|EARLY_EXPORTER_SECRET|RSA) [0-9a-fA-F]+ [0-9a-fA-F]+$")
PEM_KEY = re.compile(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
                     r"[A-Za-z0-9+/=\s:,\-]+?-----END \1-----")
# secretsdump / pwdump style, and Volatility hashdump tables
NTLM_COLON = re.compile(r"(?m)^([^:\s]{1,64}):(\d{1,10}):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::")
NTLM_TABLE = re.compile(r"(?m)^(\S{1,64})\t(\d{1,10})\t([0-9a-fA-F]{32})\t([0-9a-fA-F]{32})\s*$")
EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"

KINDS = ("password", "key", "iv", "hash", "keylog", "privkey", "keystream")


class Secret:
    __slots__ = ("kind", "value", "source", "confidence", "seq")

    def __init__(self, kind, value, source, confidence, seq):
        self.kind, self.value, self.source, self.confidence, self.seq = kind, value, source, confidence, seq

    def __repr__(self):
        return f"Secret({self.kind}, {self.value!r})"


def _clean_password(v):
    v = v.strip().strip("\"'`")
    if not (MIN_PW <= len(v) <= MAX_PW) or v.lower() in STOP_WORDS:
        return None
    if _PLACEHOLDER.match(v) or len(set(v)) == 1 or "\\x00" in v:
        return None
    if v.endswith(("...", ":")) or v.startswith(("-", "/", "~/", "./", "http", "(", "[", "{", "$", "%")) \
            or any(c < " " for c in v):
        return None
    return v


def _key_bytes(text_value, hex_value):
    """Bytes of a key written as hex or as a (possibly escaped) string."""
    if hex_value:
        h = hex_value[:-1] if len(hex_value) % 2 else hex_value
        try:
            return bytes.fromhex(h)
        except ValueError:
            return None
    v = text_value
    if "\\x" in v or "\\n" in v or "\\0" in v:
        try:
            return codecs.escape_decode(v.encode("latin-1"))[0]
        except (ValueError, UnicodeEncodeError):
            pass
    try:
        return v.encode("latin-1")
    except UnicodeEncodeError:
        return v.encode()


class SecretStore:
    def __init__(self):
        self._lock = threading.Lock()
        self.reset()

    def reset(self):
        with self._lock:
            self._items = {}
            self.seq = 0

    # -- adding ------------------------------------------------------------
    def add(self, kind, value, source="", confidence=1):
        """Record one secret; returns True when it is new."""
        if kind not in KINDS or value in (None, "", b""):
            return False
        with self._lock:
            k = (kind, value)
            old = self._items.get(k)
            if old:
                old.confidence = max(old.confidence, confidence)
                return False
            if sum(1 for s in self._items.values() if s.kind == kind) >= MAX_PER_KIND:
                return False
            self.seq += 1
            self._items[k] = Secret(kind, value, source, confidence, self.seq)
            return True

    def harvest(self, text, source=""):
        """Find secrets in text. Returns how many new ones were recorded."""
        if not text or len(text) < 6:
            return 0
        new = 0
        low = text.lower()
        if any(w in low for w in ("pass", "pwd", "secret", "psk", "pin", "login", "://", " -p", "credentials")):
            for rx, kind, conf in PATTERNS:
                for m in rx.finditer(text):
                    v = _clean_password(next((g for g in m.groups() if g), ""))
                    if v:
                        new += self.add(kind, v, source, conf)
        if any(w in low for w in ("key", "iv", "nonce", "salt")):
            for m in KEY_ASSIGN.finditer(text):
                name = m.group(1).lower()
                raw = _key_bytes(m.group(2) or m.group(3), m.group(4))
                if not raw or len(raw) < 4 or len(set(raw)) < 3:
                    continue
                kind = "iv" if name.endswith(("iv", "nonce")) else "key"
                if name.endswith("salt"):
                    continue
                new += self.add(kind, raw, source, 2)
                # a key written as text is often also the password of something
                if kind == "key" and (m.group(2) or m.group(3)):
                    v = _clean_password(m.group(2) or m.group(3))
                    if v:
                        new += self.add("password", v, source, 1)
            for line in OPENSSL_LINE.finditer(text):
                for m in OPENSSL_HEX.finditer(line.group(0)):
                    raw = _key_bytes(None, m.group(2))
                    if raw:
                        new += self.add("key" if m.group(1) == "K" else "iv", raw, source, 3)
        if "_SECRET" in text or "CLIENT_RANDOM" in text or "\nRSA " in text:
            for m in KEYLOG.finditer(text):
                new += self.add("keylog", m.group(0), source, 3)
        if "PRIVATE KEY-----" in text:
            for m in PEM_KEY.finditer(text):
                new += self.add("privkey", m.group(0), source, 3)
        if ":::" in text or "\t" in text:
            for rx in (NTLM_COLON, NTLM_TABLE):
                for m in rx.finditer(text):
                    if m.group(4).lower() != EMPTY_NT:
                        new += self.add("hash", f"{m.group(1)}:{m.group(4).lower()}", source, 3)
        return new

    # -- reading -----------------------------------------------------------
    def items(self, kind=None, since=0):
        with self._lock:
            out = [s for s in self._items.values() if (kind is None or s.kind == kind) and s.seq > since]
        out.sort(key=lambda s: (-s.confidence, s.seq))
        return out

    def passwords(self, since=0):
        return [s.value for s in self.items("password", since)]

    def values(self, kind, since=0):
        return [s.value for s in self.items(kind, since)]

    def key_candidates(self, since=0):
        """(label, bytes) to try as cipher keys: keys found as such, then
        passwords as raw bytes and hashed (md5 / sha256 are the usual
        'key = sha256(password)' of CTF scripts)."""
        out, seen = [], set()

        def put(label, k):
            if k and k not in seen:
                seen.add(k)
                out.append((label, k))

        for s in self.items("key", since):
            put(f"key from {s.source}", s.value)
        for s in self.items("password", since):
            b = s.value.encode("utf-8", errors="ignore")
            put(f"password '{s.value}'", b)
            put(f"md5('{s.value}')", hashlib.md5(b).digest())
            put(f"sha256('{s.value}')", hashlib.sha256(b).digest())
        return out

    def summary(self):
        with self._lock:
            counts = {}
            for s in self._items.values():
                counts[s.kind] = counts.get(s.kind, 0) + 1
        return counts

    # -- writing -----------------------------------------------------------
    def write(self, directory):
        """secrets.txt, plus files tools can use directly: tls_keylog.txt,
        privkey_N.pem, ntlm_hashes.txt (hashcat -m 1000). Returns paths written."""
        os.makedirs(directory, exist_ok=True)
        written = []
        lines = ["# Secrets seen during the run. They are reused automatically on archives,",
                 "# steghide, TLS captures and encrypted files.", ""]
        for kind in KINDS:
            items = self.items(kind)
            if not items:
                continue
            lines.append(f"## {kind} ({len(items)})")
            for s in items:
                v = s.value.hex() if isinstance(s.value, bytes) else s.value
                if kind == "keystream":
                    v = v[:64] + f"... ({len(s.value)} bytes)"
                if kind in ("keylog", "privkey"):
                    v = v.splitlines()[0][:80] + " ..."
                lines.append(f"{v}\t<- {s.source}")
            lines.append("")
        p = os.path.join(directory, "secrets.txt")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        written.append(p)
        kl = self.keylog_file(directory)
        if kl:
            written.append(kl)
        written += self.privkey_files(directory)
        hashes = self.values("hash")
        if hashes:
            p = os.path.join(directory, "ntlm_hashes.txt")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(hashes) + "\n")
            written.append(p)
        return written

    def keylog_file(self, directory):
        lines = self.values("keylog")
        if not lines:
            return None
        os.makedirs(directory, exist_ok=True)
        p = os.path.join(directory, "tls_keylog.txt")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        return p

    def privkey_files(self, directory):
        out = []
        for i, pem in enumerate(self.values("privkey")):
            os.makedirs(directory, exist_ok=True)
            p = os.path.join(directory, f"privkey_{i + 1}.pem")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(pem + "\n")
            out.append(p)
        return out


STORE = SecretStore()
