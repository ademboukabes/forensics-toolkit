"""Challenges for the known-prefix hunt (run with -p shellmates).

shellmates_notes.txt  a log where each flag hides under another encoding
shellmates_blob.bin   random bytes holding a repeating-key XOR flag and a
                      UTF-16BE flag
"""
import base64
import os
import random
import sys
import zlib

out = sys.argv[1]
rnd = random.Random(1337)

MORSE = {"A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.", "G": "--.", "H": "....",
         "I": "..", "J": ".---", "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---", "P": ".--.",
         "Q": "--.-", "R": ".-.", "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
         "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
         "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.", "{": "-.--.", "}": "-.--.-",
         "_": "..--.-"}


def xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def caesar(s, k):
    return "".join(chr((ord(c) - 97 + k) % 26 + 97) if c.islower() else c for c in s)


def noise(n):
    words = ["GET /index.html 200", "user=guest", "session started", "cache miss", "retrying in 5s",
             "temp=41C", "job 1182 done", "ok"]
    return [f"2025-11-{rnd.randint(1, 28):02d} {rnd.choice(words)}" for _ in range(n)]


lines = noise(30)
encoded = [
    "cfg=" + " ".join(str(b) for b in b"shellmates{decimal_bytes_decoded}"),
    "note: " + caesar("shellmates{caesar_shift_found}", 11),
    "k=" + xor(b"shellmates{repeating_xor_k3y}", b"bsides").hex(),
    "blob=" + base64.b64encode(zlib.compress(b"shellmates{zlib_in_base64}")).decode(),
    "a85=" + base64.a85encode(b"shellmates{ascii85_blob}").decode(),
    "beacon " + " ".join(MORSE[c] for c in "SHELLMATES{M0RSE_IN_A_LOG}"),
]
for e in encoded:
    lines.insert(rnd.randrange(len(lines)), e)
# one character per line, at the end of the log
lines += ["--- dump ---"] + list("shellmates{one_char_per_line}")
with open(os.path.join(out, "shellmates_notes.txt"), "w") as fh:
    fh.write("\n".join(lines) + "\n")

blob = bytearray(rnd.randbytes(400_000))
blob[100_000:100_000] = xor(b"shellmates{xor_key_from_prefix}", b"Alg3rs!")
blob[300_000:300_000] = "shellmates{utf16_big_endian}".encode("utf-16be")
with open(os.path.join(out, "shellmates_blob.bin"), "wb") as fh:
    fh.write(bytes(blob))
