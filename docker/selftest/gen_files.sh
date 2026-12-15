#!/bin/bash
# Generate stego and disk challenges with known flags into $1
set -euo pipefail
O="$1"; T=$(mktemp -d)
cd "$T"

# ---------- stego ----------
convert -size 320x240 plasma:fractal -seed 1 base.jpg
convert -size 320x240 gradient:blue-yellow base.png
convert -size 320x240 gradient:red-green base.bmp

echo "flag{steghide_empty_password}" > s1.txt
steghide embed -q -cf base.jpg -ef s1.txt -p "" -sf "$O/steghide_empty.jpg"

echo "flag{stegseek_cracked_it}" > s2.txt
steghide embed -q -cf base.jpg -ef s2.txt -p "sunshine1" -sf "$O/steghide_pass.jpg"
{ for i in $(seq 1 3000); do echo "pass$i"; done; echo sunshine1; } > "$O/wordlist.txt"

# zip appended after IEND
echo "flag{zip_after_iend}" > hidden.txt && zip -q h.zip hidden.txt
cat base.png h.zip > "$O/appended_zip.png"

# EXIF comment with a hex encoded flag
cp base.jpg "$O/exif.jpg"
exiftool -q -overwrite_original -Comment="$(echo -n 'flag{exif_hex_comment}' | xxd -p)" "$O/exif.jpg"

# LSB in a BMP (for zsteg) via python
python3 - "$O/lsb.bmp" <<'EOF'
import sys
from PIL import Image
img = Image.open("base.bmp").convert("RGB")
msg = b"flag{zsteg_bmp_lsb}\x00"
bits = [(c >> (7 - i)) & 1 for c in msg for i in range(8)]
w, h = img.size
px = img.load()
k = 0
for y in range(h):
    for x in range(w):
        p = list(px[x, y])
        for c in range(3):
            if k < len(bits):
                p[c] = (p[c] & ~1) | bits[k]; k += 1
        px[x, y] = tuple(p)
img.save(sys.argv[1])
EOF

# WAV with steghide (empty pass) + it gets a spectrogram
sox -n -r 44100 -c 1 -b 16 tone.wav synth 3 sine 440
echo "flag{wav_steghide}" > s3.txt
steghide embed -q -cf tone.wav -ef s3.txt -p "" -sf "$O/audio.wav"

# ---------- disk: MBR, FAT32 part (deleted flag) + ext4 part (bash history) ----------
dd if=/dev/zero of="$O/disk.img" bs=1M count=80 status=none
printf 'label: dos\nstart=2048, size=61440, type=e\nstart=63488, type=83\n' | sfdisk -q "$O/disk.img"
# FAT16 partition at sector 2048
dd if=/dev/zero of=fat.img bs=512 count=61440 status=none
mformat -i fat.img -v CTFDISK ::
mkdir -p d/Users/alice/Desktop
echo "meeting notes, nothing here" > d/Users/alice/Desktop/notes.txt
echo "flag{deleted_but_not_gone}" > d/Users/alice/Desktop/flag.txt
mcopy -i fat.img -s d/Users ::/
mdel -i fat.img ::/Users/alice/Desktop/flag.txt
dd if=fat.img of="$O/disk.img" bs=512 seek=2048 conv=notrunc status=none
# ext4 partition at sector 63488
mkdir -p e/home/bob
printf 'ls\ncd /tmp\necho %s | base64 -d\nexit\n' "$(echo -n 'flag{bash_history_b64}' | base64)" > e/home/bob/.bash_history
SIZE=$(( (163840 - 63488) * 512 / 1024 ))
mkfs.ext4 -q -d e ext.img "${SIZE}k"
dd if=ext.img of="$O/disk.img" bs=512 seek=63488 conv=notrunc status=none

# ---------- XOR ----------
python3 - "$O" <<'EOF'
import base64, random, sys
o = sys.argv[1]
rnd = random.Random(7)
junk = lambda n: bytes(rnd.randrange(256) for _ in range(n))
x = lambda d, k: bytes(b ^ k for b in d)
# single-byte XOR inside binary noise
open(f"{o}/xor.bin", "wb").write(junk(20000) + x(b"flag{single_byte_xor_k3y}", 0x5C) + junk(20000))
# a beacon log carrying hex(xor(base64(flag)))
layer = x(base64.b64encode(b"flag{hex_xor_base64_layers}"), 0x42).hex()
lines = [f"2026-01-01T10:00:{i:02d} beacon id={junk(8).hex()} data={junk(24).hex()}" for i in range(40)]
lines.insert(23, f"2026-01-01T10:00:23 beacon id={junk(8).hex()} data={layer}")
open(f"{o}/beacon.log", "w").write("\n".join(lines) + "\n")
EOF

# ---------- archives ----------
mkdir -p a && cd a
echo "config backup $(echo -n 'flag{nested_archive_infected}' | base64)" > secret.txt
zip -q -P infected inner.zip secret.txt
tar czf "$O/nested.tar.gz" inner.zip
echo "flag{password_given_on_cli}" > s7.txt
7z a -pTopS3cret -mhe=on "$O/locked.7z" s7.txt >/dev/null
cd ..

rm -rf "$T"
ls -la "$O"
