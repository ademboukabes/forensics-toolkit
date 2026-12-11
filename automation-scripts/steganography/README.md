# Steganography Module

## script: stego_scan.py

Image and audio steganography triage.

### Features
- EXIF metadata, `pngcheck` structure check
- Data appended after PNG IEND / JPEG EOI / GIF trailer
- `binwalk` scan + extraction, `zsteg -a` (PNG/BMP)
- `steghide` with an empty password, `stegseek` seed check and wordlist crack (JPEG/BMP/WAV/AU)
- Bit planes for every channel (StegSolve-like) and raw LSB streams (RGB, BGR, R, G, B, RGBA)
- Audio spectrogram (`sox`)

### Usage
```bash
python automation-scripts/steganography/stego_scan.py <image_or_audio> [-w rockyou.txt]
```

### Dependencies
`exiftool`, `pngcheck`, `binwalk`, `zsteg`, `steghide`, `stegseek`, `sox`, Pillow (Python)
