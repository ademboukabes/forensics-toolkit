#  Forensics Automation Toolkit

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

A Python toolkit that automates the first hour of a forensics challenge: point it at a file, it detects what it is, runs the right tools in the right order, extracts everything it can and **hunts for the flag in every output**, decoded or not.

Built for CTFs (intermediate to hard forensics) and first-pass DFIR triage.

##  Highlights

- **One command**: `python forensic.py <file>` detects PCAP, memory dump, disk image, image/audio, or generic file.
- **Flag hunter everywhere**: plain, case-insensitive prefixes, `rot13`, reversed, `base64`, `base64url`, `hex`, `base32`, nested encodings (`base64>hex`...), ASCII **and UTF-16LE** (Windows memory). Streams multi-GB files without loading them in RAM.
- **Safe execution**: no shell, arguments passed as lists (file names with spaces or `;` are harmless), per-tool timeout, stderr kept, missing tools skipped and reported.
- **Reports**: one folder per target (`reports/<module>_<file>_<timestamp>/`) with every raw output, extracted files, `summary.md` and `summary.json`.

##  Modules

| Module | What it does | Tools |
| :--- | :--- | :--- |
| **Disk / generic** | type, MD5/SHA1/SHA256, EXIF, full ASCII + UTF-16 strings, binwalk + extraction, foremost carving. On disk images: partitions, file systems, full and deleted file listings, interesting paths (histories, hives, EVTX, Desktop, `.kdbx`...), `tsk_recover` | `file`, `exiftool`, `binwalk`, `foremost`, Sleuth Kit |
| **Memory** | OS detection (Windows/Linux/macOS), ~20 Volatility 3 plugins **in parallel**, suspicious processes, `powershell -enc` decoding, auto `dumpfiles` of user files seen by `filescan`, raw dump flag hunt | Volatility 3 |
| **Network** | capinfos, protocol hierarchy, conversations, HTTP requests (auth, cookies, POST bodies), DNS (+ DNS exfiltration rebuild), TLS SNI, credentials (FTP/POP/IMAP/SMTP/HTTP/Telnet/NTLM/Kerberos), exported objects (HTTP/SMB/FTP/TFTP/IMF/DICOM), TCP stream follow, ICMP payloads, **USB keyboard decoding** | `tshark`, `capinfos` |
| **Stego** | EXIF, `pngcheck`, **data appended after IEND/EOI**, binwalk, `zsteg -a`, steghide (empty password), `stegseek` seed check + wordlist crack, **bit planes** (StegSolve-like) and raw LSB streams, audio spectrogram | `exiftool`, `pngcheck`, `binwalk`, `zsteg`, `steghide`, `stegseek`, `sox`, Pillow |

##  Docker environment (recommended, especially on macOS)

Every tool preinstalled in one image, native on Apple Silicon, driven by the `ftk` command:

```bash
./ftk install && ftk build && ftk selftest   # once, before the CTF
ftk analyse challenge.pcapng -p myctf        # during the CTF
ftk shell                                    # Linux shell with every tool
```

See [docker/README.md](docker/README.md).

##  Installation (without Docker)

```bash
git clone https://github.com/ademboukabes/forensics-toolkit.git
cd forensics-toolkit
pip install -r requirements.txt
```

External tools (install what you need, missing ones are skipped):

```bash
# Debian / Kali / Ubuntu
sudo apt install file libimage-exiftool-perl binwalk foremost sleuthkit tshark \
                 pngcheck steghide sox
sudo gem install zsteg
# stegseek: https://github.com/RickdeJager/stegseek/releases
# macOS
brew install exiftool binwalk sleuthkit wireshark pngcheck sox
```

##  Usage

```bash
python forensic.py challenge.pcapng                 # auto-detect
python forensic.py memdump.raw -p shellmates -j 6   # custom flag prefix, 6 parallel plugins
python forensic.py disk.img image.png capture.pcap  # several targets
python forensic.py ./challenge_files/               # whole directory
python forensic.py suspicious.bin -m stego          # force a module
python forensic.py ./files --detect                 # only show detected types
```

Common options:

| Option | Meaning |
| :--- | :--- |
| `-p, --prefix` | flag prefix, repeatable (`-p shellmates -p ctf`). Default: `flag ctf htb thm picoctf ductf csawctf` |
| `-r, --regex` | custom flag regex (overrides `--prefix`) |
| `-m, --module` | `auto` (default), `disk`, `memory`, `network`, `stego`, `generic` |
| `-t, --timeout` | per-tool timeout in seconds (default 300) |
| `-j, --jobs` | parallel Volatility plugins (default 4) |
| `-w, --wordlist` | wordlist for stegseek (default: rockyou if found) |
| `--vol` | Volatility command, e.g. `--vol "python3 /opt/volatility3/vol.py"` |
| `--streams` | max TCP streams to follow (default 200) |
| `--no-extract` | no carving / extraction (faster on huge images) |
| `-o, --out` | report directory (default `reports`) |

Each module still works on its own:

```bash
python automation-scripts/disk/disk_scan.py <file>
python automation-scripts/memory/memory_scan.py <dump>
python automation-scripts/network/pcap_scan.py <pcap>
python automation-scripts/steganography/stego_scan.py <image_or_audio>
```

##  Output

```
reports/network_capture.pcapng_20260101-120000/
├── summary.md            # flags, notes, extracted artifacts, tool status
├── summary.json          # same, machine readable
├── protocol_hierarchy.txt
├── http_requests.tsv
├── dns_queries.tsv
├── credentials.txt
├── streams/              # followed TCP streams
├── objects/http/         # exported files
└── usb_keyboard.txt      # if a USB keyboard capture was found
```

##  Project Structure

```
forensics-toolkit/
├── forensic.py              # unified CLI + type detection
├── automation-scripts/
│   ├── common/utils.py      # safe runner, flag hunter, strings, reports
│   ├── disk/                # disk images & generic files
│   ├── memory/              # Volatility 3 automation
│   ├── network/             # tshark automation
│   └── steganography/       # image / audio stego
├── tests/                   # unit tests (no external tool needed)
└── requirements.txt
```

##  Tests

```bash
python -m unittest discover -s tests -v
```

##  Roadmap

- [x] **Unified CLI**: single `forensic.py` entry point
- [x] **JSON Reports**: `summary.json` per target
- [ ] Windows artefacts: EVTX (Hayabusa/Chainsaw), registry (RegRipper), prefetch
- [ ] Document analysis: `olevba`, `pdf-parser`
- [ ] Archive handling: `zip2john`/`bkcrack` helpers
- [ ] **Suspect Scoring**: automated "suspiciousness" rating

##  Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
