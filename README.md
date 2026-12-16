# Forensics Automation Toolkit

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Docker](https://img.shields.io/badge/Docker-arm64%20%7C%20amd64-2496ED)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

Automates the first hour of a forensics challenge. Point it at a file: it detects what it is, runs the right tools in the right order, extracts everything it can and **hunts for the flag in every output**, decoded or not.

Ships with a **ready-to-use Docker environment** (44 tools, native on Apple Silicon) and the `ftk` command to drive it from macOS or Linux.

Built for CTFs (intermediate to hard forensics) and first-pass DFIR triage.

## Contents

- [Quick start](#quick-start)
- [Highlights](#highlights)
- [Modules](#modules)
- [The `ftk` command](#the-ftk-command)
- [Toolkit usage and options](#toolkit-usage-and-options)
- [Output](#output)
- [Installation without Docker](#installation-without-docker)
- [Testing](#testing)
- [Tips and known limits](#tips-and-known-limits)
- [Project structure](#project-structure)
- [Roadmap](#roadmap)

## Quick start

**Once, before the CTF** (Docker Desktop running, 8 GB of RAM or more in Settings > Resources):

```bash
git clone https://github.com/ademboukabes/forensics-toolkit.git
cd forensics-toolkit
./ftk install     # puts `ftk` in your PATH
ftk build         # 15-30 min the first time (downloads + compiles John the Ripper)
ftk doctor        # every tool should be "ok"
ftk selftest      # generated challenges: every flag must be found
```

**During the CTF:**

```bash
cd ~/ctf/chall3
ftk analyse capture.pcapng -p myctf   # auto triage + flag hunt, report in ./ftk-reports/
ftk shell                             # Linux shell with every tool, in this folder
ftk run vol -f mem.raw windows.pslist # a single command
```

Then read `ftk-reports/<...>/summary.md` first: flag candidates, notes, extracted files.

## Highlights

- **One command**: detects PCAP/PCAPNG (damaged ones too), memory dump, disk image, image/audio, archive or generic file and runs the matching module. Several files or whole folders at once.
- **Flag hunter everywhere**: plain, case-insensitive prefixes, `rot13`, reversed, **single-byte XOR** (any key, found in linear time from the known prefix), `base64`, `base64url`, `hex`, `base32` and nested encodings, XORed layers included (`hex>xor(0x42)>base64`...), in ASCII **and UTF-16LE** (Windows memory). Streams multi-GB files without loading them in RAM. Runs on every tool output and every extracted file.
- **Nothing left unopened**: files carved or extracted by any module (binwalk, foremost, disk recovery, exported HTTP objects, data after an image, archive content) are sent to their own module: a pcap in a zip appended to a PNG gets the full network analysis. Same content is never analysed twice.
- **Covert channels and ICS**: header fields, payload columns and timing of every packet group rebuilt and hunted, Modbus / S7comm / DNP3 recognised on any port.
- **Safe execution**: no shell (file names with spaces or `;` are harmless), per-tool timeout, stderr kept, missing tools skipped and reported.
- **Reports**: one folder per target with every raw output, extracted files, `summary.md` and `summary.json`.
- **Tested on real tools**: Debian container with tshark, Volatility 3, Sleuth Kit, binwalk, zsteg, steghide, stegseek, on generated challenges and on the public `cridex.vmem` sample.

## Modules

| Module | What it does | Tools |
| :--- | :--- | :--- |
| **Archive** | zip, 7z, rar, tar, gzip, bzip2, xz, zstd, cab: listing, comments, extraction (no password, `--password` values, classic ones like `infected`), **nested archives** (each extracted file goes to its module), mixed archives keep their clear entries; if still locked: john hash (`zip2john`, `7z2john`, `rar2john`) and a **bkcrack** hint for ZipCrypto | `7z`, John the Ripper |
| **Disk / generic** | type, MD5/SHA1/SHA256, EXIF, full ASCII + UTF-16 strings, binwalk + extraction, foremost carving. On disk images: partitions, file systems, full and **deleted** file listings, interesting paths (shell histories, hives, EVTX, Desktop, `.kdbx`...), file recovery | `file`, `exiftool`, `binwalk`, `foremost`, Sleuth Kit |
| **Memory** | OS detection (Windows/Linux/macOS), ~20 Volatility 3 plugins **in parallel** (names matched to the installed version), suspicious processes, malfind summary, `powershell -enc` decoding, automatic `dumpfiles` of user files and executables dropped in AppData/Temp (Vista+ and XP paths), raw dump flag hunt | Volatility 3 |
| **Network** | **damaged capture repair** (pcapfix, bad header / broken blocks / truncated), **covert channel hunting** (IP ID, TTL, ToS, IPv6 flow label and extension header options, TCP seq / ack / window / urgent / options, ICMP id / seq, UDP source port, payload columns, inter-arrival timing; packets split per port, length and rare message type, re-sorted by any counter field; results in `covert_channels.txt`), **ICS / IoT**: Modbus, S7comm, DNP3 detected on non-standard ports and decoded, Modbus register writes and reads rebuilt as text, verbose dumps of S7comm, DNP3, EtherNet/IP, CIP, HART-IP, BACnet, IEC 104, OPC UA, MQTT, CoAP, GOOSE..., capinfos, protocol hierarchy, conversations, HTTP requests (auth, cookies, POST bodies), HTTP Basic decoding, DNS (+ **DNS exfiltration rebuild**), TLS SNI, credentials (FTP/POP/IMAP/SMTP/HTTP/Telnet/NTLM/Kerberos), exported objects (HTTP/SMB/FTP/TFTP/IMF/DICOM), TCP streams, **ICMP exfiltration**, **USB keyboard decoding** | `tshark`, `capinfos`, `pcapfix` |
| **Stego** | EXIF, `pngcheck`, **data appended after IEND/EOI**, binwalk, `zsteg -a`, steghide (empty password), `stegseek` seed check + wordlist crack, **bit planes** (StegSolve-like) and raw LSB streams, audio spectrogram | `exiftool`, `pngcheck`, `binwalk`, `zsteg`, `steghide`, `stegseek`, `sox`, Pillow |

## The `ftk` command

| Command | What it does |
| :--- | :--- |
| `ftk build` | build the image (`ftk build --no-cache` for a full rebuild) |
| `ftk shell [dir]` | interactive Linux shell, current folder (or `dir`) mounted on `/work` |
| `ftk analyse <files...> [options]` | run the toolkit, same options as below, reports in `./ftk-reports` |
| `ftk run <cmd...>` | run one command in the container; piped input works (`cat x \| ftk run base64 -d`) |
| `ftk doctor` | check all 44 tools and the Docker RAM |
| `ftk selftest` | unit tests + generated challenges, checks every flag is found |
| `ftk install` | symlink `ftk` into your PATH |
| `ftk update` | `git pull` + rebuild |

The image contains, besides the toolkit: Sleuth Kit, Dissect, ewf-tools, photorec, Volatility 3, pypykatz, tshark, tcpflow, ngrep, scapy, zsteg, steghide, stegseek, sox, ffmpeg, ImageMagick, **Hayabusa** (EVTX + Sigma), RegRipper, regipy, python-evtx, oletools, pdf-parser, pdfid, oledump, **John the Ripper jumbo** (+ every `*2john`), **bkcrack**, yara and rockyou. Full list and details: [docker/README.md](docker/README.md).

## Toolkit usage and options

Inside the container (`ftk shell`) the toolkit is the `forensic` command; without Docker, `python forensic.py`.

```bash
forensic challenge.pcapng                  # auto-detect
forensic memdump.raw -p shellmates -j 6    # event flag prefix, 6 parallel plugins
forensic disk.img image.png capture.pcap   # several targets
forensic ./challenge_files/                # whole folder
forensic suspicious.bin -m stego           # force a module
forensic ./files --detect                  # only show the detected types
```

| Option | Meaning |
| :--- | :--- |
| `-p, --prefix` | flag prefix, repeatable (`-p shellmates -p ctf`). Default: `flag ctf shellmates htb thm picoctf ductf csawctf` |
| `-r, --regex` | custom flag regex (overrides `--prefix`) |
| `-m, --module` | `auto` (default), `archive`, `disk`, `memory`, `network`, `stego`, `generic` |
| `-t, --timeout` | per-tool timeout in seconds (default 300) |
| `-j, --jobs` | parallel Volatility plugins (default 4) |
| `-w, --wordlist` | wordlist for stegseek (default: rockyou if found) |
| `-P, --password` | password to try on archives and steghide, repeatable |
| `--vol` | Volatility command, e.g. `--vol "python3 /opt/volatility3/vol.py"` |
| `--streams` | max TCP streams to follow (default 200) |
| `--no-extract` | no carving / extraction (faster on huge images) |
| `-o, --out` | report folder (default `reports`, `ftk-reports` with `ftk analyse`) |

Each module also runs on its own: `automation-scripts/{archive/archive_scan.py, disk/disk_scan.py, memory/memory_scan.py, network/pcap_scan.py, steganography/stego_scan.py} <file>`.

## Output

```
ftk-reports/network_capture.pcapng_20261211-120000/
├── summary.md            # flag candidates, notes, extracted artifacts, tool status
├── summary.json          # same, machine readable
├── protocol_hierarchy.txt
├── http_requests.tsv
├── dns_queries.tsv
├── dns_exfil_<domain>.txt
├── credentials.txt
├── streams/              # followed TCP streams
├── objects/http/         # exported files
└── usb_keyboard.txt      # if a USB keyboard capture was found
```

## Installation without Docker

```bash
git clone https://github.com/ademboukabes/forensics-toolkit.git
cd forensics-toolkit
pip install -r requirements.txt
```

External tools (install what you need, missing ones are skipped and reported):

```bash
# Debian / Kali / Ubuntu
sudo apt install file libimage-exiftool-perl binwalk foremost sleuthkit tshark \
                 pngcheck steghide sox
sudo gem install zsteg
# stegseek: https://github.com/RickdeJager/stegseek
# macOS (steghide / stegseek are not available: use the Docker image)
brew install exiftool binwalk sleuthkit wireshark pngcheck sox
```

## Testing

```bash
ftk selftest                                 # full end-to-end test in the container
python -m unittest discover -s tests -v      # unit tests only, no external tool needed
```

`ftk selftest` generates challenges with known flags and checks the toolkit finds them all. Current result on Apple Silicon: **44/44 tools ok, 49 unit tests, 26/26 flags**.

| Challenge | Hidden with |
| :--- | :--- |
| `appended_zip.png` | zip appended after the PNG IEND chunk |
| `exif.jpg` | hex-encoded EXIF comment |
| `lsb.bmp` | RGB LSB (zsteg) |
| `steghide_empty.jpg` / `steghide_pass.jpg` | steghide, empty password / password cracked by stegseek |
| `audio.wav` | steghide in a WAV |
| `net.pcap` | HTTP file download, rot13 TCP stream, DNS exfiltration, ICMP tunnel |
| `usb.pcap` | USB keyboard capture |
| `disk.img` | deleted file on FAT, base64 in an ext4 `.bash_history` |
| `xor.bin` | single-byte XOR in binary noise |
| `beacon.log` | `hex(xor(base64(flag)))` among random hex beacons |
| `nested.tar.gz` | tar.gz > zip with the password `infected` > base64 |
| `locked.7z` | 7z with encrypted headers, password given with `-P` |
| `broken_header.pcap` / `broken_block.pcapng` | damaged captures, flag only reachable once repaired (DNS exfiltration) |
| `ipv6_options.pcap` | `xor(base64(flag))` in IPv6 hop-by-hop PadN options, sent out of order among normal pings |
| `ttl_bits.pcap` | flag bits in the TTL (64 / 128) |
| `ip_id.pcap` | 2 flag bytes per IP ID of TCP SYNs |
| `modbus_port.pcap` | Modbus/TCP on port 5020, one character per register write between read polls |
| `custom_proto.pcap` | custom UDP protocol: 3 bytes in a rare message type among 500 normal messages, ids shuffled |
| `icmp_timing.pcap` | flag bits in the delay between ICMP echo requests |
| `image_with_capture.png` | PNG + appended zip holding a capture (TTL bits): stego > archive > network |

## Tips and known limits

- **macOS case-sensitivity**: macOS folders are case-insensitive, so `Flag.txt` and `flag.txt` overwrite each other when an archive or a Linux image is extracted into them. Extract in `/scratch` (a case-sensitive Docker volume) from `ftk shell`.
- **hashcat** stays on the host: Docker has no GPU access on macOS, while `brew install hashcat` uses the Apple GPU. Extract hashes in the container (`zip2john`, `office2john`...), crack them on the host.
- **Big memory dumps**: give Docker 8 GB+ of RAM; if Volatility runs out of memory, lower parallelism with `-j 2`.
- **Volatility 3** has no `netscan` for Windows XP/2003, and Linux/macOS dumps need matching symbol files.
- **Automation is a first pass**: on hard challenges the flag is rarely found automatically, but every output is already extracted, decoded and sorted for manual analysis.
- **Untested**: building the image on amd64 (Intel) hosts; Linux and macOS memory dumps.

## Project structure

```
forensics-toolkit/
├── ftk                      # Docker environment command (macOS / Linux)
├── forensic.py              # toolkit CLI + type detection
├── automation-scripts/
│   ├── archive/             # zip / 7z / rar / tar... extraction
│   ├── common/utils.py      # safe runner, flag hunter, strings, reports
│   ├── disk/                # disk images & generic files
│   ├── memory/              # Volatility 3 automation
│   ├── network/             # tshark automation, pcap reader, covert channels, ICS
│   └── steganography/       # image / audio stego
├── docker/
│   ├── Dockerfile           # the CTF environment image
│   ├── tools.txt            # tools checked by `ftk doctor`
│   └── selftest/            # challenge generators + end-to-end test
├── tests/                   # unit tests (no external tool needed)
└── requirements.txt
```

## Roadmap

- [x] Unified CLI with type detection
- [x] JSON and Markdown reports
- [x] Docker environment, `ftk` command, doctor and selftest
- [ ] Windows artefacts module: EVTX through Hayabusa, registry through RegRipper/regipy, prefetch, MFT timeline (tools already in the image)
- [ ] Documents module: `olevba`, `pdf-parser` (tools already in the image)
- [x] Archives module: nested extraction, passwords, `*2john` hash extraction, `bkcrack` hint
- [x] Single-byte XOR in the flag hunter, damaged capture repair
- [x] Covert channel hunting, ICS protocols on any port, carved files sent to their module
- [ ] TLS decryption when an `SSLKEYLOGFILE` is provided
- [ ] Suspicion scoring

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
