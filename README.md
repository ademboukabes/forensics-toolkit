# Forensics Automation Toolkit

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Docker](https://img.shields.io/badge/Docker-arm64%20%7C%20amd64-2496ED)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

Automates the first hour of a forensics challenge. Point it at a file: it detects what it is, runs the right tools in the right order, extracts everything it can and **hunts for the flag in every output**, decoded or not.

Ships with a **ready-to-use Docker environment** (50 tools, native on Apple Silicon) and the `ftk` command to drive it from macOS or Linux.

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

Docker Desktop must be running.

```bash
ftk prefix shellmates                 # once: the event's flag prefix (no -p needed afterwards)
ftk chall capture                     # finds capture.pcap in ~/Downloads -> ~/ctf/capture/, analysed there
ftk chall                             # or: pick the downloaded files from a numbered list
cd ~/ctf/capture
ftk analyse .                         # analyse again (whole folder), report in ./ftk-reports/
ftk analyse . -p otherctf             # a challenge using another flag format
ftk analyse . -P S3cret               # a password you already know (archives, steghide, encrypted files)
ftk shell                             # Linux shell with every tool, in this folder
ftk run vol -f mem.raw windows.pslist # a single command
open ftk-reports/index.html           # the full report in a browser
```

### Reading the result

The end of every run lists what was found:

- **green**: flag candidates, with how they were hidden (`base64>zlib`, `caesar(shift 11)`, `xor(key ... 'bsides')`) and where;
- **yellow**: possible flags, to check by hand: a prefix you did not give (`cspp{...}` while hunting `shellmates`: rerun with `-p cspp` to hunt it in every encoding), or a flag cut without its closing brace (`no closing brace`: the rest is in another packet, line or file);
- nothing: read the notes of `summary.md` / `report.html`, then the files they point to. Every output is already extracted and decoded.

Then open `ftk-reports/index.html` in a browser: every flag, every report (files extracted by an analysis listed under it), notes, images and output files, one click away. Same content in `summary.md` for the terminal.

## Highlights

- **One command**: detects PCAP/PCAPNG (damaged ones too), memory dump, disk image, image/audio, archive or generic file and runs the matching module. Several files or whole folders at once.
- **Flag hunter everywhere**: plain, case-insensitive prefixes, `rot13`, reversed, **single-byte XOR** (any key, found in linear time from the known prefix), `base64`, `base64url`, `hex`, `base32` and nested encodings, XORed layers included (`hex>xor(0x42)>base64`...), in ASCII, **UTF-16LE and UTF-16BE**. Also: hex with separators (`73 68`, `\x73`, `0x73,`), decimal, octal and binary bytes, URL and HTML escapes, ascii85 / base85 / base58, written morse, reversed base64, zlib / gzip / bzip2 / xz layers. Streams multi-GB files without loading them in RAM. Runs on every tool output and every extracted file. Flags with a prefix you did not give (`-p` forgotten, unusual format) are still shown apart as **possible flags**, and the end of each run lists every candidate in one place.
- **Known prefix (`-p shellmates` or `ftk prefix shellmates`)**: the encoded form of `shellmates{` is searched directly, so these cost nothing and give no noise: **every Caesar shift**, atbash, rot47, **repeating-key XOR** (the key is read off the prefix: `xor(key 627369646573 'bsides')`), one character per line / space / comma, fullwidth and styled unicode letters, invisible characters, unicode tag characters, zero-width binary. A flag cut without its closing brace is reported as a possible flag, and the prefix is also tried as a password (steghide, archives).
- **Nothing left unopened**: files carved or extracted by any module (binwalk, foremost, disk recovery, exported HTTP objects, data after an image, archive content) are sent to their own module: a pcap in a zip appended to a PNG gets the full network analysis. Same content is never analysed twice.
- **Files sent over raw sockets**: every TCP and UDP flow rebuilt as bytes (segments put back in order, retransmissions dropped), saved, hunted, and searched for files, as is or sent in base64 / hex: a zip sent with netcat gets the archive module.
- **PNG repair and decoders**: damaged signature, picture size lowered to hide rows (found back from the CRC, or from the pixel data when the CRC was recomputed), wrong chunk names / CRCs, missing IEND; QR codes and text in images read (zbar, OCR); audio decoded: morse, DTMF (digits, phone multi-tap, decimal ASCII), SSTV images, pager / APRS / EAS signals.
- **HTML report**: `index.html` with every flag and report of the folder, one `report.html` per file with its images, notes and outputs, readable offline.
- **Covert channels and ICS**: header fields, payload columns and timing of every packet group rebuilt and hunted, Modbus / S7comm / DNP3 recognised on any port.
- **Secrets shared between files**: passwords, keys, IVs, TLS key logs, private keys and NTLM hashes seen anywhere in the run (scripts, shell histories, command lines in memory or event logs, registry, captured credentials, keys found in a core dump) are collected in `secrets.txt`. Once every file is analysed, what stayed locked is tried again with them: archives, steghide, TLS captures, and encrypted files (AES ECB/CBC/CTR/GCM, ChaCha20, RC4, XOR, `openssl enc`).
- **Keys in memory**: AES key schedules (both byte layouts, OpenSSL included) and RC4 states found in core dumps, process dumps and RAM, RC4 states rewound to the start of their keystream, and the dump decrypted with them (the CBC IV is searched in memory too).
- **Windows investigations**: event logs, registry hives, Prefetch and LNK files of a folder or disk image analysed together: highlights, PowerShell script blocks rebuilt from their parts, encoded PowerShell decoded, Hayabusa alerts, SAM/LSA secrets, one timeline.
- **Safe execution**: no shell (file names with spaces or `;` are harmless), per-tool timeout, stderr kept, missing tools skipped and reported.
- **Reports**: one folder per target with every raw output, extracted files, `summary.md` and `summary.json`.
- **Tested on real tools**: Debian container with tshark, Volatility 3, Sleuth Kit, binwalk, zsteg, steghide, stegseek, on generated challenges and on the public `cridex.vmem` sample.

## Modules

| Module | What it does | Tools |
| :--- | :--- | :--- |
| **Core dump** | ELF core dumps, Windows minidumps, raw process memory: process name, command line, crash signal, mapped files, environment, strings; **compressed streams** (zlib / gzip / bzip2 / xz) decompressed; **AES key schedules** and **RC4 states** found, then the dump's random-looking regions decrypted with them (RC4 rewound to the keystream start, AES with the IV found in memory); `pypykatz` on LSASS minidumps; the keys are reused on the other files of the run | Python, `pycryptodome`, `pypykatz` |
| **Windows** | **EVTX**: every event to `events.tsv`, highlights (logons, process creation, services, scheduled tasks, accounts, log clearing, shares, Sysmon, Defender, RDP, BITS, WMI...), **4104 script blocks rebuilt** from their parts, **encoded PowerShell decoded** (`-enc`, `FromBase64String`, Gzip/Deflate layers), **Hayabusa** Sigma alerts and logon summary. **Registry**: every value dumped, RegRipper, highlights (Run keys, Winlogon / DefaultPassword, services, IFEO, UserAssist, TypedPaths, RunMRU, RDP and PuTTY servers, USB), **SAM + SYSTEM [+ SECURITY] through pypykatz** (NT hashes, LSA secrets). **Prefetch** (Win10 compressed too) and **LNK**. One `timeline.tsv` | `dissect`, Hayabusa, RegRipper, `pypykatz` |
| **Archive** | zip, 7z, rar, tar, gzip, bzip2, xz, zstd, cab: listing, comments, extraction (no password, `--password` values, classic ones like `infected`), **nested archives** (each extracted file goes to its module), mixed archives keep their clear entries; if still locked: john hash (`zip2john`, `7z2john`, `rar2john`) and a **bkcrack** hint for ZipCrypto | `7z`, John the Ripper |
| **Disk / generic** | type, MD5/SHA1/SHA256, EXIF, full ASCII + UTF-16 strings, binwalk + extraction, foremost carving. On disk images: partitions, file systems, full and **deleted** file listings, interesting paths (shell histories, hives, EVTX, Desktop, `.kdbx`...), file recovery | `file`, `exiftool`, `binwalk`, `foremost`, Sleuth Kit |
| **Memory** | OS detection (Windows/Linux/macOS), ~20 Volatility 3 plugins **in parallel** (names matched to the installed version), suspicious processes, malfind summary, `powershell -enc` decoding, automatic `dumpfiles` of user files and executables dropped in AppData/Temp (Vista+ and XP paths), raw dump flag hunt, **AES keys and RC4 states** in the dump (`crypto_keys.txt`, reused on the encrypted files of the run) | Volatility 3 |
| **Network** | **damaged capture repair** (pcapfix, bad header / broken blocks / truncated), **covert channel hunting** (IP ID, TTL, ToS, IPv6 flow label and extension header options, TCP seq / ack / window / urgent / options, ICMP id / seq, UDP source port, payload columns, inter-arrival timing; packets split per port, length and rare message type, re-sorted by any counter field; results in `covert_channels.txt`), **ICS / IoT**: Modbus, S7comm, DNP3 detected on non-standard ports and decoded, Modbus register writes and reads rebuilt as text, verbose dumps of S7comm, DNP3, EtherNet/IP, CIP, HART-IP, BACnet, IEC 104, OPC UA, MQTT, CoAP, GOOSE..., capinfos, protocol hierarchy, conversations, HTTP requests (auth, cookies, POST bodies), HTTP Basic decoding, DNS (+ **DNS exfiltration rebuild**), TLS SNI, credentials (FTP/POP/IMAP/SMTP/HTTP/Telnet/NTLM/Kerberos), exported objects (HTTP/SMB/FTP/TFTP/IMF/DICOM), TCP streams, **ICMP exfiltration**, **USB keyboard decoding**, **raw TCP / UDP streams** rebuilt as bytes and searched for files (as is, base64, hex) sent to their module (`streams_raw/`), **TLS decryption** with a key log (`SSLKEYLOGFILE`) or RSA key found anywhere in the run | `tshark`, `capinfos`, `pcapfix` |
| **Stego** | EXIF, `pngcheck`, **PNG repair** (signature, size hidden in IHDR found from the CRC or the pixel data, chunk names, CRCs, IEND, text and unknown chunks extracted; `fixed.png` analysed again), **data appended after IEND/EOI**, binwalk, `zsteg -a`, steghide (empty password), `stegseek` seed check + wordlist crack, **bit planes** (StegSolve-like) and raw LSB streams, **QR codes / barcodes**, **OCR**. Audio: spectrogram, **morse** (any speed), **DTMF** (digits, multi-tap letters, decimal ASCII), **SSTV** images (Robot, Martin, Scottie, PD... modes), POCSAG / FLEX / AFSK1200 / EAS (multimon-ng) | `exiftool`, `pngcheck`, `binwalk`, `zsteg`, `steghide`, `stegseek`, `sox`, `zbarimg`, `tesseract`, `multimon-ng`, `sstv`, Pillow, numpy |

## The `ftk` command

| Command | What it does |
| :--- | :--- |
| `ftk build` | build the image (`ftk build --no-cache` for a full rebuild) |
| `ftk shell [dir]` | interactive Linux shell, current folder (or `dir`) mounted on `/work` |
| `ftk chall [names...] [options]` | finds each name in `~/Downloads` (exact, then start, then part of the name: `ftk chall capture` finds `capture.pcap`; a path works too); without a name, lists your latest downloads to pick by number. The files are copied to a new `~/ctf/<name>` folder and analysed there (`--move` to move them, `-n name` to choose the folder name; options after the names go to the analysis: `ftk chall capture -p cspp`) |
| `ftk prefix <prefix>` | default flag prefix for the event (`ftk prefix shellmates`), used when no `-p` is given; `ftk prefix --clear` to remove |
| `ftk analyse <files...> [options]` | run the toolkit, same options as below, reports in `./ftk-reports` |
| `ftk run <cmd...>` | run one command in the container; piped input works (`cat x \| ftk run base64 -d`) |
| `ftk doctor` | check all 50 tools and the Docker RAM |
| `ftk selftest` | unit tests + generated challenges, checks every flag is found |
| `ftk install` | symlink `ftk` into your PATH |
| `ftk update` | `git pull` + rebuild (only gets what is merged on GitHub) |

The image contains, besides the toolkit: Sleuth Kit, Dissect, ewf-tools, photorec, Volatility 3, pypykatz, tshark, tcpflow, ngrep, scapy, zsteg, steghide, stegseek, sox, ffmpeg, ImageMagick, **Hayabusa** (EVTX + Sigma), RegRipper, regipy, python-evtx, oletools, pdf-parser, pdfid, oledump, **John the Ripper jumbo** (+ every `*2john`), **bkcrack**, yara and rockyou. Full list and details: [docker/README.md](docker/README.md).

## Toolkit usage and options

Inside the container (`ftk shell`) the toolkit is the `forensic` command; without Docker, `python forensic.py`.

```bash
forensic challenge.pcapng                  # auto-detect
forensic memdump.raw -p shellmates -j 6    # event flag prefix, 6 parallel plugins
forensic disk.img image.png capture.pcap   # several targets
forensic ./challenge_files/                # whole folder: secrets found in one file open the others
forensic suspicious.bin -m stego           # force a module
forensic ./files --detect                  # only show the detected types
```

| Option | Meaning |
| :--- | :--- |
| `-p, --prefix` | flag prefix, repeatable (`-p shellmates -p ctf`). Default: `flag ctf shellmates htb thm picoctf ductf csawctf` |
| `-r, --regex` | custom flag regex (overrides `--prefix`) |
| `-m, --module` | `auto` (default), `archive`, `coredump`, `disk`, `memory`, `network`, `stego`, `windows`, `generic` |
| `-t, --timeout` | per-tool timeout in seconds (default 300) |
| `-j, --jobs` | parallel Volatility plugins (default 4) |
| `-w, --wordlist` | wordlist for stegseek (default: rockyou if found) |
| `-P, --password` | password to try on archives, steghide and encrypted files, repeatable (passwords found in the run are tried too) |
| `--vol` | Volatility command, e.g. `--vol "python3 /opt/volatility3/vol.py"` |
| `--streams` | max TCP streams to follow (default 200) |
| `--no-extract` | no carving / extraction (faster on huge images) |
| `-o, --out` | report folder (default `reports`, `ftk-reports` with `ftk analyse`) |

Each module also runs on its own: `automation-scripts/{archive/archive_scan.py, coredump/coredump_scan.py, disk/disk_scan.py, memory/memory_scan.py, network/pcap_scan.py, steganography/stego_scan.py, windows/windows_scan.py} <file>`.

When several files are analysed, a last report `secrets_run_<date>/` lists the secrets of the run (`secrets.txt`, plus `tls_keylog.txt`, `privkey_N.pem`, `ntlm_hashes.txt` ready for tshark / hashcat), what was opened in the second pass and what is still locked.

## Output

```
ftk-reports/
├── index.html            # every flag and report of the folder: open this first
└── network_capture.pcapng_20261211-120000/
    ├── report.html           # this file: flags, notes, images, links to every output
    ├── summary.md            # flag candidates, possible flags, notes, extracted artifacts, tool status
    ├── summary.json          # same, machine readable
    ├── protocol_hierarchy.txt
    ├── http_requests.tsv
    ├── dns_queries.tsv
    ├── dns_exfil_<domain>.txt
    ├── credentials.txt
    ├── streams/              # followed TCP streams (text)
    ├── streams_raw/          # every TCP / UDP flow as bytes, index.tsv, files/ found inside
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

`ftk selftest` generates challenges with known flags and checks the toolkit finds them all. Current result on Apple Silicon: **50/50 tools ok, 112 unit tests, 53/53 flags**, in about 3 minutes.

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
| `secret_chain/` | zip whose password is only in a backup script of the same folder (analysed after the zip) |
| `encrypted_note/` | `openssl enc -pbkdf2` file + the shell history holding the password |
| `crash/` | core dump of a C program (OpenSSL) that encrypted secrets and wiped them: AES-256-CBC (key schedule + IV in memory), RC4 (state taken after encryption), and a stolen file encrypted with the same AES key in CTR mode |
| `tls_case/` | TLS 1.3 HTTPS capture + the browser's key log, analysed after the capture |
| `win_case/` | Security.evtx (`powershell -enc` in a 4688), PowerShell/Operational.evtx (base64 cut across two 4104 parts), NTUSER.DAT (encoded Run key) |
| `win_disk.img` | the same artefacts inside a FAT disk image: recovered, then analysed together |
| `raw_tcp.pcap` | zip sent over a bare TCP socket (netcat), segments out of order and retransmitted |
| `udp_b64.pcap` | PNG sent as base64 lines in UDP datagrams, flag in a compressed zTXt chunk |
| `png_crc.png` | height lowered in IHDR (CRC left as is), QR code in the hidden rows |
| `png_data.png` | height lowered with a recomputed CRC and a wiped signature, text in the hidden rows (OCR) |
| `morse.wav` | morse code with noise |
| `dtmf.wav` / `multitap.wav` | DTMF tones: decimal ASCII codes / phone keypad multi-tap |
| `sstv.wav` | Robot 36 SSTV transmission of a QR code |
| `shellmates_notes.txt` | (`-p shellmates`) a log hiding seven flags: decimal bytes, Caesar shift, hex of a repeating-key XOR, zlib in base64, ascii85, morse, one character per line |
| `shellmates_blob.bin` | (`-p shellmates`) random bytes with a 7-byte-key XOR flag and a UTF-16BE flag |

## Tips and known limits

- **macOS case-sensitivity**: macOS folders are case-insensitive, so `Flag.txt` and `flag.txt` overwrite each other when an archive or a Linux image is extracted into them. Extract in `/scratch` (a case-sensitive Docker volume) from `ftk shell`.
- **hashcat** stays on the host: Docker has no GPU access on macOS, while `brew install hashcat` uses the Apple GPU. Extract hashes in the container (`zip2john`, `office2john`...), crack them on the host.
- **Big memory dumps**: give Docker 8 GB+ of RAM; if Volatility runs out of memory, lower parallelism with `-j 2`.
- **Volatility 3** has no `netscan` for Windows XP/2003, and Linux/macOS dumps need matching symbol files.
- **Automation is a first pass**: on hard challenges the flag is rarely found automatically, but every output is already extracted, decoded and sorted for manual analysis.
- **Keys in memory**: AES decryption key schedules (OpenSSL `AES_set_decrypt_key`) are not searched, only encryption ones; AES-CTR / GCM data inside a dump needs its nonce. Raw keys held without a schedule are only found when they are written as text (`key = ...`).
- **Flag hunt limits**: a repeating XOR key longer than `prefix{` (11 bytes for `shellmates{`) cannot be read off the prefix; Vigenère and other keyed ciphers are not tried; the known-prefix tricks only run for the prefixes given (`-p` / `ftk prefix`), other formats only show up as possible flags.
- **Give related files together** (`ftk analyse case/` or several files): secrets are only shared within one run.
- **Untested**: building the image on amd64 (Intel) hosts; Linux and macOS memory dumps.

## Project structure

```
forensics-toolkit/
├── ftk                      # Docker environment command (macOS / Linux)
├── forensic.py              # toolkit CLI + type detection
├── automation-scripts/
│   ├── archive/             # zip / 7z / rar / tar... extraction
│   ├── common/              # runner, flag hunter, secrets store, ciphers, key search, PowerShell decoder, HTML report
│   ├── coredump/            # core dumps, minidumps, process memory
│   ├── disk/                # disk images & generic files
│   ├── memory/              # Volatility 3 automation
│   ├── network/             # tshark automation, pcap reader, raw streams, covert channels, ICS
│   ├── steganography/       # image / audio stego, PNG repair, audio decoders
│   └── windows/             # EVTX, registry, Prefetch, LNK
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
- [x] Windows artefacts module: EVTX (+ Hayabusa), registry (+ RegRipper, pypykatz), Prefetch, LNK, timeline
- [ ] MFT / USN journal timeline
- [ ] Documents module: `olevba`, `pdf-parser` (tools already in the image)
- [x] Archives module: nested extraction, passwords, `*2john` hash extraction, `bkcrack` hint
- [x] Single-byte XOR in the flag hunter, damaged capture repair
- [x] Covert channel hunting, ICS protocols on any port, carved files sent to their module
- [x] TLS decryption when a key log or RSA key is found in the run
- [x] Secrets shared between files, second pass on what stayed locked
- [x] Core dump module: AES / RC4 key search, in-memory decryption
- [x] Raw TCP / UDP streams and the files they carry
- [x] PNG repair, QR codes, OCR, morse / DTMF / SSTV decoding
- [x] HTML report
- [x] Known-prefix hunt: Caesar, atbash, rot47, repeating-key XOR, split characters, unicode tricks; numeric / base85 / compressed layers
- [ ] Suspicion scoring

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
