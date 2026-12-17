# ftk: the CTF environment in a container

One Docker image with every forensics tool the toolkit drives plus the usual manual tools, and a small `ftk` command to use it from macOS (or Linux) as if it were installed locally.

Native on Apple Silicon (arm64) and Intel/AMD (amd64): no emulation, full speed.

## Setup (once, before the CTF)

```bash
git clone https://github.com/ademboukabes/forensics-toolkit.git
cd forensics-toolkit
./ftk install      # puts `ftk` in your PATH
ftk build          # 10-20 min the first time
ftk doctor         # every tool should be "ok"
ftk selftest       # generates challenges, every flag must be found
```

Docker Desktop: give it **8 GB of RAM or more** (Settings > Resources) for big memory dumps.

## During the CTF

```bash
cd ~/ctf/chall3
ftk analyse capture.pcapng -p shellmates   # auto triage, report in ./ftk-reports/
ftk shell                                  # Linux shell with every tool, in this folder
ftk run vol -f mem.raw windows.pslist      # a single command
```

- Your current folder is `/work` in the container: files are shared both ways, so you can open the same pcap in Wireshark on macOS.
- Files outside the current folder are mounted read-only automatically (`ftk analyse ~/Downloads/x.pcap` works).
- Volatility symbols are cached in a Docker volume: downloaded once per Windows build, not once per run.

### Case-sensitivity trap (macOS)

macOS folders are case-insensitive: `Flag.txt` and `flag.txt` overwrite each other when an archive or a Linux image is extracted into a folder shared from macOS. For extractions where it matters, work in `/scratch` (a case-sensitive Docker volume, kept between runs):

```bash
ftk shell
cp chall.tar /scratch/ && cd /scratch && tar xf chall.tar
```

## What's inside

| Area | Tools |
| :--- | :--- |
| Toolkit | `forensic` (auto triage + flag hunt), `ftk-selftest` |
| Triage | file, exiftool, binwalk, foremost, 7z, unar, qpdf, poppler (pdftotext), xxd, strings |
| Disk | Sleuth Kit, ewf-tools (E01), testdisk / photorec, Dissect (`target-query`, `target-shell`) |
| Memory | Volatility 3 (+ pycryptodome, yara-python), pypykatz |
| Network | tshark, capinfos, pcapfix, tcpflow, ngrep, scapy, pyshark |
| Stego / media | pngcheck, zsteg, steghide, stegseek, sox, ffmpeg, ImageMagick, zbarimg (QR codes), tesseract (OCR) |
| Audio signals | multimon-ng (DTMF, morse, POCSAG, FLEX, AFSK1200/APRS, EAS), sstv (SSTV decoder), pysstv (encoder) |
| Windows artefacts | Hayabusa (EVTX + Sigma), Dissect (`dissect.eventlog`, `dissect.regf`), python-evtx, RegRipper (`rip`), regipy, pypykatz (`pypykatz registry`, `pypykatz lsa minidump`) |
| Documents | oletools (`olevba`...), pdf-parser, pdfid, oledump |
| Passwords | John the Ripper jumbo (+ all `*2john`), bkcrack, rockyou (`/usr/share/wordlists/rockyou.txt`) |
| Malware | yara, capstone |

GUI tools (Wireshark, CyberChef, browser) stay on macOS. So does **hashcat**: Docker has no GPU access on macOS, while `brew install hashcat` uses the Apple GPU (Metal) and is far faster. Extract the hash in the container (`zip2john`, `office2john`...), crack it on the host. Windows-only GUI tools (Registry Explorer, Timeline Explorer...) need a Windows VM.

## Commands

| Command | What it does |
| :--- | :--- |
| `ftk build` | build the image (`ftk build --no-cache` to force a full rebuild) |
| `ftk shell [dir]` | interactive shell, current dir (or `dir`) mounted on `/work` |
| `ftk analyse <files...> [options]` | run `forensic.py`; same options (`-p`, `-m`, `-j`, `-w`...), reports in `./ftk-reports` |
| `ftk run <cmd...>` | run one command in the container |
| `ftk doctor` | check every tool and the Docker RAM |
| `ftk selftest` | end-to-end test on generated challenges |
| `ftk install` | symlink `ftk` into your PATH |
| `ftk update` | `git pull` + rebuild |

## Cleaning up

```bash
docker rmi ftk:latest                 # the image
docker volume rm ftk-cache ftk-scratch  # caches and scratch space
```
