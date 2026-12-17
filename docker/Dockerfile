# Forensics CTF environment: every tool the toolkit drives, plus the usual
# manual tools. Builds natively on arm64 (Apple Silicon) and amd64.
#
#   ./ftk build        (from the repo root)

FROM python:3.12-bookworm

ARG DEBIAN_FRONTEND=noninteractive
ARG HAYABUSA_VERSION=4.5.2
ARG BKCRACK_VERSION=1.8.1

# --- system packages --------------------------------------------------------
RUN echo 'wireshark-common wireshark-common/install-setuid boolean false' | debconf-set-selections && \
    apt-get update && apt-get install -y --no-install-recommends \
      # triage / files
      file libimage-exiftool-perl binwalk foremost xxd bsdextrautils binutils \
      p7zip-full unzip zip unar qpdf poppler-utils sqlite3 jq less vim-tiny tree \
      # disk
      sleuthkit ewf-tools testdisk mtools e2fsprogs fdisk \
      # network
      tshark tcpflow ngrep \
      # stego / media
      pngcheck steghide sox ffmpeg imagemagick ruby \
      # registry (RegRipper deps), yara
      libparse-win32registry-perl yara \
      # build deps (stegseek, john jumbo)
      build-essential cmake git wget ca-certificates pkg-config \
      libmhash-dev libmcrypt-dev libjpeg-dev zlib1g-dev libssl-dev libbz2-dev libgmp-dev libpcap-dev \
    && gem install --no-document zsteg \
    && rm -rf /var/lib/apt/lists/*

# --- stegseek (no arm64 package upstream: build from source) -----------------
RUN git clone --depth 1 https://github.com/RickdeJager/stegseek /tmp/stegseek && \
    cd /tmp/stegseek && mkdir build && cd build && \
    cmake -DCMAKE_BUILD_TYPE=Release .. && make -j"$(nproc)" && make install && \
    rm -rf /tmp/stegseek

# --- John the Ripper jumbo (zip2john, office2john, keepass2john, ...) ---------
RUN git clone --depth 1 https://github.com/openwall/john /opt/john && \
    cd /opt/john/src && ./configure --disable-native-tests && make -sj"$(nproc)" && \
    rm -rf /opt/john/.git && \
    printf '#!/bin/sh\nexec /opt/john/run/john "$@"\n' > /usr/local/bin/john && chmod +x /usr/local/bin/john && \
    for f in /opt/john/run/*2john*; do ln -sf "$f" /usr/local/bin/"$(basename "$f")"; done

# --- Hayabusa (static musl build: the glibc builds need a newer libc than bookworm)
RUN set -e; ARCH="$(dpkg --print-architecture)"; \
    case "$ARCH" in arm64) H=lin-aarch64-musl ;; amd64) H=lin-x64-musl ;; *) echo "unsupported $ARCH"; exit 1 ;; esac; \
    wget -q "https://github.com/Yamato-Security/hayabusa/releases/download/v${HAYABUSA_VERSION}/hayabusa-${HAYABUSA_VERSION}-${H}.zip" -O /tmp/h.zip && \
    mkdir -p /opt/hayabusa && unzip -q /tmp/h.zip -d /opt/hayabusa && rm /tmp/h.zip && \
    mv /opt/hayabusa/hayabusa-* /opt/hayabusa/hayabusa && chmod +x /opt/hayabusa/hayabusa && \
    printf '#!/bin/sh\nexec /opt/hayabusa/hayabusa "$@"\n' > /usr/local/bin/hayabusa && chmod +x /usr/local/bin/hayabusa

# --- bkcrack (built from source: release binaries need glibc 2.38+) -------------
RUN git clone --depth 1 --branch "v${BKCRACK_VERSION}" https://github.com/kimci86/bkcrack /tmp/bkcrack && \
    cmake -S /tmp/bkcrack -B /tmp/bkcrack/build -DCMAKE_BUILD_TYPE=Release && \
    cmake --build /tmp/bkcrack/build -j"$(nproc)" && \
    install -m 755 /tmp/bkcrack/build/src/bkcrack /usr/local/bin/bkcrack && rm -rf /tmp/bkcrack

# --- RegRipper, pdf-parser / pdfid ----------------------------------------------
RUN git clone --depth 1 https://github.com/keydet89/RegRipper3.0 /opt/regripper && \
    printf '#!/bin/sh\ncd /opt/regripper && exec perl rip.pl "$@"\n' > /usr/local/bin/rip && chmod +x /usr/local/bin/rip && \
    git clone --depth 1 https://github.com/DidierStevens/DidierStevensSuite /opt/dss && \
    for t in pdf-parser pdfid oledump zipdump base64dump; do \
      printf '#!/bin/sh\nexec python3 /opt/dss/%s.py "$@"\n' "$t" > /usr/local/bin/$t && chmod +x /usr/local/bin/$t; done && \
    rm -rf /opt/dss/.git

# --- Python tooling ---------------------------------------------------------------
RUN pip install --no-cache-dir \
      volatility3 pycryptodome yara-python capstone \
      pillow scapy pyshark \
      oletools regipy python-evtx pypykatz \
      dissect

# --- wordlist ---------------------------------------------------------------------
RUN mkdir -p /usr/share/wordlists && \
    wget -q https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt \
      -O /usr/share/wordlists/rockyou.txt

# --- packaging fixes: regipy needs its CLI extras; the python-evtx release on
#     PyPI ships broken console scripts (fixed upstream), install it from git
RUN pip install --no-cache-dir "regipy[cli]" && \
    pip install --no-cache-dir --force-reinstall --no-deps \
      "python-evtx @ git+https://github.com/williballenthin/python-evtx"

# --- added later, kept in their own layer so earlier layers stay cached -------------
#     pcapfix: repairs damaged captures; Compress::Raw::Lzma: needed by 7z2john.pl
RUN apt-get update && apt-get install -y --no-install-recommends \
      pcapfix libcompress-raw-lzma-perl \
    && rm -rf /var/lib/apt/lists/*

#     audio: multimon-ng (POCSAG, AFSK/APRS, EAS, DTMF...), numpy, sstv (SSTV decoder,
#     github.com/unexcellent/sstv-py), pysstv (SSTV encoder for the selftest); zbar: QR codes;
#     tesseract: text in repaired / decoded images; qrcode: selftest generator
RUN apt-get update && apt-get install -y --no-install-recommends \
      multimon-ng zbar-tools tesseract-ocr tesseract-ocr-eng \
    && rm -rf /var/lib/apt/lists/* && \
    pip install --no-cache-dir numpy "sstv==0.2.0" "pysstv==0.5.10" "qrcode==8.2"

# --- the toolkit ------------------------------------------------------------------
COPY forensic.py requirements.txt /opt/ftk/
COPY automation-scripts /opt/ftk/automation-scripts
COPY tests /opt/ftk/tests
COPY docker/selftest /opt/ftk/selftest
RUN printf '#!/bin/sh\nexec python3 /opt/ftk/forensic.py "$@"\n' > /usr/local/bin/forensic && chmod +x /usr/local/bin/forensic && \
    printf '#!/bin/sh\nexec bash /opt/ftk/selftest/selftest.sh "$@"\n' > /usr/local/bin/ftk-selftest && chmod +x /usr/local/bin/ftk-selftest

COPY docker/tools.txt /opt/ftk/tools.txt
COPY docker/motd.sh /etc/profile.d/ftk-motd.sh
RUN echo '. /etc/profile.d/ftk-motd.sh' >> /root/.bashrc && \
    echo 'export PS1="\[\e[1;32m\]ftk\[\e[0m\]:\[\e[1;34m\]\w\[\e[0m\]# "' >> /root/.bashrc && \
    echo 'export PATH="$PATH:/opt/john/run"' >> /root/.bashrc

WORKDIR /work
CMD ["bash"]
