# shellcheck shell=sh
[ -n "$FTK_QUIET" ] && return 0
printf '\033[1;32m== ftk forensics environment ==\033[0m  (your files: /work, case-sensitive scratch: /scratch)\n'
printf '  forensic <file>          auto triage + flag hunt   (-p <prefix> for the event flag format)\n'
printf '  vol -f dump.raw windows.pslist     tshark -r cap.pcap     fls -r -o <off> disk.img\n'
printf '  zsteg / steghide / stegseek <img> /usr/share/wordlists/rockyou.txt\n'
printf '  hayabusa csv-timeline -d evtx/ -o t.csv    rip -r NTUSER.DAT -a    olevba doc.docm\n'
printf '  zip2john f.zip > h; john h --wordlist=/usr/share/wordlists/rockyou.txt    bkcrack ...\n'
printf '  ftk-selftest              check everything works\n\n'
