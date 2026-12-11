#!/bin/bash
# End-to-end self test: generates challenges with known flags, runs the
# toolkit on each one and checks every flag is found.  Usage: ftk-selftest
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
W="$(mktemp -d /tmp/ftk-selftest.XXXX)"
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/data" "$W/out"

echo "[*] unit tests"
if ! (cd /opt/ftk && python3 -m unittest discover -s tests >"$W/unit.log" 2>&1); then
  echo "[-] unit tests FAILED"; tail -20 "$W/unit.log"; exit 1
fi
echo "[+] unit tests OK"

echo "[*] generating challenges"
bash "$HERE/gen_files.sh" "$W/data" >/dev/null 2>&1 || { echo "[-] generator failed"; exit 1; }
python3 -I "$HERE/gen_pcap.py" "$W/data" >/dev/null 2>&1 || { echo "[-] pcap generator failed"; exit 1; }

declare -A EXPECT=(
  [appended_zip.png]="flag{zip_after_iend}"
  [audio.wav]="flag{wav_steghide}"
  [exif.jpg]="flag{exif_hex_comment}"
  [lsb.bmp]="flag{zsteg_bmp_lsb}"
  [steghide_empty.jpg]="flag{steghide_empty_password}"
  [steghide_pass.jpg]="flag{stegseek_cracked_it}"
  [net.pcap]="flag{http_export_object} flag{tcp_stream_rot13} flag{dns_exfiltration_via_subdomains} flag{icmp_tunnel}"
  [usb.pcap]="flag{usb_k3yb0ard_1s_l0gged}"
  [disk.img]="flag{deleted_but_not_gone} flag{bash_history_b64}"
)

fail=0; total=0
for f in appended_zip.png audio.wav exif.jpg lsb.bmp steghide_empty.jpg steghide_pass.jpg net.pcap usb.pcap disk.img; do
  SECONDS=0
  python3 -I /opt/ftk/forensic.py "$W/data/$f" -o "$W/out" -q -t 120 -w "$W/data/wordlist.txt" >"$W/$f.log" 2>&1
  found=$(cat "$W"/out/*_"$f"_*/summary.json 2>/dev/null)
  for flag in ${EXPECT[$f]}; do
    total=$((total + 1))
    if grep -qF "$flag" <<<"$found"; then
      printf '[+] %-20s %-42s %3ss\n' "$f" "$flag" "$SECONDS"
    else
      printf '[-] %-20s %-42s MISSING (log: %s)\n' "$f" "$flag" "$W/$f.log"
      fail=$((fail + 1))
    fi
  done
done

echo
if [ "$fail" -eq 0 ]; then
  echo "[+] selftest OK: $total/$total flags found"
else
  echo "[-] selftest: $fail/$total flags missing"
  trap - EXIT; echo "    work dir kept: $W"; exit 1
fi
