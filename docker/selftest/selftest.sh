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
python3 -I "$HERE/gen_covert.py" "$W/data" >/dev/null 2>&1 || { echo "[-] covert pcap generator failed"; exit 1; }
python3 -I "$HERE/gen_media.py" "$W/data" >"$W/gen_media.log" 2>&1 || { echo "[-] media generator failed (log: $W/gen_media.log)"; trap - EXIT; exit 1; }
python3 -I "$HERE/gen_encodings.py" "$W/data" >/dev/null 2>&1 || { echo "[-] encodings generator failed"; exit 1; }
bash "$HERE/gen_secrets.sh" "$W/data" >"$W/gen_secrets.log" 2>&1 || { echo "[-] secrets generator failed (log: $W/gen_secrets.log)"; trap - EXIT; exit 1; }

# a capture hidden in a zip appended to an image: stego -> archive -> network
mkdir -p "$W/nest" && cp "$W/data/ttl_bits.pcap" "$W/nest/capture.pcap" && \
  (cd "$W/nest" && zip -q c.zip capture.pcap) && \
  python3 -c "from PIL import Image; Image.new('RGB', (64, 64), (30, 90, 160)).save('$W/nest/base.png')" && \
  cat "$W/nest/base.png" "$W/nest/c.zip" > "$W/data/image_with_capture.png"

# damaged captures: the DNS exfiltration flag needs tshark, so it is only
# found if the capture was repaired first
python3 -c "import sys; d=open(sys.argv[1],'rb').read(); open(sys.argv[2],'wb').write(b'\0\0\0\0'+d[4:])" \
  "$W/data/net.pcap" "$W/data/broken_header.pcap"
editcap -F pcapng "$W/data/net.pcap" "$W/data/tmp.pcapng" && \
  python3 -c "import sys; d=open(sys.argv[1],'rb').read(); open(sys.argv[2],'wb').write(b'xxxx'+d[4:])" \
    "$W/data/tmp.pcapng" "$W/data/broken_block.pcapng" && rm -f "$W/data/tmp.pcapng"

declare -A ARGS=(
  [locked.7z]="-P TopS3cret"
  [shellmates_notes.txt]="-p shellmates"
  [shellmates_blob.bin]="-p shellmates"
)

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
  [xor.bin]="flag{single_byte_xor_k3y}"
  [beacon.log]="flag{hex_xor_base64_layers}"
  [nested.tar.gz]="flag{nested_archive_infected}"
  [locked.7z]="flag{password_given_on_cli}"
  [broken_header.pcap]="flag{dns_exfiltration_via_subdomains}"
  [broken_block.pcapng]="flag{dns_exfiltration_via_subdomains}"
  [ipv6_options.pcap]="flag{ipv6_ext_header_smuggling}"
  [ttl_bits.pcap]="flag{ttl_b1ts}"
  [ip_id.pcap]="flag{ip_id_covert}"
  [modbus_port.pcap]="flag{modbus_on_port_5020}"
  [custom_proto.pcap]="flag{needle_in_custom_proto}"
  [icmp_timing.pcap]="flag{t1m1ng}"
  [image_with_capture.png]="flag{ttl_b1ts}"
  [secret_chain]="flag{password_from_another_file}"
  [encrypted_note]="flag{openssl_password_reused}"
  [crash]="flag{aes_key_schedule_in_core} flag{rc4_state_rewound} flag{key_from_core_opens_file}"
  [tls_case]="flag{tls_decrypted_with_keylog}"
  [win_case]="flag{encoded_powershell_in_4688} flag{evtx_scriptblock_reassembled} flag{run_key_encoded_powershell}"
  [win_disk.img]="flag{evtx_scriptblock_reassembled}"
  [raw_tcp.pcap]="flag{netcat_zip_carved}"
  [udp_b64.pcap]="flag{udp_base64_png_ztxt}"
  [png_crc.png]="flag{png_height_from_crc}"
  [png_data.png]="flag{rows_from_idat}"
  [morse.wav]="M0RS3_D3C0D3D"
  [dtmf.wav]="flag{dtmf_decimal_ascii}"
  [multitap.wav]="keypadmessage"
  [sstv.wav]="flag{sstv_qr_decoded}"
  [shellmates_notes.txt]="shellmates{decimal_bytes_decoded} shellmates{caesar_shift_found} shellmates{repeating_xor_k3y} shellmates{zlib_in_base64} shellmates{ascii85_blob} SHELLMATES{M0RSE_IN_A_LOG} shellmates{one_char_per_line}"
  [shellmates_blob.bin]="shellmates{xor_key_from_prefix} shellmates{utf16_big_endian}"
)

fail=0; total=0
for f in appended_zip.png audio.wav exif.jpg lsb.bmp steghide_empty.jpg steghide_pass.jpg net.pcap usb.pcap disk.img \
         xor.bin beacon.log nested.tar.gz locked.7z broken_header.pcap broken_block.pcapng \
         ipv6_options.pcap ttl_bits.pcap ip_id.pcap modbus_port.pcap custom_proto.pcap icmp_timing.pcap \
         image_with_capture.png secret_chain encrypted_note crash tls_case win_case win_disk.img \
         raw_tcp.pcap udp_b64.pcap png_crc.png png_data.png morse.wav dtmf.wav multitap.wav sstv.wav \
         shellmates_notes.txt shellmates_blob.bin; do
  SECONDS=0
  # one output dir per target: archives add the reports of their extracted files
  # shellcheck disable=SC2086
  python3 -I /opt/ftk/forensic.py "$W/data/$f" -o "$W/out/$f" -q -t 120 -w "$W/data/wordlist.txt" \
    ${ARGS[$f]:-} >"$W/$f.log" 2>&1
  found=$(find "$W/out/$f" -name summary.json -exec cat {} + 2>/dev/null)
  for flag in ${EXPECT[$f]}; do
    total=$((total + 1))
    if grep -qF "$flag" <<<"$found"; then
      printf '[+] %-22s %-42s %3ss\n' "$f" "$flag" "$SECONDS"
    else
      printf '[-] %-22s %-42s MISSING (log: %s)\n' "$f" "$flag" "$W/$f.log"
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
